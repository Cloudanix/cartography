import enum
import json
import logging
import re
import time
from concurrent.futures import as_completed
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from datetime import timezone
from functools import lru_cache
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

import boto3
import neo4j
from botocore.exceptions import ClientError
from cloudconsolelink.clouds.aws import AWSLinker

from cartography.client.core.tx import load_graph_data
from cartography.client.core.tx import read_list_of_dicts_tx
from cartography.client.core.tx import run_write_query
from cartography.intel.aws.permission_relationships import parse_statement_node
from cartography.intel.aws.permission_relationships import principal_allowed_on_resource
from cartography.intel.aws.util.arns import DEFAULT_PARTITION
from cartography.intel.aws.util.arns import get_partition_from_params
from cartography.util import is_aws_access_denied
from cartography.util import run_cleanup_job
from cartography.util import timeit

logger = logging.getLogger(__name__)
aws_console_link = AWSLinker()

# The analyzer cartography creates when the account has none. The customer's onboarding role allows
# CreateAnalyzer only for this name and only with asset-owner=Cloudanix in the request (the same tag
# set the onboarding template puts on every Cloudanix resource), so keep both in step with it.
CDX_ANALYZER_NAME = "cdx_analyzer"
CDX_ANALYZER_TAGS = {
    "asset-owner": "Cloudanix",
    "asset-service": "CloudSecurity",
    "asset-purpose": "IAM-RightSizing",
    "aws-apn-id": "pc:2k1o8bijfwf7aykfulhgkc2uo",
}

# Overview of IAM in AWS
# https://aws.amazon.com/iam/


class PolicyType(enum.Enum):
    managed = "managed"
    inline = "inline"


def get_policy_name_from_arn(arn: str) -> str:
    return arn.split("/")[-1]


@timeit
def _is_common_exception(e: Exception, item: str) -> bool:
    error_msg = "Failed to retrieve IAM details"
    if "AccessDenied" in e.args[0]:
        logger.warning(f"{error_msg} for {item} - Access Denied")
        return True
    elif "NoSuchEntityException" in e.args[0]:
        logger.warning(f"{error_msg} for {item} - NoSuchEntityException")
        return True
    elif "EndpointConnectionError" in e.args[0]:
        logger.warning(f"{error_msg} for {item} - EndpointConnectionError")
        return True
    elif "InvalidToken" in e.args[0]:
        logger.warning(f"{error_msg} for {item} - InvalidToken")
        return True
    elif "IllegalLocationConstraintException" in e.args[0]:
        logger.warning(f"{error_msg} for {item} - IllegalLocationConstraintException")
        return True
    return False


@timeit
def get_group_policies(boto3_session: boto3.session.Session, group_name: str) -> Dict:
    client = boto3_session.client("iam")
    paginator = client.get_paginator("list_group_policies")
    policy_names: List[Dict] = []
    for page in paginator.paginate(GroupName=group_name):
        policy_names.extend(page["PolicyNames"])
    return {"PolicyNames": policy_names}


@timeit
def get_group_policy_info(
    boto3_session: boto3.session.Session,
    group_name: str,
    policy_name: str,
) -> Any:
    client = boto3_session.client("iam")
    return client.get_group_policy(GroupName=group_name, PolicyName=policy_name)


@timeit
def get_group_membership_data(boto3_session: boto3.session.Session, group_name: str) -> Dict:
    client = boto3_session.client("iam")
    try:
        memberships = client.get_group(GroupName=group_name)
        return memberships

    except ClientError as e:
        if _is_common_exception(e, group_name):
            pass
        else:
            logger.warning("client.get_group(GroupName='%s') failed with NoSuchEntityException; skipping.", group_name)
        return {}


@timeit
def get_group_policy_data(boto3_session: boto3.session.Session, group_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for group in group_list:
        name = group["GroupName"]
        arn = group["Arn"]
        resource_group = resource_client.Group(name)
        policies[arn] = policies[arn] = {p.name: p.policy_document["Statement"] for p in resource_group.policies.all()}
    return policies


@timeit
def get_group_managed_policy_data(boto3_session: boto3.session.Session, group_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for group in group_list:
        name = group["GroupName"]
        group_arn = group["Arn"]
        resource_group = resource_client.Group(name)
        policies[group_arn] = {
            p.policy_name: p.default_version.document["Statement"] for p in resource_group.attached_policies.all()
        }
    return policies


@timeit
def get_user_policy_data(boto3_session: boto3.session.Session, user_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for user in user_list:
        name = user["UserName"]
        arn = user["Arn"]
        resource_user = resource_client.User(name)
        try:
            policies[arn] = {p.name: p.policy_document["Statement"] for p in resource_user.policies.all()}

        except ClientError as e:
            if _is_common_exception(e, name):
                pass
            else:
                logger.warning(
                    f"Could not get policies for user {name} due to NoSuchEntityException; skipping.",
                )
    return policies


@timeit
def get_user_managed_policy_data(boto3_session: boto3.session.Session, user_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for user in user_list:
        name = user["UserName"]
        user_arn = user["Arn"]
        resource_user = resource_client.User(name)
        try:
            policies[user_arn] = {
                p.policy_name: p.default_version.document["Statement"] for p in resource_user.attached_policies.all()
            }

        except ClientError as e:
            if _is_common_exception(e, name):
                pass
            else:
                logger.warning(
                    f"Could not get policies for user {name} due to NoSuchEntityException; skipping.",
                )
    return policies


@timeit
def get_role_policy_data(boto3_session: boto3.session.Session, role_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for role in role_list:
        name = role["RoleName"]
        arn = role["Arn"]
        resource_role = resource_client.Role(name)
        try:
            policies[arn] = {p.name: p.policy_document["Statement"] for p in resource_role.policies.all()}

        except ClientError as e:
            if _is_common_exception(e, name):
                pass
            else:
                logger.warning(
                    f"Could not get policies for role {name} due to NoSuchEntityException; skipping.",
                )
    return policies


@timeit
def get_role_managed_policy_data(boto3_session: boto3.session.Session, role_list: List[Dict]) -> Dict:
    resource_client = boto3_session.resource("iam")
    policies = {}
    for role in role_list:
        name = role["RoleName"]
        role_arn = role["Arn"]
        resource_role = resource_client.Role(name)
        try:
            policies[role_arn] = {
                p.policy_name: p.default_version.document["Statement"] for p in resource_role.attached_policies.all()
            }
        except ClientError as e:
            if _is_common_exception(e, name):
                pass
            else:
                logger.warning(
                    f"Could not get policies for role {name} due to NoSuchEntityException; skipping.",
                )
    return policies


@timeit
def get_role_tags(boto3_session: boto3.session.Session) -> List[Dict]:
    role_list = get_role_list_data(boto3_session)["Roles"]
    resource_client = boto3_session.resource("iam")
    role_tag_data: List[Dict] = []
    for role in role_list:
        name = role["RoleName"]
        role_arn = role["Arn"]
        resource_role = resource_client.Role(name)
        role_tags = resource_role.tags
        if not role_tags:
            continue

        tag_data = {
            "ResourceARN": role_arn,
            "Tags": resource_role.tags,
        }
        role_tag_data.append(tag_data)

    return role_tag_data


@timeit
def get_user_list_data(boto3_session: boto3.session.Session) -> Dict:
    client = boto3_session.client("iam")

    paginator = client.get_paginator("list_users")
    users: List[Dict] = []
    for page in paginator.paginate():
        users.extend(page["Users"])
    return {"Users": users}


# Standard cross-provider classification of IAM resources by who created them.
# "predefined" => created/owned by the cloud provider; "custom" => created by a customer principal.
MANAGED_TYPE_PREDEFINED = "predefined"
MANAGED_TYPE_CUSTOM = "custom"

# Role paths AWS reserves for roles it manages itself: service-linked roles and the roles IAM
# Identity Center provisions from permission sets. "/service-role/" is NOT one of them: the console
# creates service roles there for Lambda, Glue, CodeBuild, ..., but the customer owns them and can
# edit their policies and trust, so they stay custom (isServiceRole still marks them for JIT).
_AWS_PREDEFINED_ROLE_PATHS = ["/aws-service-role/", "/aws-reserved/"]
# AWS-managed (vs customer-managed) policy ARNs in any partition (aws, aws-us-gov, aws-cn, ...).
# Full-match form so the same pattern works with Python re.fullmatch and Cypher =~.
_AWS_MANAGED_POLICY_ARN_PATTERN = r"arn:[^:]+:iam::aws:policy/.*"


def _aws_role_managed_type(path: str) -> str:
    path = path or ""
    if any(predefined_path in path for predefined_path in _AWS_PREDEFINED_ROLE_PATHS):
        return MANAGED_TYPE_PREDEFINED
    return MANAGED_TYPE_CUSTOM


def _aws_policy_managed_type(arn: str) -> str:
    is_aws_managed = re.fullmatch(_AWS_MANAGED_POLICY_ARN_PATTERN, str(arn or ""))
    return MANAGED_TYPE_PREDEFINED if is_aws_managed else MANAGED_TYPE_CUSTOM


@timeit
def get_policies_list_data(boto3_session: boto3.session.Session) -> List[Dict]:
    client = boto3_session.client("iam")

    paginator = client.get_paginator("list_policies")
    policies: List[Dict] = []
    for page in paginator.paginate():
        policies.extend(page["Policies"])
    return policies


@timeit
def transform_policies_data(current_aws_account_id: str, policies: List[Dict]) -> List[Dict]:
    for policy in policies:
        policy["id"] = transform_policy_id(current_aws_account_id, PolicyType.managed.value, policy.get("PolicyName"))
        policy["managed_type"] = _aws_policy_managed_type(policy.get("Arn", ""))
        policy["consolelink"] = aws_console_link.get_console_link(arn=policy["Arn"]) if policy.get("Arn") else None
    return policies


def _enrich_one_user(client: Any, user: Dict) -> Dict:
    try:
        client.get_login_profile(UserName=user["UserName"])
        user["consoleLoginEnabled"] = True
    except client.exceptions.NoSuchEntityException:
        user["consoleLoginEnabled"] = False
    except Exception:
        user["consoleLoginEnabled"] = False
    try:
        mfa_devices = client.list_mfa_devices(UserName=user["UserName"])
        user["MFAEnabled"] = len(mfa_devices.get("MFADevices", [])) > 0
    except client.exceptions.NoSuchEntityException:
        user["MFAEnabled"] = False
    except Exception:
        user["MFAEnabled"] = False
    return user


@timeit
def transform_users_data(boto3_session: boto3.session.Session, users: List[Dict]) -> Dict:
    client = boto3_session.client("iam")
    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = {pool.submit(_enrich_one_user, client, user): user for user in users}
        for future in as_completed(futures):
            future.result()
    return {"Users": users}


@timeit
def get_group_list_data(boto3_session: boto3.session.Session) -> Dict:
    client = boto3_session.client("iam")
    paginator = client.get_paginator("list_groups")
    groups: List[Dict] = []
    for page in paginator.paginate():
        groups.extend(page["Groups"])
    return {"Groups": groups}


@timeit
def get_role_list_data(boto3_session: boto3.session.Session) -> Dict:
    client = boto3_session.client("iam")
    paginator = client.get_paginator("list_roles")
    roles: List[Dict] = []
    for page in paginator.paginate():
        roles.extend(page["Roles"])

    service_role_types = ["/aws-service-role/", "/service-role/", "/aws-reserved/"]
    sso_reserved_types = ["/aws-reserved/sso.amazonaws.com/"]
    for role in roles:
        try:
            role_data = client.get_role(RoleName=role.get("RoleName")).get("Role")
            role["RoleLastUsed"] = role_data.get("RoleLastUsed")
            # One source of truth for predefined vs custom (_AWS_PREDEFINED_ROLE_PATHS); the JIT
            # flags below are wider on purpose (/service-role/ counts as a service role there).
            role["type"] = _aws_role_managed_type(role_data.get("Path", ""))

            if any(service_role_type in role_data.get("Path", "") for service_role_type in service_role_types):
                # Skip this roles from IAM-JIT, because we can't edit the trust policy for these types of roles
                role["isServiceRole"] = True

            if any(sso_reserved_type in role_data.get("Path", "") for sso_reserved_type in sso_reserved_types):
                # Skip this roles from IAM-JIT, because we can't edit the trust policy for these types of roles
                role["isSSOReservedRole"] = True

        except Exception as e:
            logger.warning(f"Failed to get role info. {e}")
    return {"Roles": roles}


def _list_account_analyzers(boto3_session: boto3.session.Session, region: Optional[str]) -> List[Dict]:
    """ACCOUNT analyzers of one region.

    [] when the customer denies the region (IAM policy, SCP, region not enabled): an analyzer there could not
    be read anyway. Any other error is raised, so nothing is created while a region's answer is unknown.
    """
    try:
        client = boto3_session.client("accessanalyzer", region_name=region)
        return client.list_analyzers(type="ACCOUNT").get("analyzers", [])
    except ClientError as e:
        if is_aws_access_denied(e):
            return []
        raise


def _find_account_analyzer(
    boto3_session: boto3.session.Session, regions: List[Optional[str]],
) -> Tuple[Optional[str], Optional[str]]:
    """(region, arn) of the first ACCOUNT analyzer in `regions`, searched in order; (None, None) when none has one.

    IAM roles are global, so the analyzer of any region reports their external-access findings.
    """
    # One ListAnalyzers per region, in sequence. Only accounts with no analyzer in the first region get past
    # one call, and the list is a few dozen regions at most; run them in parallel if it shows in sync time.
    for region in regions:
        analyzers = _list_account_analyzers(boto3_session, region)
        if analyzers:
            # AWS allows one ACCOUNT analyzer per account per region, so index 0 is the only one.
            return region, analyzers[0]["arn"]
    return None, None


@timeit
def get_external_access_roles(
    boto3_session: boto3.session.Session, common_job_parameters: Dict, regions: Optional[List[str]] = None,
) -> List[Dict]:
    """Access Analyzer external-access findings (ACTIVE and ARCHIVED) of the account's IAM roles.

    The customer's ACCOUNT analyzer is read wherever it lives: the default region first, then the other
    `regions` of the run (None: default region only). cdx_analyzer is created, in the default region, only
    when no region has one; its findings arrive on a later sync. Returns [] on any failure.
    """
    default_region = common_job_parameters.get("DEFAULT_REGION", None)
    search_regions = [default_region] + [r for r in (regions or []) if r != default_region]
    try:
        region, analyzer_arn = _find_account_analyzer(boto3_session, search_regions)
        if analyzer_arn is None:
            boto3_session.client("accessanalyzer", region_name=default_region).create_analyzer(
                analyzerName=CDX_ANALYZER_NAME,
                type="ACCOUNT",
                tags=CDX_ANALYZER_TAGS,
            )
            return []

        findings: List = []
        paginator = boto3_session.client("accessanalyzer", region_name=region).get_paginator("list_findings_v2")
        for page in paginator.paginate(
            analyzerArn=analyzer_arn,
            # ARCHIVED too: customers archive the findings for vendors they approved, and those vendor roles
            # must stay labelled. RESOLVED means the external access is gone.
            filter={
                "resourceType": {"eq": ["AWS::IAM::Role"]},
                "status": {"eq": ["ACTIVE", "ARCHIVED"]},
            },
        ):
            findings.extend(page.get("findings", []))
        return findings
    except (ClientError, Exception) as e:
        logger.warning(f"Failed to get external roles. {e}")
        return []


def _get_organization_accounts(boto3_session: boto3.session.Session) -> Tuple[List[str], Optional[str]]:
    """The scanned account's organization: (account ids from ListAccounts, management account id).

    ListAccounts only works from the management account or a delegated administrator; those accounts are the
    customer's own, so they are CrossAccount. DescribeOrganization works from any member account, but the
    management account it names may belong to a reseller or managed-service provider, so it is not marked
    internal from that alone: its trust edges carry org_management_account and inventory-sync-aws decides.
    """
    try:
        client = boto3_session.client("organizations")
    except Exception:
        # Without a client only AWS_INTERNAL_ACCOUNTS marks accounts internal; the role batch still runs.
        logger.warning("organizations client unavailable; organization accounts will not be treated as internal")
        return [], None

    account_ids: List[str] = []
    try:
        paginator = client.get_paginator("list_accounts")
        account_ids = [account["Id"] for page in paginator.paginate() for account in page["Accounts"]]
    except Exception:
        logger.debug("organizations:ListAccounts unavailable; only the management account id will be known")

    management_account_id: Optional[str] = None
    try:
        described = client.describe_organization()["Organization"]["MasterAccountId"]
        if isinstance(described, str):
            management_account_id = described
    except Exception:
        logger.debug("organizations:DescribeOrganization unavailable; the account may not be in an organization")

    return account_ids, management_account_id


# Trust-policy condition keys summarized on the trust edge. sts:ExternalId is a shared secret: only whether it is
# required is kept, never its value.
_TRUST_EXTERNAL_ID_KEY = "sts:externalid"
_TRUST_PRINCIPAL_ORG_ID_KEY = "aws:principalorgid"
_TRUST_SOURCE_ACCOUNT_KEY = "aws:sourceaccount"
# The actions that assume a role; a trust statement for any other action (sts:TagSession, ...) is not a way in.
_TRUST_ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml")


def _requiring_condition_operator(operator: str) -> bool:
    """True when the operator makes the key required: not negated, not ...IfExists, not Null, not ForAllValues."""
    op = operator.lower()
    if op.startswith("forallvalues:"):
        return False
    op = op.removeprefix("foranyvalue:")
    return op != "null" and "not" not in op and not op.endswith("ifexists")


def _action_pattern_matches(pattern: Any, action: str) -> bool:
    """IAM action match: case-insensitive, whole name, `*` and `?` wildcards."""
    regex = re.escape(str(pattern).lower()).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(regex, action) is not None


def _trust_statement_assumes_role(statement: Dict) -> bool:
    """True when the statement covers an assume action. A statement with neither Action nor NotAction counts, so a
    malformed one can only make the summary less protective, never more."""
    if "Action" in statement:
        patterns = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
        return any(_action_pattern_matches(p, a) for p in patterns for a in _TRUST_ASSUME_ACTIONS)
    if "NotAction" in statement:
        patterns = statement["NotAction"] if isinstance(statement["NotAction"], list) else [statement["NotAction"]]
        return any(not any(_action_pattern_matches(p, a) for p in patterns) for a in _TRUST_ASSUME_ACTIONS)
    return True


def _oidc_issuer(principal_type: Any, principal: Any) -> str:
    """The OIDC issuer a Federated principal stands for, lowercased ('' for SAML and non-federated principals).

    An OIDC provider ARN ends in oidc-provider/<issuer>; a bare host (accounts.google.com) is the issuer itself.
    """
    if str(principal_type) != "Federated":
        return ""
    value = str(principal).lower()
    if ":saml-provider/" in value:
        return ""
    return value.split(":oidc-provider/", 1)[1] if ":oidc-provider/" in value else value


def _trust_statement_requirements(condition: Any, oidc_issuer: str = "") -> Dict[str, Any]:
    """What one trust statement's Condition requires of one principal. Values are kept only for that principal's
    OIDC audience and subject (<issuer>:aud / <issuer>:sub); condition key names are case-insensitive in IAM."""
    requirements: Dict[str, Any] = {
        "external_id": False, "principal_org_id": False, "source_account": False,
        "oidc_audience": [], "oidc_subject": [], "other_keys": set(),
    }
    for operator, pairs in (condition if isinstance(condition, dict) else {}).items():
        if not isinstance(pairs, dict):
            continue
        requiring = _requiring_condition_operator(str(operator))
        for key, value in pairs.items():
            normalized = str(key).lower()
            values = [str(v) for v in (value if isinstance(value, list) else [value])]
            if requiring and normalized == _TRUST_EXTERNAL_ID_KEY:
                requirements["external_id"] = True
            elif requiring and normalized == _TRUST_PRINCIPAL_ORG_ID_KEY:
                requirements["principal_org_id"] = True
            elif requiring and normalized == _TRUST_SOURCE_ACCOUNT_KEY:
                requirements["source_account"] = True
            elif requiring and oidc_issuer and normalized == oidc_issuer + ":aud":
                requirements["oidc_audience"].extend(values)
            elif requiring and oidc_issuer and normalized == oidc_issuer + ":sub":
                requirements["oidc_subject"].extend(values)
            else:
                requirements["other_keys"].add(str(key))
    return requirements


def _trust_conditions_by_principal(statements: List[Dict]) -> Dict[str, Dict[str, Any]]:
    """Per trusted principal, what the role's trust policy requires before that principal can assume it.

    Only statements for an assume action count (see _trust_statement_assumes_role); a principal named by no such
    statement gets no entry, so its trust fields stay unknown. A requirement holds only when every Allow statement
    naming the principal carries it, since any one of them is enough to assume the role. OIDC audience / subject
    lists are empty when some Allow statement doesn't restrict them. trust_effect is Deny when only Deny statements
    name the principal; the requirement fields are then None.
    """
    allows: Dict[str, List[Dict[str, Any]]] = {}
    denied = set()
    for statement in statements:
        if "Principal" not in statement or not _trust_statement_assumes_role(statement):
            continue
        for principal_type, principal in _parse_principal_entries(statement["Principal"]):
            if statement.get("Effect", "Allow") == "Deny":
                denied.add(principal)
            else:
                allows.setdefault(principal, []).append(
                    _trust_statement_requirements(statement.get("Condition"), _oidc_issuer(principal_type, principal)),
                )

    conditions: Dict[str, Dict[str, Any]] = {}
    for principal in denied - allows.keys():
        conditions[principal] = {
            "trust_effect": "Deny", "trust_external_id": None, "trust_principal_org_id": None,
            "trust_source_account": None, "trust_oidc_audience": None, "trust_oidc_subject": None,
            "trust_condition_keys": None,
        }
    for principal, requirements in allows.items():
        conditions[principal] = {
            "trust_effect": "Allow",
            "trust_external_id": all(r["external_id"] for r in requirements),
            "trust_principal_org_id": all(r["principal_org_id"] for r in requirements),
            "trust_source_account": all(r["source_account"] for r in requirements),
            "trust_oidc_audience": sorted({v for r in requirements for v in r["oidc_audience"]})
            if all(r["oidc_audience"] for r in requirements) else [],
            "trust_oidc_subject": sorted({v for r in requirements for v in r["oidc_subject"]})
            if all(r["oidc_subject"] for r in requirements) else [],
            "trust_condition_keys": sorted({k for r in requirements for k in r["other_keys"]}),
        }
    return conditions


def _trust_statements(role: Dict) -> List[Dict]:
    """The role's trust policy statements. IAM also accepts one statement without a list around it."""
    return ensure_list(role["AssumeRolePolicyDocument"]["Statement"])


def _is_outside_party(external_principal: Dict[str, Any]) -> bool:
    """True when the trust policy lets this principal of another account or identity provider assume the role.

    False for an AWS service, and for a principal that no Allow statement lets assume the role.
    """
    return external_principal["principal_type"] != "Service" and external_principal.get("trust_effect") == "Allow"


def _limited_to_own_account(condition: Any, own_account_id: str) -> bool:
    """True when the Condition lets in only principals of the role's own account, so "*" doesn't mean anyone."""
    own_arn = re.compile(rf"arn:[^:]+:(iam|sts)::{re.escape(own_account_id)}:.+")
    for operator, pairs in (condition if isinstance(condition, dict) else {}).items():
        if not isinstance(pairs, dict) or not _requiring_condition_operator(str(operator)):
            continue
        for key, value in pairs.items():
            values = [str(v) for v in _listed(value)]
            if str(key).lower() == "aws:principalaccount" and values and all(v == own_account_id for v in values):
                return True
            if str(key).lower() == "aws:principalarn" and values and all(own_arn.fullmatch(v) for v in values):
                return True
    return False


# Who a role lets in when its trust policy is open to strangers (AWSRole.trust_open_to).
TRUST_ANY_AWS_ACCOUNT = "any_aws_account"
TRUST_ANY_GITHUB_REPOSITORY = "any_github_repository"
_GITHUB_ISSUER = "token.actions.githubusercontent.com"
# StringLike patterns for GitHub's sub claim that leave the owner and the repository open. A stranger picks the
# branch, tag and environment names in their own repository, so naming one does not keep them out.
_ANY_GITHUB_REPOSITORY = re.compile(
    r"\*|repo:(\*|\*/\*)(:(\*|pull_request|environment:[^:]+|ref:(\*|refs/(\*|(heads|tags)/[^:]+))))?",
)


def _listed(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def _allows_action(statement: Dict, action: str) -> bool:
    return any(_action_pattern_matches(p, action) for p in _listed(statement.get("Action", [])))


def _github_audience_patterns(condition: Any) -> Optional[List[str]]:
    """The audiences (as regexes) a GitHub trust condition accepts, when it limits nothing else.

    None when the condition limits who gets in, or holds anything not understood here.
    """
    audiences = [".*"]
    for operator, pairs in (condition or {}).items():
        operator = operator.lower().removeprefix("foranyvalue:")
        if operator not in ("stringequals", "stringlike") or not isinstance(pairs, dict):
            return None
        for key, value in pairs.items():
            values = [str(v) for v in _listed(value)]
            if key.lower() == f"{_GITHUB_ISSUER}:aud" and audiences == [".*"]:
                audiences = [re.escape(v) for v in values]
                if operator == "stringlike":
                    audiences = [a.replace(r"\*", ".*").replace(r"\?", ".") for a in audiences]
            elif key.lower() == f"{_GITHUB_ISSUER}:sub" and operator == "stringlike":
                if not any(_ANY_GITHUB_REPOSITORY.fullmatch(v) for v in values):
                    return None
            else:
                return None
    return audiences


def _oidc_provider_audiences(boto3_session: boto3.session.Session, provider_arn: str) -> Optional[List[str]]:
    """The audiences an identity provider accepts: [] when it no longer exists, None when it can't be read."""
    try:
        provider = boto3_session.client("iam").get_open_id_connect_provider(OpenIDConnectProviderArn=provider_arn)
        return provider.get("ClientIDList", [])
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return []
        logger.warning(f"Could not read the GitHub identity provider; roles that trust it stay unknown. {e}")
        return None


def _trust_open_to(
    policy_document: Any, account_id: str, provider_audiences: Callable[[str], Optional[List[str]]],
) -> Optional[List[str]]:
    """Which strangers a role's trust policy lets in. [] when none is proven, None when it can't be told.

    Only what the policy itself proves counts. A Deny, NotPrincipal, NotAction or any condition not understood
    means no proof. A role that trusts a deleted provider, or an audience the provider doesn't accept, can't be
    assumed.
    """
    if not isinstance(policy_document, dict):
        return None
    statements = [s for s in _listed(policy_document.get("Statement", [])) if isinstance(s, dict)]
    if any(s.get("Effect") != "Allow" for s in statements):
        return []

    open_to = set()
    unknown = False
    for statement in statements:
        condition = statement.get("Condition")
        for principal_type, principal in _parse_principal_entries(statement.get("Principal", {})):
            if principal_type == "AWS" and principal == "*":
                if not condition and _allows_action(statement, "sts:assumerole"):
                    open_to.add(TRUST_ANY_AWS_ACCOUNT)
                continue
            # The provider has to be in the role's own account.
            if principal_type != "Federated" or not str(principal).endswith(
                f":iam::{account_id}:oidc-provider/{_GITHUB_ISSUER}",
            ):
                continue
            patterns = _github_audience_patterns(condition)
            if patterns is None or not _allows_action(statement, "sts:assumerolewithwebidentity"):
                continue
            audiences = provider_audiences(principal)
            if audiences is None:
                unknown = True
            elif any(re.fullmatch(p, a) for p in patterns for a in audiences):
                open_to.add(TRUST_ANY_GITHUB_REPOSITORY)
    return None if unknown and not open_to else sorted(open_to)


@timeit
def transform_roles(
    boto3_session: boto3.session.Session,
    roles: List[Dict],
    common_job_parameters: Dict,
) -> Dict:
    """Adds TrustOpenTo and ExternalAccountPrincipals to each role.

    ExternalAccountPrincipals comes from the trust policy alone, so it needs nothing set up in the account. It holds
    the role's outside parties (_is_outside_party). The role's other principals, such as AWS services, are added only
    when one of those parties is a third party: they are ThirdParty too, and alone they would make the role one.
    """
    internal_accounts, management_account_id = _get_organization_accounts(boto3_session)

    # Called only for a role that trusts any GitHub repository, once per provider.
    @lru_cache(maxsize=None)
    def provider_audiences(provider_arn: str) -> Optional[List[str]]:
        return _oidc_provider_audiences(boto3_session, provider_arn)

    for role in roles:
        role["TrustOpenTo"] = _trust_open_to(
            role.get("AssumeRolePolicyDocument"), common_job_parameters["AWS_ACCOUNT_ID"], provider_audiences,
        )
        ExternalAccountPrincipals = []
        trust_conditions = _trust_conditions_by_principal(_trust_statements(role))
        for statement in _trust_statements(role):
            principal_entries = _parse_principal_entries(statement["Principal"])
            for principal_type, principal in principal_entries:
                internal_principal = False

                try:
                    account_id = principal.split(":")[4]
                except Exception:
                    account_id = principal

                if account_id == common_job_parameters["AWS_ACCOUNT_ID"]:
                    continue

                if principal == "*" and _limited_to_own_account(
                    statement.get("Condition"), common_job_parameters["AWS_ACCOUNT_ID"],
                ):
                    continue

                if internal_accounts and account_id in internal_accounts:
                    internal_principal = True

                if (
                    common_job_parameters["AWS_INTERNAL_ACCOUNTS"] and
                    account_id in common_job_parameters["AWS_INTERNAL_ACCOUNTS"]
                ):
                    internal_principal = True

                ExternalAccountPrincipals.append(
                    {
                        "access_type": "CrossAccount" if internal_principal else "ThirdParty",
                        "account_id": account_id,
                        "principal": principal,
                        "principal_type": principal_type,
                        "org_management_account": management_account_id is not None and
                        account_id == management_account_id,
                        **trust_conditions.get(principal, {}),
                    },
                )

        has_third_party = any(
            _is_outside_party(p) and p["access_type"] == "ThirdParty" for p in ExternalAccountPrincipals
        )
        role["ExternalAccountPrincipals"] = [
            p for p in ExternalAccountPrincipals if has_third_party or _is_outside_party(p)
        ]

    return {"Roles": roles}


@timeit
def get_account_access_key_data(boto3_session: boto3.session.Session, username: str) -> Dict:
    client = boto3_session.client("iam")
    # NOTE we can get away without using a paginator here because users are limited to two access keys
    access_keys: Dict = {}
    try:
        access_keys = client.list_access_keys(UserName=username)
        for access_key in access_keys["AccessKeyMetadata"]:
            last_used = client.get_access_key_last_used(AccessKeyId=access_key.get("AccessKeyId"))
            access_key["LastUsedDate"] = last_used.get("AccessKeyLastUsed", {}).get("LastUsedDate")
            access_key["CreateDate"] = access_key.get("CreateDate")

            current_date = datetime.now(timezone.utc)
            day_difference = (current_date - access_key.get("CreateDate")).days
            access_key["KeyAge"] = f"{day_difference} days"

    except ClientError as e:
        if _is_common_exception(e, username):
            pass
        else:
            logger.warning(
                f"Could not get access key for user {username} due to NoSuchEntityException; skipping.",
            )
    return access_keys


@timeit
def load_users(
    neo4j_session: neo4j.Session,
    users: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_user = """
    UNWIND $DictList AS item
    MERGE (unode:AWSUser{arn: item.arn})
    ON CREATE SET unode:AWSPrincipal, unode.userid = item.userid, unode.firstseen = timestamp(),
    unode.createdate = item.createdate
    SET unode.name = item.username, unode.user_name = item.username,
    unode.consolelink = item.consolelink,
    unode.path = item.path, unode.passwordlastused = item.passwordlastused,
    unode.region = 'global',
    unode.consoleloginenabled = item.consoleloginenabled,
    unode.mfaenabled = item.mfaenabled,
    unode.managed_type = $ManagedType,
    unode.lastupdated = $aws_update_tag
    WITH unode
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(unode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """
    logger.info(f"Loading {len(users)} IAM users.")
    user_rows = [
        {
            "arn": user["Arn"],
            "consolelink": aws_console_link.get_console_link(arn=user["Arn"]),
            "userid": user["UserId"],
            "createdate": str(user["CreateDate"]),
            "username": user["UserName"],
            "path": user["Path"],
            "consoleloginenabled": user.get("consoleLoginEnabled", False),
            "mfaenabled": user.get("MFAEnabled", False),
            "passwordlastused": str(user.get("PasswordLastUsed", "")),
        }
        for user in users
    ]
    load_graph_data(
        neo4j_session,
        ingest_user,
        user_rows,
        ManagedType=MANAGED_TYPE_CUSTOM,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def load_service_accounts(
    neo4j_session: neo4j.Session,
    service_accounts: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_service_account = """
    UNWIND $DictList AS item
    MERGE (sanode:AWSServiceAccount{arn: item.arn})
    ON CREATE SET sanode:AWSPrincipal, sanode.userid = item.userid, sanode.firstseen = timestamp(),
    sanode.createdate = item.createdate
    SET sanode.name = item.username, sanode.user_name = item.username,
    sanode.consolelink = item.consolelink,
    sanode.path = item.path, sanode.passwordlastused = item.passwordlastused,
    sanode.region = 'global',
    sanode.consoleloginenabled = item.consoleloginenabled,
    sanode.mfaenabled = item.mfaenabled,
    sanode.managed_type = $ManagedType,
    sanode.lastupdated = $aws_update_tag
    WITH sanode
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(sanode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """
    logger.info(f"Loading {len(service_accounts)} IAM service accounts.")
    sa_rows = [
        {
            "arn": sa["Arn"],
            "consolelink": aws_console_link.get_console_link(arn=sa["Arn"]),
            "userid": sa["UserId"],
            "createdate": str(sa["CreateDate"]),
            "username": sa["UserName"],
            "path": sa["Path"],
            "consoleloginenabled": sa.get("consoleLoginEnabled", False),
            "mfaenabled": sa.get("MFAEnabled", False),
            "passwordlastused": str(sa.get("PasswordLastUsed", "")),
        }
        for sa in service_accounts
    ]
    load_graph_data(
        neo4j_session,
        ingest_service_account,
        sa_rows,
        ManagedType=MANAGED_TYPE_CUSTOM,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


def _is_service_account(user: Dict) -> bool:
    """
    Determine if an IAM user should be classified as a service account.
    A service account is an IAM user that has no console login enabled
    AND has never used a password (PasswordLastUsed is empty or null).
    """
    console_login_enabled = user.get("consoleLoginEnabled", False)
    password_last_used = user.get("PasswordLastUsed")
    # If no console login and password was never used, treat as service account
    return not console_login_enabled and (not password_last_used or str(password_last_used) == "")


@timeit
def load_policies_for_account(
    neo4j_session: neo4j.Session,
    policies_list: List[Dict],
    current_aws_account_id: str,
    update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_policies_for_account_tx, policies_list, current_aws_account_id, update_tag)


@timeit
def _load_policies_for_account_tx(
    tx: neo4j.Transaction,
    policies_list: List[Dict],
    current_aws_account_id: str,
    update_tag: int,
) -> None:
    ingest_policies = """
    UNWIND $policies_list AS policy
        MERGE (p:AWSPolicy{id: policy.id})
        ON CREATE SET
            p.firstseen = timestamp()
        SET
            p.name = policy.PolicyName,
            p.type = $policy_type,
            p.policy_id = policy.PolicyId,
            p.arn = policy.Arn,
            p.default_version_id = policy.DefaultVersionId,
            p.is_attachable = policy.IsAttachable,
            p.region = $region,
            p.consolelink = policy.consolelink,
            p.managed_type = coalesce(policy.managed_type, CASE WHEN policy.Arn =~ $aws_managed_policy_arn_pattern THEN 'predefined' ELSE 'custom' END),
            p.lastupdated = $update_tag
        WITH p
            MATCH (i:AWSAccount{id: $AWS_ACCOUNT_ID})
            MERGE (i)-[r:RESOURCE]->(p)
            ON CREATE SET
                r.firstseen = timestamp()
            SET
                r.lastupdated = $update_tag
    """

    PAGE_SIZE = 500
    total = len(policies_list)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE
    logger.info(f"Loading {total} policies in {total_pages} pages (page size: {PAGE_SIZE}).")
    for i in range(0, total, PAGE_SIZE):
        page = policies_list[i:i + PAGE_SIZE]
        page_num = (i // PAGE_SIZE) + 1
        logger.info(f"Loading policies page {page_num}/{total_pages} ({len(page)} items).")
        tx.run(
            ingest_policies,
            policies_list=page,
            AWS_ACCOUNT_ID=current_aws_account_id,
            policy_type=PolicyType.managed.value,
            region="global",
            update_tag=update_tag,
            aws_managed_policy_arn_pattern=_AWS_MANAGED_POLICY_ARN_PATTERN,
        )


@timeit
def load_groups(
    neo4j_session: neo4j.Session,
    groups: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_group = """
    UNWIND $DictList AS item
    MERGE (gnode:AWSGroup{arn: item.arn})
    ON CREATE SET gnode.groupid = item.groupid, gnode.firstseen = timestamp(), gnode.createdate = item.createdate
    SET gnode:AWSPrincipal, gnode.name = item.groupname, gnode.path = item.path,
    gnode.region = 'global',
    gnode.consolelink = item.consolelink,
    gnode.managed_type = $ManagedType,
    gnode.lastupdated = $aws_update_tag
    WITH gnode
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(gnode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """
    logger.info(f"Loading {len(groups)} IAM groups to the graph.")
    group_rows = [
        {
            "arn": group["Arn"],
            "consolelink": aws_console_link.get_console_link(arn=group["Arn"]),
            "groupid": group["GroupId"],
            "createdate": str(group["CreateDate"]),
            "groupname": group["GroupName"],
            "path": group["Path"],
        }
        for group in groups
    ]
    load_graph_data(
        neo4j_session,
        ingest_group,
        group_rows,
        ManagedType=MANAGED_TYPE_CUSTOM,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


def _parse_principal_entries(principal: Dict | str) -> List[Tuple[Any, Any]]:
    """
    Returns a list of tuples of the form (principal_type, principal_value)
    e.g. [('AWS', 'example-role-name'), ('Service', 'example-service')]
    """
    # IAM allows the scalar form "Principal": "*", which means the same as {"AWS": "*"}.
    if isinstance(principal, str):
        principal = {"AWS": principal}
    principal_entries = []
    for principal_type in principal:
        principal_values = principal[principal_type]
        if not isinstance(principal_values, list):
            principal_values = [principal_values]
        for principal_value in principal_values:
            principal_entries.append((principal_type, principal_value))
    return principal_entries


@timeit
def load_roles(
    neo4j_session: neo4j.Session,
    roles: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_role = """
    UNWIND $DictList AS item
    MERGE (rnode:AWSRole{arn: item.arn})
    ON CREATE SET rnode:AWSPrincipal, rnode.roleid = item.roleid, rnode.firstseen = timestamp(),
    rnode.region = 'global',
    rnode.createdate = item.createdate
    SET rnode.name = item.rolename, rnode.path = item.path,
    rnode.consolelink = item.consolelink,
    rnode.lastuseddate = item.lastuseddate, rnode.lastusedregion = item.lastusedregion,
    rnode.is_service_role = item.is_service_role,
    rnode.is_sso_reserved_role = item.is_sso_reserved_role,
    rnode.type = item.type,
    rnode.managed_type = item.managed_type,
    rnode.trust_open_to = item.trust_open_to
    SET rnode.lastupdated = $aws_update_tag
    WITH rnode
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(rnode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    ingest_policy_statement = """
    UNWIND $DictList AS item
    MERGE (spnnode:AWSPrincipal{arn: item.spn_arn})
    ON CREATE SET spnnode.firstseen = timestamp()
    SET spnnode.lastupdated = $aws_update_tag, spnnode.type = item.spn_type
    WITH spnnode, item
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(role:AWSRole{arn: item.role_arn})
    MERGE (role)-[r:TRUSTS_AWS_PRINCIPAL]->(spnnode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    # One AWSExternalPrincipal per principal, shared by every tenant whose roles trust it: it holds only
    # global facts. access_type (CrossAccount when the principal's account is in the role's organization,
    # else ThirdParty) depends on the tenant, so it is on the trust edge only; inventory-sync-aws reads it there.
    # org_management_account is per tenant too: true when the principal's account manages the role's organization.
    # principal_type is the trust policy's key for the principal (AWS, Service, Federated, CanonicalUser), so
    # readers can tell services and identity providers from accounts. It rides on the edge with access_type.
    # trust_* summarize the trust policy for that principal (effect, required ExternalId / organization / source
    # account, OIDC audience and subject, other condition keys); see _trust_conditions_by_principal.
    ingest_external_account_principals = """
    UNWIND $DictList AS item
    MERGE (epnode:AWSExternalPrincipal{principal: item.principal})
    ON CREATE SET epnode.firstseen = timestamp()
    SET epnode.lastupdated = $aws_update_tag,
    epnode.account_id = item.account_id
    WITH epnode, item
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(role:AWSRole{arn: item.role_arn})
    MERGE (role)-[r:TRUSTS_AWS_PRINCIPAL]->(epnode)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag, r.access_type = item.access_type, r.principal_type = item.principal_type,
    r.org_management_account = item.org_management_account,
    r.trust_effect = item.trust_effect, r.trust_external_id = item.trust_external_id,
    r.trust_principal_org_id = item.trust_principal_org_id, r.trust_source_account = item.trust_source_account,
    r.trust_oidc_audience = item.trust_oidc_audience, r.trust_oidc_subject = item.trust_oidc_subject,
    r.trust_condition_keys = item.trust_condition_keys
    """

    # Trust conditions are summarized only on the external-principal edge (trust_*); TODO for the other principals.
    logger.info(f"Loading {len(roles)} IAM roles to the graph.")
    role_rows = [
        {
            "arn": role["Arn"],
            "consolelink": aws_console_link.get_console_link(arn=role["Arn"]),
            "roleid": role.get("RoleId", None),
            "createdate": str(role["CreateDate"]),
            "rolename": role["RoleName"],
            "path": role["Path"],
            "is_service_role": role.get("isServiceRole", False),
            "is_sso_reserved_role": role.get("isSSOReservedRole", False),
            "type": role.get("type", None),
            "managed_type": role.get("type") if role.get("type") in (MANAGED_TYPE_PREDEFINED, MANAGED_TYPE_CUSTOM)
            else _aws_role_managed_type(role.get("Path", "")),
            "lastuseddate": role["RoleLastUsed"].get("LastUsedDate") if "RoleLastUsed" in role else None,
            "lastusedregion": role["RoleLastUsed"].get("Region") if "RoleLastUsed" in role else None,
            "trust_open_to": role.get("TrustOpenTo"),
        }
        for role in roles
    ]
    load_graph_data(
        neo4j_session,
        ingest_role,
        role_rows,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )

    external_principal_rows = [
        {
            "principal": external_principal.get("principal"),
            "access_type": external_principal.get("access_type"),
            "account_id": external_principal.get("account_id"),
            "org_management_account": external_principal.get("org_management_account", False),
            "principal_type": external_principal.get("principal_type"),
            "trust_effect": external_principal.get("trust_effect"),
            "trust_external_id": external_principal.get("trust_external_id"),
            "trust_principal_org_id": external_principal.get("trust_principal_org_id"),
            "trust_source_account": external_principal.get("trust_source_account"),
            "trust_oidc_audience": external_principal.get("trust_oidc_audience"),
            "trust_oidc_subject": external_principal.get("trust_oidc_subject"),
            "trust_condition_keys": external_principal.get("trust_condition_keys"),
            "role_arn": role["Arn"],
        }
        for role in roles
        for external_principal in role["ExternalAccountPrincipals"]
    ]
    load_graph_data(
        neo4j_session,
        ingest_external_account_principals,
        external_principal_rows,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )

    trust_principal_rows = [
        {
            "spn_arn": principal_value,
            "spn_type": principal_type,
            "role_arn": role["Arn"],
        }
        for role in roles
        for statement in _trust_statements(role)
        for principal_type, principal_value in _parse_principal_entries(statement["Principal"])
    ]
    load_graph_data(
        neo4j_session,
        ingest_policy_statement,
        trust_principal_rows,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def load_group_memberships(
    neo4j_session: neo4j.Session, group_memberships: Dict, current_aws_account_id: str, aws_update_tag: int,
) -> None:
    # A group's members are users of the group's own account.
    ingest_membership = """
    UNWIND $DictList AS item
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(group:AWSGroup{arn: item.group_arn})
    WITH aa, group, item
    MATCH (aa)-[:RESOURCE]->(user:AWSPrincipal{arn: item.principal_arn})
    WHERE user:AWSUser OR user:AWSServiceAccount
    MERGE (user)-[r:MEMBER_AWS_GROUP]->(group)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH user, group
    MATCH (group)-[:POLICY]->(policy:AWSPolicy)
    MERGE (user)-[r2:POLICY]->(policy)
    SET r2.lastupdated = $aws_update_tag
    """

    membership_rows = [
        {"group_arn": group_arn, "principal_arn": info["Arn"]}
        for group_arn, membership_data in group_memberships.items()
        for info in membership_data.get("Users", [])
    ]
    load_graph_data(
        neo4j_session, ingest_membership, membership_rows, aws_update_tag=aws_update_tag,
        AWS_ACCOUNT_ID=current_aws_account_id,
    )


@timeit
def get_policies_for_principal(neo4j_session: neo4j.Session, principal_arn: str) -> Dict:
    get_policy_query = """
    MATCH
    (principal:AWSPrincipal{arn:$Arn})-[:POLICY]->
    (policy:AWSPolicy)-[:STATEMENT]->
    (statements:AWSPolicyStatement)
    RETURN
    DISTINCT policy.id AS policy_id,
    COLLECT(DISTINCT statements) AS statements
    """
    results = neo4j_session.execute_read(
        read_list_of_dicts_tx,
        get_policy_query,
        Arn=principal_arn,
    )
    policies = {r["policy_id"]: parse_statement_node(r["statements"]) for r in results}
    return policies


@timeit
def sync_assumerole_relationships(
    neo4j_session: neo4j.Session,
    current_aws_account_id: str,
    aws_update_tag: str,
    common_job_parameters: Dict,
) -> None:
    # Must be called after load_role
    # Computes and syncs the STS_ASSUME_ROLE allow relationship
    logger.info("Syncing assume role mappings for account '%s'.", current_aws_account_id)
    query_potential_matches = """
    MATCH (:AWSAccount{id:$AccountId})-[:RESOURCE]->(target:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(source:AWSPrincipal)
    WHERE NOT source.arn ENDS WITH 'root'
    AND NOT source.type = 'Service'
    AND NOT source.type = 'Federated'
    RETURN target.arn AS target_arn,
    source.arn AS source_arn
    """

    ingest_policies_assume_role = """
    UNWIND $DictList AS item
    MATCH (source:AWSPrincipal{arn: item.source_arn})
    WITH source, item
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(role:AWSRole{arn: item.target_arn})
    WITH role, source
    MERGE (source)-[r:STS_ASSUMEROLE_ALLOW]->(role)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    results = neo4j_session.execute_read(
        read_list_of_dicts_tx,
        query_potential_matches,
        AccountId=current_aws_account_id,
    )
    potential_matches = [(r["source_arn"], r["target_arn"]) for r in results]
    allowed_rows = [
        {"source_arn": source_arn, "target_arn": target_arn}
        for source_arn, target_arn in potential_matches
        if principal_allowed_on_resource(
            get_policies_for_principal(neo4j_session, source_arn), target_arn, ["sts:AssumeRole"],
        )
    ]
    load_graph_data(
        neo4j_session, ingest_policies_assume_role, allowed_rows, aws_update_tag=aws_update_tag,
        AWS_ACCOUNT_ID=current_aws_account_id,
    )
    run_cleanup_job(
        "aws_import_roles_policy_cleanup.json",
        neo4j_session,
        common_job_parameters,
    )


@timeit
def load_user_access_keys(
    neo4j_session: neo4j.Session,
    user_access_keys: Dict,
    aws_update_tag: int,
    consolelink: str,
) -> None:
    # Ref to rotatedate - https://aws.amazon.com/blogs/security/how-to-rotate-access-keys-for-iam-users/
    # To rotate key there is no option in aws. we need to create new and delete existing key that's why rotatedate same as createdate
    # TODO change the node label to reflect that this is a user access key, not an account access key
    ingest_account_key = """
    UNWIND $DictList AS item
    MATCH (user:AWSPrincipal{arn: item.arn})
    WHERE user:AWSUser OR user:AWSServiceAccount
    WITH user, item
    MERGE (key:AccountAccessKey{accesskeyid: item.accesskeyid})
    ON CREATE SET key.firstseen = timestamp(),
    key.region = 'global',
    key.createdate = item.createdate,
    key.rotatedate = item.createdate
    SET key.status = item.status,
    key.consolelink = $consolelink,
    key.keyage = item.keyage,
    key.lastuseddate = item.lastuseddate,
    key.lastupdated = $aws_update_tag
    WITH user,key
    MERGE (user)-[r:AWS_ACCESS_KEY]->(key)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    access_key_rows = [
        {
            "arn": arn,
            "accesskeyid": key["AccessKeyId"],
            "lastuseddate": str(key.get("LastUsedDate", "")),
            "createdate": str(key.get("CreateDate", "")),
            "keyage": str(key.get("KeyAge", "")),
            "status": key["Status"],
        }
        for arn, access_keys in user_access_keys.items()
        for key in access_keys["AccessKeyMetadata"]
        if key.get("AccessKeyId")
    ]
    load_graph_data(
        neo4j_session, ingest_account_key, access_key_rows,
        consolelink=consolelink, aws_update_tag=aws_update_tag,
    )


def ensure_list(obj: Any) -> List[Any]:
    if not isinstance(obj, list):
        obj = [obj]
    return obj


def _transform_policy_statements(statements: Any, policy_id: str) -> List[Dict]:
    count = 1
    if not isinstance(statements, list):
        statements = [statements]
    for stmt in statements:
        if "Sid" not in stmt:
            statement_id = count
            count += 1
        else:
            statement_id = stmt["Sid"]
        stmt["id"] = f"{policy_id}/statement/{statement_id}"
        if "Resource" in stmt:
            stmt["Resource"] = ensure_list(stmt["Resource"])
        if "Action" in stmt:
            stmt["Action"] = ensure_list(stmt["Action"])
        if "NotAction" in stmt:
            stmt["NotAction"] = ensure_list(stmt["NotAction"])
        if "NotResource" in stmt:
            stmt["NotResource"] = ensure_list(stmt["NotResource"])
        if "Condition" in stmt:
            stmt["Condition"] = json.dumps(ensure_list(stmt["Condition"]))
    return statements


def transform_policy_data(policy_map: Dict, policy_type: str, current_aws_account_id: str) -> None:
    for principal_arn, policy_statement_map in policy_map.items():
        logger.debug(f"Transforming IAM {policy_type} policies for principal {principal_arn}")
        for policy_key, statements in policy_statement_map.items():
            policy_id = transform_policy_id(
                current_aws_account_id,
                policy_type,
                policy_key,
            )
            policy_statement_map[policy_key] = _transform_policy_statements(statements, policy_id)


def transform_policy_id(current_aws_account_id: str, policy_type: str, name: str) -> str:
    return f"{current_aws_account_id}/{policy_type}_policy/{name}"


def _load_policy_tx(
    tx: neo4j.Transaction,
    policy_id: str,
    policy_name: str,
    policy_type: str,
    principal_arn: str,
    current_aws_account_id: str,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    ingest_policy = """
    MERGE (policy:AWSPolicy{id: $PolicyId})
    ON CREATE SET
    policy.firstseen = timestamp(),
    policy.type = $PolicyType,
    policy.region = $region,
    policy.name = $PolicyName,
    policy.arn = $PolicyArn,
    policy.managed_type = $ManagedType
    SET policy.lastupdated = $aws_update_tag, policy.consolelink = $consolelink
    WITH policy
    MATCH (principal:AWSPrincipal{arn: $PrincipalArn})
    MERGE (policy) <-[r:POLICY]-(principal)
    SET r.lastupdated = $aws_update_tag
    """
    if policy_type == PolicyType.managed.value:
        ingest_policy = """
        MERGE (policy:AWSPolicy{id: $PolicyId})
        ON CREATE SET
        policy.firstseen = timestamp()
        SET
        policy.lastupdated = $aws_update_tag
        WITH policy
        MATCH (principal:AWSPrincipal{arn: $PrincipalArn})
        MERGE (policy) <-[r:POLICY]-(principal)
        SET r.lastupdated = $aws_update_tag
        """

    policy = policy_name.split("/")[-1]
    policy_arn = f"arn:{partition}:iam::{current_aws_account_id}:policy/{policy}"
    # Same rule as load_policy_data: an inline policy shows on its IAM principal's page.
    consolelink = aws_console_link.get_console_link(arn=principal_arn) if ":iam::" in principal_arn else None

    tx.run(
        ingest_policy,
        PolicyId=policy_id,
        PolicyName=policy_name,
        PolicyType=policy_type,
        PrincipalArn=principal_arn,
        consolelink=consolelink,
        PolicyArn=policy_arn,
        ManagedType=MANAGED_TYPE_CUSTOM,
        region="global",
        aws_update_tag=aws_update_tag,
    )

    ingest_sso_policy = """
    MERGE (policy:AWSPolicy{id: $PolicyId})
    ON CREATE SET
    policy.firstseen = timestamp(),
    policy.type = $PolicyType,
    policy.region = $region,
    policy.name = $PolicyName,
    policy.arn = $PolicyArn,
    policy.managed_type = $ManagedType
    SET policy.lastupdated = $aws_update_tag, policy.consolelink = $consolelink
    WITH policy
    MATCH (principal:AWSPrincipal{id: $PrincipalArn})
    MERGE (policy) <-[r:POLICY]-(principal)
    SET r.lastupdated = $aws_update_tag
    """
    if policy_type == PolicyType.managed.value:
        ingest_sso_policy = """
        MERGE (policy:AWSPolicy{id: $PolicyId})
        ON CREATE SET
        policy.firstseen = timestamp()
        SET
        policy.lastupdated = $aws_update_tag
        WITH policy
        MATCH (principal:AWSPrincipal{id: $PrincipalArn})
        MERGE (policy) <-[r:POLICY]-(principal)
        SET r.lastupdated = $aws_update_tag
        """

    tx.run(
        ingest_sso_policy,
        PolicyId=policy_id,
        PolicyName=policy_name,
        PolicyType=policy_type,
        PrincipalArn=principal_arn,
        consolelink=consolelink,
        PolicyArn=policy_arn,
        ManagedType=MANAGED_TYPE_CUSTOM,
        region="global",
        aws_update_tag=aws_update_tag,
    )


@timeit
def load_policy(
    neo4j_session: neo4j.Session,
    policy_id: str,
    policy_name: str,
    policy_type: str,
    principal_arn: str,
    current_aws_account_id: str,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    neo4j_session.execute_write(
        _load_policy_tx,
        policy_id,
        policy_name,
        policy_type,
        principal_arn,
        current_aws_account_id,
        aws_update_tag,
        partition,
    )


@timeit
def load_policy_statements(
    neo4j_session: neo4j.Session,
    policy_id: str,
    policy_name: str,
    statements: Any,
    aws_update_tag: int,
    consolelink: str,
    aws_account_id: str,
) -> None:
    ingest_policy_statement = """
        MATCH (policy:AWSPolicy{id: $PolicyId})
        WHERE EXISTS { (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(:AWSPrincipal)-[:POLICY]->(policy) }
        OR EXISTS {
            (:AWSAccount{id: $AWS_ACCOUNT_ID})<-[:OWNER]-(:AWSOrganization)-[:RESOURCE]->(:AWSPrincipal)
            -[:POLICY]->(policy)
        }
        WITH policy
        UNWIND $Statements as statement_data
        MERGE (statement:AWSPolicyStatement{id: statement_data.id})
        SET
        statement.effect = statement_data.Effect,
        statement.action = statement_data.Action,
        statement.region = $region,
        statement.consolelink = $consolelink,
        statement.notaction = statement_data.NotAction,
        statement.resource = statement_data.Resource,
        statement.notresource = statement_data.NotResource,
        statement.condition = statement_data.Condition,
        statement.sid = statement_data.Sid,
        statement.lastupdated = $aws_update_tag
        MERGE (policy)-[r:STATEMENT]->(statement)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $aws_update_tag
        """
    run_write_query(
        neo4j_session,
        ingest_policy_statement,
        PolicyId=policy_id,
        consolelink=consolelink,
        PolicyName=policy_name,
        Statements=statements,
        region="global",
        AWS_ACCOUNT_ID=aws_account_id,
        aws_update_tag=aws_update_tag,
    )


def _batch_load_policies(
    neo4j_session: neo4j.Session,
    policy_rows: List[Dict],
    policy_type: str,
    aws_update_tag: int,
) -> None:
    """
    Batched equivalent of _load_policy_tx: one UNWIND write linking policies to
    principals matched by arn, and one matching principals by id (SSO principals).
    """
    if policy_type == PolicyType.managed.value:
        create_clause = """
        ON CREATE SET
        policy.firstseen = timestamp()
        """
    else:
        create_clause = """
        ON CREATE SET
        policy.firstseen = timestamp(),
        policy.type = $PolicyType,
        policy.region = 'global',
        policy.name = item.policy_name,
        policy.arn = item.policy_arn,
        policy.managed_type = $ManagedType
        """

    # A managed policy's link is written by sync_policies from its real ARN (AWS-managed policies live
    # under arn:aws:iam::aws:policy/); only an inline policy's link is known here.
    link_clause = "" if policy_type == PolicyType.managed.value else ", policy.consolelink = item.consolelink"
    ingest_policy = f"""
    UNWIND $DictList AS item
    MERGE (policy:AWSPolicy{{id: item.policy_id}})
    {create_clause}
    SET policy.lastupdated = $aws_update_tag{link_clause}
    WITH policy, item
    MATCH (principal:AWSPrincipal{{arn: item.principal_arn}})
    MERGE (policy) <-[r:POLICY]-(principal)
    SET r.lastupdated = $aws_update_tag
    """
    ingest_sso_policy = f"""
    UNWIND $DictList AS item
    MERGE (policy:AWSPolicy{{id: item.policy_id}})
    {create_clause}
    SET policy.lastupdated = $aws_update_tag{link_clause}
    WITH policy, item
    MATCH (principal:AWSPrincipal{{id: item.principal_arn}})
    MERGE (policy) <-[r:POLICY]-(principal)
    SET r.lastupdated = $aws_update_tag
    """
    for query in (ingest_policy, ingest_sso_policy):
        load_graph_data(
            neo4j_session,
            query,
            policy_rows,
            PolicyType=policy_type,
            ManagedType=MANAGED_TYPE_CUSTOM,
            aws_update_tag=aws_update_tag,
        )


def _batch_load_policy_statements(
    neo4j_session: neo4j.Session,
    statement_rows: List[Dict],
    aws_account_id: str,
    aws_update_tag: int,
) -> None:
    """
    Batched equivalent of load_policy_statements: one write for all policies. A statement has no console
    page of its own, so it carries its policy's link.

    A policy has no tenant root of its own (AWS-managed ones are one node for every tenant): statements are
    written only for a policy a principal of this account, or an Identity Center principal of its
    organization, is attached to (_batch_load_policies attaches them just before).
    """
    ingest_policy_statement = """
        UNWIND $DictList AS item
        MATCH (policy:AWSPolicy{id: item.policy_id})
        WHERE EXISTS { (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(:AWSPrincipal)-[:POLICY]->(policy) }
        OR EXISTS {
            (:AWSAccount{id: $AWS_ACCOUNT_ID})<-[:OWNER]-(:AWSOrganization)-[:RESOURCE]->(:AWSPrincipal)
            -[:POLICY]->(policy)
        }
        WITH policy, item
        UNWIND item.statements as statement_data
        MERGE (statement:AWSPolicyStatement{id: statement_data.id})
        SET
        statement.effect = statement_data.Effect,
        statement.action = statement_data.Action,
        statement.region = 'global',
        statement.consolelink = policy.consolelink,
        statement.notaction = statement_data.NotAction,
        statement.resource = statement_data.Resource,
        statement.notresource = statement_data.NotResource,
        statement.condition = statement_data.Condition,
        statement.sid = statement_data.Sid,
        statement.lastupdated = $aws_update_tag
        MERGE (policy)-[r:STATEMENT]->(statement)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $aws_update_tag
        """
    load_graph_data(
        neo4j_session, ingest_policy_statement, statement_rows, AWS_ACCOUNT_ID=aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def load_policy_data(
    neo4j_session: neo4j.Session,
    policy_map: Dict,
    policy_type: str,
    current_aws_account_id: str,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    policy_rows = []
    statement_rows = []
    for principal_arn, policy_list in policy_map.items():
        logger.debug(f"Syncing IAM policies for principal {principal_arn}")
        for policy_name, statements in policy_list.items():
            policy_id = transform_policy_id(current_aws_account_id, policy_type, policy_name)
            policy = policy_name.split("/")[-1]
            # Only inline policies store this arn (ON CREATE); managed ones keep the API's.
            policy_arn = f"arn:{partition}:iam::{current_aws_account_id}:policy/{policy}"
            # Inline policies have no console page of their own; an IAM one shows on its principal's page.
            # An Identity Center permission set's inline policy has no IAM page, so it gets no link.
            is_iam_inline = policy_type == PolicyType.inline.value and ":iam::" in principal_arn
            policy_rows.append({
                "policy_id": policy_id,
                "policy_name": policy_name,
                "principal_arn": principal_arn,
                "policy_arn": policy_arn,
                "consolelink": aws_console_link.get_console_link(arn=principal_arn) if is_iam_inline else None,
            })
            statement_rows.append({"policy_id": policy_id, "statements": statements})

    _batch_load_policies(neo4j_session, policy_rows, policy_type, aws_update_tag)
    _batch_load_policy_statements(neo4j_session, statement_rows, current_aws_account_id, aws_update_tag)


@timeit
def sync_users(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    logger.info("Syncing IAM users for account '%s'.", current_aws_account_id)
    data = get_user_list_data(boto3_session)

    logger.info(f"Total Users: {len(data['Users'])}")

    data = transform_users_data(boto3_session, data["Users"])

    # Split users into human users and service accounts
    human_users = [u for u in data["Users"] if not _is_service_account(u)]
    service_accounts = [u for u in data["Users"] if _is_service_account(u)]

    logger.info(f"Human users: {len(human_users)}, Service accounts: {len(service_accounts)}")

    load_users(neo4j_session, human_users, current_aws_account_id, aws_update_tag)
    load_service_accounts(neo4j_session, service_accounts, current_aws_account_id, aws_update_tag)

    # INFO: This is a temporary solution to skip Loading Policies for Manual runs.
    if common_job_parameters.get("MANUAL_RUN", False) or current_aws_account_id == "934101271236":
        pass

    else:
        sync_user_inline_policies(
            boto3_session, data, neo4j_session, current_aws_account_id, aws_update_tag,
            get_partition_from_params(common_job_parameters),
        )

        sync_user_managed_policies(boto3_session, data, neo4j_session, current_aws_account_id, aws_update_tag)

    run_cleanup_job("aws_import_users_cleanup.json", neo4j_session, common_job_parameters)
    run_cleanup_job("aws_import_service_accounts_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def sync_user_managed_policies(
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    managed_policy_data = get_user_managed_policy_data(boto3_session, data["Users"])
    transform_policy_data(managed_policy_data, PolicyType.managed.value, current_aws_account_id)
    load_policy_data(
        neo4j_session,
        managed_policy_data,
        PolicyType.managed.value,
        current_aws_account_id,
        aws_update_tag,
    )


@timeit
def sync_user_inline_policies(
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    policy_data = get_user_policy_data(boto3_session, data["Users"])
    transform_policy_data(policy_data, PolicyType.inline.value, current_aws_account_id)
    load_policy_data(
        neo4j_session, policy_data, PolicyType.inline.value, current_aws_account_id, aws_update_tag, partition,
    )


@timeit
def sync_groups(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    logger.info("Syncing IAM groups for account '%s'.", current_aws_account_id)
    data = get_group_list_data(boto3_session)

    logger.info(f"Total Groups: {len(data['Groups'])}")

    load_groups(neo4j_session, data["Groups"], current_aws_account_id, aws_update_tag)

    # INFO: This is a temporary solution to skip Loading Policies for manual runs.
    if common_job_parameters.get("MANUAL_RUN", False) or current_aws_account_id == "934101271236":
        pass

    else:
        sync_groups_inline_policies(
            boto3_session, data, neo4j_session, current_aws_account_id, aws_update_tag,
            get_partition_from_params(common_job_parameters),
        )

        sync_group_managed_policies(boto3_session, data, neo4j_session, current_aws_account_id, aws_update_tag)

        # sync_group_service_access_details(boto3_session, data['Groups'], neo4j_session, aws_update_tag)

    run_cleanup_job("aws_import_groups_cleanup.json", neo4j_session, common_job_parameters)


def sync_group_managed_policies(
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    managed_policy_data = get_group_managed_policy_data(boto3_session, data["Groups"])
    transform_policy_data(managed_policy_data, PolicyType.managed.value, current_aws_account_id)
    load_policy_data(
        neo4j_session,
        managed_policy_data,
        PolicyType.managed.value,
        current_aws_account_id,
        aws_update_tag,
    )


def sync_groups_inline_policies(
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    policy_data = get_group_policy_data(boto3_session, data["Groups"])
    transform_policy_data(policy_data, PolicyType.inline.value, current_aws_account_id)
    load_policy_data(
        neo4j_session, policy_data, PolicyType.inline.value, current_aws_account_id, aws_update_tag, partition,
    )


@timeit
def sync_roles(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
    regions: Optional[List[str]] = None,
) -> None:
    logger.info("Syncing IAM roles for account '%s'.", current_aws_account_id)
    data = get_role_list_data(boto3_session)
    data = transform_roles(boto3_session, data["Roles"], common_job_parameters)

    logger.info(f"Total Roles: {len(data['Roles'])}")

    load_roles(neo4j_session, data["Roles"], current_aws_account_id, aws_update_tag)

    # INFO: This is a temporary solution to skip Loading Policies for manual runs.
    if common_job_parameters.get("MANUAL_RUN", False) or current_aws_account_id == "934101271236":
        pass

    else:
        sync_role_inline_policies(
            current_aws_account_id, boto3_session, data, neo4j_session, aws_update_tag,
            get_partition_from_params(common_job_parameters),
        )

        sync_role_managed_policies(current_aws_account_id, boto3_session, data, neo4j_session, aws_update_tag)

        # sync_role_service_access_details(boto3_session, data['Roles'], neo4j_session, aws_update_tag)

    run_cleanup_job("aws_import_roles_cleanup.json", neo4j_session, common_job_parameters)


def sync_role_managed_policies(
    current_aws_account_id: str,
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    aws_update_tag: int,
) -> None:
    logger.info("Syncing IAM role managed policies for account '%s'.", current_aws_account_id)
    managed_policy_data = get_role_managed_policy_data(boto3_session, data["Roles"])
    transform_policy_data(managed_policy_data, PolicyType.managed.value, current_aws_account_id)
    load_policy_data(
        neo4j_session,
        managed_policy_data,
        PolicyType.managed.value,
        current_aws_account_id,
        aws_update_tag,
    )


def sync_role_inline_policies(
    current_aws_account_id: str,
    boto3_session: boto3.session.Session,
    data: Dict,
    neo4j_session: neo4j.Session,
    aws_update_tag: int,
    partition: str = DEFAULT_PARTITION,
) -> None:
    logger.info("Syncing IAM role inline policies for account '%s'.", current_aws_account_id)
    inline_policy_data = get_role_policy_data(boto3_session, data["Roles"])
    transform_policy_data(inline_policy_data, PolicyType.inline.value, current_aws_account_id)
    load_policy_data(
        neo4j_session, inline_policy_data, PolicyType.inline.value, current_aws_account_id, aws_update_tag, partition,
    )


@timeit
def sync_group_memberships(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    logger.info("Syncing IAM group membership for account '%s'.", current_aws_account_id)
    query = (
        "MATCH (group:AWSGroup)<-[:RESOURCE]-(:AWSAccount{id: $AWS_ACCOUNT_ID}) "
        "return group.name as name, group.arn as arn;"
    )
    groups = neo4j_session.execute_read(read_list_of_dicts_tx, query, AWS_ACCOUNT_ID=current_aws_account_id)
    groups_membership = {group["arn"]: get_group_membership_data(boto3_session, group["name"]) for group in groups}
    load_group_memberships(neo4j_session, groups_membership, current_aws_account_id, aws_update_tag)
    run_cleanup_job(
        "aws_import_groups_membership_cleanup.json",
        neo4j_session,
        common_job_parameters,
    )


@timeit
def sync_user_access_keys(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    logger.info("Syncing IAM user access keys for account '%s'.", current_aws_account_id)
    query = "MATCH (user:AWSPrincipal)<-[:RESOURCE]-(:AWSAccount{id: $AWS_ACCOUNT_ID}) WHERE user:AWSUser OR user:AWSServiceAccount return user.name as name"
    result = neo4j_session.execute_read(read_list_of_dicts_tx, query, AWS_ACCOUNT_ID=current_aws_account_id)
    usernames = [r["name"] for r in result]
    partition = get_partition_from_params(common_job_parameters)
    for name in usernames:
        access_keys = get_account_access_key_data(boto3_session, name)
        if access_keys:
            consolelink = aws_console_link.get_console_link(
                arn=f"arn:{partition}:iam::{current_aws_account_id}:access_keys/{name}",
            )
            account_access_keys = {f"arn:{partition}:iam::{current_aws_account_id}:user/{name}": access_keys}
            load_user_access_keys(neo4j_session, account_access_keys, aws_update_tag, consolelink)
    run_cleanup_job(
        "aws_import_account_access_key_cleanup.json",
        neo4j_session,
        common_job_parameters,
    )


def set_used_state(session: neo4j.Session, project_id: str, common_job_parameters: Dict, update_tag: int) -> None:
    session.execute_write(_set_used_state_tx, project_id, common_job_parameters, update_tag)


def _set_used_state_tx(
    tx: neo4j.Transaction,
    project_id: str,
    common_job_parameters: Dict,
    update_tag: int,
) -> None:
    ingest_role_used = """
    MATCH (:AWSAccount{id: $AWS_ID})-[:RESOURCE]->(n:AWSRole)
    WHERE (n)-[:TRUSTS_AWS_PRINCIPAL]->() AND n.lastupdated = $update_tag
    SET n.isUsed = $isUsed
    """

    tx.run(
        ingest_role_used,
        WORKSPACE_ID=common_job_parameters["WORKSPACE_ID"],
        update_tag=update_tag,
        AWS_ID=project_id,
        isUsed=True,
    )

    ingest_entity_used = """
    MATCH (:AWSAccount{id: $AWS_ID})-[:RESOURCE]->(n)
    WHERE ()-[:TRUSTS_AWS_PRINCIPAL]->(n) AND n.lastupdated = $update_tag
    AND (n:AWSUser OR n:AWSGroup OR n:AWSServiceAccount)
    SET n.isUsed = $isUsed
    """

    tx.run(
        ingest_entity_used,
        WORKSPACE_ID=common_job_parameters["WORKSPACE_ID"],
        update_tag=update_tag,
        AWS_ID=project_id,
        isUsed=True,
    )

    ingest_entity_unused = """
    MATCH (:AWSAccount{id: $AWS_ID})-[:RESOURCE]->(n)
    WHERE n.isUsed IS NULL AND n.lastupdated = $update_tag
    AND (n:AWSUser OR n:AWSGroup OR n:AWSRole OR n:AWSServiceAccount)
    SET n.isUsed = $isUsed
    """

    tx.run(
        ingest_entity_unused,
        WORKSPACE_ID=common_job_parameters["WORKSPACE_ID"],
        update_tag=update_tag,
        AWS_ID=project_id,
        isUsed=False,
    )


@timeit
def sync_policies(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    current_aws_account_id: str,
    aws_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    logger.info("Syncing IAM policies for account '%s'.", current_aws_account_id)
    data = get_policies_list_data(boto3_session)

    logger.info(f"Total policies: {len(data)}")

    data = transform_policies_data(current_aws_account_id, data)

    load_policies_for_account(neo4j_session, data, current_aws_account_id, aws_update_tag)

    run_cleanup_job("aws_import_policy_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def sync(
    neo4j_session: neo4j.Session,
    boto3_session: boto3.session.Session,
    regions: List[str],
    current_aws_account_id: str,
    update_tag: int,
    common_job_parameters: Dict,
) -> None:
    tic = time.perf_counter()

    logger.info("Syncing IAM for account '%s', at %s.", current_aws_account_id, tic)
    # This module only syncs IAM information that is in use.
    # As such only policies that are attached to a user, role or group are synced
    sync_users(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters)
    sync_groups(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters)
    sync_roles(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters, regions)
    sync_group_memberships(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters)
    sync_policies(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters)

    # INFO: This is a temporary solution to skip Loading Assume Role relationships, Access Keys and Analysis Jobs for manual runs.
    if common_job_parameters.get("MANUAL_RUN", False) or current_aws_account_id == "934101271236":
        pass

    else:
        sync_assumerole_relationships(neo4j_session, current_aws_account_id, update_tag, common_job_parameters)
        sync_user_access_keys(neo4j_session, boto3_session, current_aws_account_id, update_tag, common_job_parameters)
        set_used_state(neo4j_session, current_aws_account_id, common_job_parameters, update_tag)

    run_cleanup_job("aws_import_principals_cleanup.json", neo4j_session, common_job_parameters)

    toc = time.perf_counter()
    logger.info(f"Time to process IAM: {toc - tic:0.4f} seconds")
