# Used by AWS Lambda & EKS
import json
import logging
import os
import signal
import threading
import time
import uuid
from threading import Thread

from botocore.exceptions import BotoCoreError
from neo4j.exceptions import Neo4jError

import cartography.cli
from cartography.intel.aws.credentials import attach_refresh
from libraries.authlibrary import AuthLibrary
from libraries.authlibrary import AWS_ACCOUNT_ID_PATTERN
from libraries.authlibrary import AWS_REGION_PATTERN
from libraries.authlibrary import COMMON_ROLE_OFF_VALUE
from libraries.authlibrary import COMMON_ROLE_ON_VALUE
from libraries.authlibrary import ENV_CDX_ASSUME_ROLE_DURATION_SECONDS
from libraries.authlibrary import ENV_CDX_AWS_ACCOUNT_ID
from libraries.authlibrary import ENV_CDX_COMMON_ROLE_ALLOWED
from libraries.authlibrary import ENV_CDX_CUSTOMER_CONNECTION_ROLE_PREFIX
from libraries.authlibrary import ENV_CDX_ROLE_SESSION_NAME
from libraries.authlibrary import ENV_CDX_STS_REGION
from libraries.authlibrary import IAM_ROLE_NAME_PATTERN
from libraries.authlibrary import MAX_CHAINED_ASSUME_ROLE_SECONDS
from libraries.authlibrary import MIN_ASSUME_ROLE_SECONDS
from libraries.authlibrary import ROLE_SESSION_NAME_PATTERN
from libraries.snslibrary import SNSLibrary
from libraries.sqslibrary import SQSLibrary
from utils.context import AppContext
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError
from utils.errors import CdxConfigError
from utils.errors import CdxRoleError
from utils.errors import ServerError
from utils.logger import get_logger
from utils.requestheaders import get_header
from utils.requestheaders import HEADER_AWS_CDX_CUSTOMER_ASSUME_ROLE_ARN
from utils.requestheaders import HEADER_AWS_EXTERNAL_ID
from utils.requestheaders import HEADER_AWS_EXTERNAL_ROLE_ARN
from utils.requestheaders import HEADER_AWS_LOGGING_ACCOUNT_CDX_CUSTOMER_ASSUME_ROLE_ARN
from utils.requestheaders import HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ID
from utils.requestheaders import HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ROLE_ARN
from utils.requestheaders import HEADER_AZURE_AUTH_MODE
from utils.requestheaders import HEADER_AZURE_REFRESH_TOKEN

app_init = None
context = None
shutdown_event = threading.Event()


def handle_sigterm(signum, frame):
    shutdown_event.set()


def current_config(env):
    return "config/production.json" if env == "PRODUCTION" else "config/default.json"


def read_env(name: str) -> str:
    """Trimmed value of an env var, or "" when it is unset."""
    return os.environ.get(name, "").strip()


def log_bad_setting(context, name: str, effect: str):
    """Log a missing or invalid setting once, at ERROR, naming its env var (never its value)."""
    context.logger.error(f"{name} is missing or invalid: {effect}", extra={"env_var": name})


def read_valid_setting(context, name: str, pattern, effect: str) -> str:
    """Value of env var `name` when it fully matches `pattern`, else "" with one ERROR naming the variable."""
    value = read_env(name)
    if pattern.fullmatch(value):
        return value
    log_bad_setting(context, name, effect)
    return ""


def read_common_role_allowed(context) -> bool:
    """CDX_COMMON_ROLE_ALLOWED: the cutover switch for the common role.

    Only the literal "false" (trimmed, any case) turns the common role off, so a typo keeps today's path.
    Anything but "true" or "false", unset included, is logged at ERROR: a mistyped cutover must be visible.
    """
    value = read_env(ENV_CDX_COMMON_ROLE_ALLOWED).lower()
    if value not in (COMMON_ROLE_ON_VALUE, COMMON_ROLE_OFF_VALUE):
        log_bad_setting(context, ENV_CDX_COMMON_ROLE_ALLOWED, 'common role stays allowed (only "false" turns it off)')
    return value != COMMON_ROLE_OFF_VALUE


def read_assume_role_duration_seconds(context):
    """CDX_ASSUME_ROLE_DURATION_SECONDS for both hops: an integer within the STS role-chaining bounds, else None."""
    raw = read_env(ENV_CDX_ASSUME_ROLE_DURATION_SECONDS)
    if raw.isascii() and raw.isdigit() and MIN_ASSUME_ROLE_SECONDS <= int(raw) <= MAX_CHAINED_ASSUME_ROLE_SECONDS:
        return int(raw)
    log_bad_setting(context, ENV_CDX_ASSUME_ROLE_DURATION_SECONDS, "every assume-role is refused")
    return None


def set_cdx_role_config(context):
    """Read and validate the per-connection role settings once, at cold start (see AuthLibrary).

    Every value comes from the deploy env; none falls back to a value in code or is derived from another
    setting. A missing or invalid value is logged once here at ERROR, naming its env var, and fails closed:
    - CDX_AWS_ACCOUNT_ID, CDX_CUSTOMER_CONNECTION_ROLE_PREFIX: "", so every connection role is rejected.
    - CDX_ASSUME_ROLE_DURATION_SECONDS, CDX_ROLE_SESSION_NAME, CDX_STS_REGION: None / "", so every assume-role
      is refused.
    Each refusal is a CdxConfigError naming the variable; process_request lets it through, so the message is
    redelivered instead of consumed.
    """
    rejected = "every connection role will be rejected"
    refused = "every assume-role is refused"
    context.common_role_allowed = read_common_role_allowed(context)
    context.cdx_aws_account_id = read_valid_setting(context, ENV_CDX_AWS_ACCOUNT_ID, AWS_ACCOUNT_ID_PATTERN, rejected)
    context.cdx_connection_role_prefix = read_valid_setting(
        context, ENV_CDX_CUSTOMER_CONNECTION_ROLE_PREFIX, IAM_ROLE_NAME_PATTERN, rejected,
    )
    context.assume_role_duration_seconds = read_assume_role_duration_seconds(context)
    context.cdx_role_session_name = read_valid_setting(
        context, ENV_CDX_ROLE_SESSION_NAME, ROLE_SESSION_NAME_PATTERN, refused,
    )
    context.sts_region = read_valid_setting(context, ENV_CDX_STS_REGION, AWS_REGION_PATTERN, refused)
    context.logger.info(
        "Cloudanix role settings",
        extra={
            "common_role_allowed": context.common_role_allowed,
            "cdx_aws_account_id": context.cdx_aws_account_id,
            "cdx_connection_role_prefix": context.cdx_connection_role_prefix,
            "assume_role_duration_seconds": context.assume_role_duration_seconds,
            "cdx_role_session_name": context.cdx_role_session_name,
            "sts_region": context.sts_region,
        },
    )


def set_cross_account_role(context):
    context.cross_account_role_arn = os.environ.get("CDX_CROSS_ACCOUNT_ROLE_ARN", "")
    set_cdx_role_config(context)
    context.neo4j_uri = os.environ["CDX_APP_NEO4J_URI"]
    context.neo4j_user = os.environ["CDX_APP_NEO4J_USER"]
    context.neo4j_pwd = os.environ["CDX_APP_NEO4J_PWD"]
    context.neo4j_connection_lifetime = 200


def init_app(ctx):
    global app_init, context

    context = AppContext(
        region=os.environ["CDX_DEFAULT_REGION"],
        log_level=os.environ["CDX_LOG_LEVEL"],
        app_env=os.environ["CDX_APP_ENV"],
    )
    context.logger = get_logger(context.log_level)

    decrypted_value = ""

    # Read from config files in the project
    with open(current_config(context.app_env)) as f:
        decrypted_value = f.read()

    # Cloudanix AWS AccountID
    if ctx:
        context.aws_account_id = ctx.invoked_function_arn.split(":")[4]

    context.parse(decrypted_value)

    set_cross_account_role(context)

    app_init = True


def process_request(context, args, retry=0):
    try:
        context.logger.info(
            f"request - {args.get('templateType')} - {args.get('sessionString')} - {args.get('eventId')} - {args.get('workspace')}",
        )

        svcs = []
        for svc in args.get("services", []):
            page = svc.get("pagination", {}).get("pageSize")
            if page:
                svc["pagination"]["pageSize"] = 10000

            svcs.append(svc)

        # Connect to Data Center Specific database
        request_data_center = args.get("dc", "US")
        if request_data_center == "US":
            context.neo4j_uri = os.environ["CDX_APP_NEO4J_URI"]
            context.neo4j_user = os.environ["CDX_APP_NEO4J_USER"]
            context.neo4j_pwd = os.environ["CDX_APP_NEO4J_PWD"]

        elif request_data_center == "IN":
            context.neo4j_uri = os.environ["CDX_IN_APP_NEO4J_URI"]
            context.neo4j_user = os.environ["CDX_IN_APP_NEO4J_USER"]
            context.neo4j_pwd = os.environ["CDX_IN_APP_NEO4J_PWD"]

        elif request_data_center == "EW1":
            context.neo4j_uri = os.environ["CDX_EW1_APP_NEO4J_URI"]
            context.neo4j_user = os.environ["CDX_EW1_APP_NEO4J_USER"]
            context.neo4j_pwd = os.environ["CDX_EW1_APP_NEO4J_PWD"]

        else:
            context.neo4j_uri = os.environ["CDX_APP_NEO4J_URI"]
            context.neo4j_user = os.environ["CDX_APP_NEO4J_USER"]
            context.neo4j_pwd = os.environ["CDX_APP_NEO4J_PWD"]

        if args.get("templateType") == "AWSINVENTORYVIEWS":
            creds = None
            try:
                creds = get_auth_creds(context, args)
                attach_refresh(creds, lambda: get_auth_creds(context, args))

            except CdxConfigError:
                # Our deployment is wrong, not this request: raise, so the message stays on the queue.
                raise

            except Exception as e:
                report_auth_failure(context, args, e)

                sns_helper = SNSLibrary(context)
                result_topic = auth_failure_result_topic(args)
                if result_topic:
                    payload = {
                        "status": "failure",
                        # Like the success payload: the consumer reads the identifiers from params.
                        "params": args.get("params") or {
                            "sessionString": args.get("sessionString"),
                            "eventId": args.get("eventId"),
                            "templateType": args.get("templateType"),
                            "workspace": args.get("workspace"),
                        },
                        "sessionString": args.get("sessionString"),
                        "eventId": args.get("eventId"),
                        "templateType": args.get("templateType"),
                        "workspace": args.get("workspace"),
                        "actions": args.get("actions"),
                        "resultTopic": args.get("resultTopic"),
                        "requestTopic": args.get("requestTopic"),
                        "identityStoreIdentifier": args.get("identityStoreIdentifier"),
                        "partial": args.get("partial", False),
                        "manualRun": args.get("manualRun", False),
                        "inventoryReturn": args.get("inventoryReturn", False),
                        "services": args.get("services"),
                        "dc": args.get("dc"),
                        "error": str(e),
                    }
                    status = sns_helper.publish(
                        json.dumps(payload),
                        result_topic,
                    )
                    context.logger.debug(
                        f"result published to SNS with status: {status}",
                    )

                return

            body = {
                "credentials": creds,
                "neo4j": {
                    "uri": context.neo4j_uri,
                    "user": context.neo4j_user,
                    "pwd": context.neo4j_pwd,
                    "connection_lifetime": int(context.neo4j_connection_lifetime),
                },
                "logging": {
                    "mode": "verbose",
                },
                "params": {
                    "sessionString": args.get("sessionString"),
                    "eventId": args.get("eventId"),
                    "templateType": args.get("templateType"),
                    "regions": args.get("regions"),
                    "workspace": args.get("workspace"),
                    "actions": args.get("actions"),
                    "resultTopic": args.get("resultTopic"),
                    "requestTopic": args.get("requestTopic"),
                    "iamEntitlementRequestTopic": args.get(
                        "iamEntitlementRequestTopic",
                    ),
                    "identityStoreIdentifier": args.get("identityStoreIdentifier"),
                    "partial": args.get("partial", False),
                    "manualRun": args.get("manualRun", False),
                    "groups": args.get("groups"),
                    "inventoryReturn": args.get("inventoryReturn", False),
                    "services": args.get("services"),
                    "dc": args.get("dc"),
                    "defaultRegion": args.get("primaryRegion", None),
                },
                "services": svcs,
                "updateTag": args.get("runTimestamp"),
                "refreshEntitlements": args.get("refreshEntitlements"),
                "identityStoreRegion": args.get("identityStoreRegion"),
                "internalAccounts": args.get("internalAccounts"),
                "awsExcludedRegions": context.aws_excluded_regions,
            }

            resp = cartography.cli.run_aws(body)

        elif args.get("templateType") == "AZUREINVENTORYVIEWS":
            body = {
                "azure": {
                    "client_id": os.environ.get("CDX_AZURE_CLIENT_ID"),
                    "client_secret": os.environ.get("CDX_AZURE_CLIENT_SECRET"),
                    "redirect_uri": os.environ.get("CDX_AZURE_REDIRECT_URI"),
                    "subscription_id": args.get("workspace", {}).get("account_id"),
                    "tenant_id": args.get("tenantId"),
                    "refresh_token": get_header(args, HEADER_AZURE_REFRESH_TOKEN) or args.get("refreshToken"),
                    "graph_scope": os.environ.get("CDX_AZURE_GRAPH_SCOPE"),
                    "azure_scope": os.environ.get("CDX_AZURE_AZURE_SCOPE"),
                    "default_graph_scope": os.environ.get(
                        "CDX_AZURE_DEFAULT_GRAPH_SCOPE",
                    ),
                    "vault_scope": os.environ.get("CDX_AZURE_KEY_VAULT_SCOPE"),
                },
                "neo4j": {
                    "uri": context.neo4j_uri,
                    "user": context.neo4j_user,
                    "pwd": context.neo4j_pwd,
                    "connection_lifetime": 200,
                },
                "logging": {
                    "mode": "verbose",
                },
                "params": {
                    "sessionString": args.get("sessionString"),
                    "eventId": args.get("eventId"),
                    "templateType": args.get("templateType"),
                    "workspace": args.get("workspace"),
                    "groups": args.get("groups"),
                    "subscriptions": args.get("subscriptions"),
                    "actions": args.get("actions"),
                    "resultTopic": args.get("resultTopic"),
                    "requestTopic": args.get("requestTopic"),
                    "partial": args.get("partial"),
                    "manualRun": args.get("manualRun"),
                    "services": args.get("services"),
                    "defaultSubscription": args.get("defaultSubscription"),
                    "authMode": get_header(args, HEADER_AZURE_AUTH_MODE) or "user_impersonation",
                },
                "services": svcs,
                "updateTag": args.get("runTimestamp"),
            }

            resp = cartography.cli.run_azure(body)

        if resp.get("status", "") == "success":
            if resp.get("pagination", None):
                services = []
                for service, pagination in resp.get("pagination", {}).items():
                    if pagination.get("hasNextPage", False):
                        services.append(
                            {
                                "name": service,
                                "pagination": {
                                    "pageSize": pagination.get("pageSize", 1),
                                    "pageNo": pagination.get("pageNo", 0) + 1,
                                },
                            },
                        )
                if len(services) > 0:
                    resp["services"] = services
                else:
                    del resp["updateTag"]
                del resp["pagination"]

            context.logger.debug("successfully processed cartography", extra=request_log_context(args))

        else:
            context.logger.info(f"failed to process cartography: {resp['message']}")

        publish_response(context, body, resp, args)

        context.logger.debug(
            f"inventory sync aws response - {args['eventId']}: {resp.get('status')}",
        )
    except Neo4jError as e:
        context.logger.error(
            f"Neo4j Error. Retry - {retry} ",
            extra={
                "error": str(e),
                **request_log_context(args),
            },
        )
        retry += 1
        if retry < 2:
            time.sleep(60)
            process_request(context, args, retry)


def publish_response(context, body, resp, args):
    if context.app_env != "PRODUCTION":
        try:
            with open("response.json", "w") as outfile:
                json.dump(resp, outfile, indent=2)

        except Exception as e:
            context.logger.error(f"Failed to write to file: {e}")

    else:
        template_type = body.get("params", {}).get("templateType", "")

        if template_type == "AWSINVENTORYVIEWS":
            # AWS-specific payload
            payload = {
                "status": resp["status"],
                "params": body["params"],
                "sessionString": body.get("params", {}).get("sessionString"),
                "eventId": body.get("params", {}).get("eventId"),
                "templateType": body.get("params", {}).get("templateType"),
                "workspace": body.get("params", {}).get("workspace"),
                "actions": body.get("params", {}).get("actions"),
                "resultTopic": body.get("params", {}).get("resultTopic"),
                "requestTopic": body.get("params", {}).get("requestTopic"),
                "identityStoreIdentifier": body.get("params", {}).get(
                    "identityStoreIdentifier",
                ),
                "partial": body.get("params", {}).get("partial"),
                "manualRun": body.get("params", {}).get("manualRun"),
                "externalRoleArn": body.get("externalRoleArn"),
                "externalId": body.get("externalId"),
                "response": resp,
                "services": body.get("params", {}).get("services"),
                "runTimestamp": resp.get("updateTag", None),
                "iamEntitlementRequestTopic": body.get("params", {}).get(
                    "iamEntitlementRequestTopic",
                ),
                "dc": args.get("dc"),
            }

        elif template_type == "AZUREINVENTORYVIEWS":
            payload = {
                "status": resp["status"],
                "params": body["params"],
                "sessionString": body.get("params", {}).get("sessionString"),
                "eventId": body.get("params", {}).get("eventId"),
                "templateType": body.get("params", {}).get("templateType"),
                "workspace": body.get("params", {}).get("workspace"),
                "actions": body.get("params", {}).get("actions"),
                "resultTopic": body.get("params", {}).get("resultTopic"),
                "requestTopic": body.get("params", {}).get("requestTopic"),
                "subscriptions": body.get("params", {}).get("subscriptions"),
                "partial": body.get("params", {}).get("partial"),
                "manualRun": body.get("params", {}).get("manualRun"),
                "response": resp,
                "services": body.get("params", {}).get("services"),
                "runTimestamp": resp.get("updateTag", None),
                "tenantId": body.get("azure", {}).get("tenant_id"),
                "dc": args.get("dc"),
            }

        sns_helper = SNSLibrary(context)
        # If cartography processing response object contains `services` object that means pagination is in progress. push the message back to the same queue for continuation.
        if resp.get("services", None):
            if body.get("params", {}).get("requestTopic"):
                status = sns_helper.publish(
                    json.dumps(payload),
                    body["params"]["requestTopic"],
                )

        elif body.get("params", {}).get("resultTopic"):
            if body.get("params", {}).get("partial") or body.get("params", {}).get(
                "inventoryReturn",
            ):
                # In case of a partial request processing, result should be pushed to "resultTopic" passed in the request
                status = sns_helper.publish(
                    json.dumps(payload),
                    body["params"]["resultTopic"],
                )

            else:
                context.logger.info(
                    "Result not published anywhere. since we want to avoid query when inventory is refreshed",
                )

            status = True
            if template_type == "AWSINVENTORYVIEWS":
                publish_request_iam_entitlement(context, args, body)

        else:
            context.logger.debug("publishing results to CDX_CARTOGRAPHY_RESULT_TOPIC")
            status = sns_helper.publish(
                json.dumps(payload),
                context.aws_inventory_sync_response_topic,
            )
            if template_type == "AWSINVENTORYVIEWS":
                publish_request_iam_entitlement(context, args, body)

        context.logger.debug(f"result published to SNS with status: {status}")


def publish_request_iam_entitlement(context, req, body):
    if req.get("iamEntitlementRequestTopic"):
        sns_helper = SNSLibrary(context)

        # remove expiration (datetime field) attribute from resp
        if body.get("credentials", {}).get("expiration"):
            del body["credentials"]["expiration"]

        req["credentials"] = get_auth_creds(context, req)

        # remove expiration (datetime field) attribute from resp
        if req.get("credentials", {}).get("expiration"):
            del req["credentials"]["expiration"]

        if req.get("loggingAccount"):
            attach_logging_account_creds(context, req)

        context.logger.debug("publishing results to IAM_ENTITLEMENT_REQUEST_TOPIC")
        status = sns_helper.publish(json.dumps(entitlement_request(req)), req["iamEntitlementRequestTopic"])
        context.logger.debug(f"result published to SNS with status: {status}")


def entitlement_request(req):
    """Copy of the request without headers, externalId and loggingAccount.externalId.

    The IAM entitlement service runs on the credentials published with the request and assumes no role, so
    it never needs an external ID or the request headers; don't send them over SNS.
    """
    payload = {key: value for key, value in req.items() if key not in ("externalId", "headers")}
    logging_account = payload.get("loggingAccount")
    if isinstance(logging_account, dict):
        payload["loggingAccount"] = {key: value for key, value in logging_account.items() if key != "externalId"}
    return payload


def attach_logging_account_creds(context, req):
    """Set req["loggingAccount"]["creds"]; on a role or STS failure drop loggingAccount instead.

    A dropped logging account sets req["loggingAccountError"] to the exception type name. Without it the
    request looks like one for an account that never had a logging account, and the consumer would take the
    missing usage data for no usage. Raising here would leave the SQS message undeleted and re-run the whole
    sync until the redrive limit, which cannot fix a missing or wrong role. A ServerError was already logged
    at ERROR, with identifiers (auth_source=loggingAccount), where it was raised; a BotoCoreError (endpoint,
    timeout) is logged here.
    """
    try:
        req["loggingAccount"] = get_logging_account_auth_creds(context, req)
    except (CdxRoleError, AWSPermissionError, AWSRequestError, BotoCoreError) as e:
        log = context.logger.info if isinstance(e, ServerError) else context.logger.error
        log(
            "Publishing the IAM entitlement request without loggingAccount",
            extra={**request_log_context(req), "auth_source": "loggingAccount", "error": str(e)},
        )
        req.pop("loggingAccount", None)
        req["loggingAccountError"] = type(e).__name__
        return

    # remove expiration (datetime field) attribute from loggingAccount creds
    if req["loggingAccount"].get("creds", {}).get("expiration"):
        del req["loggingAccount"]["creds"]["expiration"]


def request_log_context(args):
    """Identifiers of a request that are safe to log.

    Never log the request itself: it carries externalId (and, outside production, static keys).
    """
    return {
        "templateType": args.get("templateType"),
        "eventId": args.get("eventId"),
        "sessionString": args.get("sessionString"),
        "dc": args.get("dc"),
        "workspace": args.get("workspace"),
        "externalRoleArn": get_header(args, HEADER_AWS_EXTERNAL_ROLE_ARN) or args.get("externalRoleArn"),
    }


def auth_failure_result_topic(args):
    """Topic that is told about an auth failure, or None.

    A continuation message (pagination) carries the topic in params. A first request carries it at the top
    level, where publish_response sends a result only for a partial or inventoryReturn run; same rule here.
    """
    topic = (args.get("params") or {}).get("resultTopic")
    if topic:
        return topic
    if args.get("partial") or args.get("inventoryReturn"):
        return args.get("resultTopic")
    return None


def report_auth_failure(context, args, error):
    """Log a failure to get customer credentials exactly once at ERROR.

    A ServerError (CdxRoleError, or an STS error through classify_error) was already logged at ERROR, with the
    request identifiers and the role ARN, where it was raised; a second ERROR here would be a duplicate Sentry
    event, so it is only noted at INFO.
    """
    message = f"error while getting auth creds: {error}"
    if isinstance(error, ServerError):
        context.logger.info(message, extra=request_log_context(args))
        return
    context.logger.error(message, exc_info=True, stack_info=True, extra=request_log_context(args))


def get_auth_creds(context, args):
    auth_helper = AuthLibrary(context)

    if context.app_env == "PRODUCTION" or context.app_env == "DEBUG":
        auth_params = {
            "customer_role_session_name": args.get("sessionString"),
            "customer_role_arn": get_header(args, HEADER_AWS_EXTERNAL_ROLE_ARN) or args.get("externalRoleArn"),
            "customer_external_id": get_header(args, HEADER_AWS_EXTERNAL_ID) or args.get("externalId"),
            # Cloudanix-account role of this source; validated by AuthLibrary.resolve_cdx_role_arn.
            "cdx_customer_assume_role_arn": get_header(args, HEADER_AWS_CDX_CUSTOMER_ASSUME_ROLE_ARN) or
            args.get("cdxCustomerAssumeRoleArn"),
            "log_context": {**request_log_context(args), "auth_source": "main"},
        }

        auth_creds = auth_helper.assume_role(auth_params)
        auth_creds["type"] = "assumerole"
        auth_creds["primary_region"] = args.get("primaryRegion", "us-east-1")

    else:
        auth_creds = {
            "type": "self",
            "aws_access_key_id": args.get("credentials", {}).get("awsAccessKeyID")
            if "credentials" in args
            else None,
            "aws_secret_access_key": args.get("credentials", {}).get(
                "awsSecretAccessKey",
            )
            if "credentials" in args
            else None,
        }

    return auth_creds


def get_logging_account_auth_creds(context, args):
    auth_helper = AuthLibrary(context)
    logging_account = args.get("loggingAccount", {})

    if context.app_env == "PRODUCTION" or context.app_env == "DEBUG":
        role_arn = get_header(args, HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ROLE_ARN) or logging_account.get(
            "externalRoleArn",
        )
        external_id = get_header(args, HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ID) or logging_account.get("externalId")
        for key, value in (("externalRoleArn", role_arn), ("externalId", external_id)):
            if not value:
                message = f"loggingAccount.{key} is missing"
                context.logger.error(message, extra={**request_log_context(args), "auth_source": "loggingAccount"})
                raise CdxRoleError(message)

        auth_params = {
            "customer_role_session_name": str(uuid.uuid4()),
            "customer_role_arn": role_arn,
            "customer_external_id": external_id,
            # The logging account is its own source with its own connection role. Never the top-level value:
            # that is the main source's role, which may assume only the main source's customer roles.
            "cdx_customer_assume_role_arn": get_header(args, HEADER_AWS_LOGGING_ACCOUNT_CDX_CUSTOMER_ASSUME_ROLE_ARN) or
            logging_account.get("cdxCustomerAssumeRoleArn"),
            "log_context": {
                **request_log_context(args),
                "auth_source": "loggingAccount",
                "loggingAccountRoleArn": role_arn,
            },
        }

        auth_creds = auth_helper.assume_role(auth_params)
        auth_creds["type"] = "assumerole"
        auth_creds["primary_region"] = args.get("primaryRegion", "us-east-1")

    else:
        auth_creds = {
            "type": "self",
            "aws_access_key_id": args.get("credentials", {}).get("awsAccessKeyID")
            if "credentials" in args
            else None,
            "aws_secret_access_key": args.get("credentials", {}).get(
                "awsSecretAccessKey",
            )
            if "credentials" in args
            else None,
        }

    args["loggingAccount"]["creds"] = auth_creds

    return args.get("loggingAccount", {})


def aws_process_cartography(event, ctx):
    global app_init, context
    if not app_init:
        init_app(ctx)

    logging.getLogger("cartography").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.graph").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.intel").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.sync").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.cartography").setLevel(
        os.environ.get("CDX_LOG_LEVEL"),
    )
    logging.getLogger("cloudconsolelink.clouds").setLevel(
        os.environ.get("CDX_LOG_LEVEL"),
    )

    record = event["Records"][0]
    message = record["Sns"]["Message"]

    try:
        params = json.loads(message)

    except Exception as e:
        context.logger.error(
            f"error while parsing inventory sync aws request json: {e}",
            exc_info=True,
            stack_info=True,
        )

        response = {
            "status": "failure",
            "message": "unable to parse request",
        }

        return {
            "statusCode": 200,
            "headers": {
                "Content-Type": "application/json",
            },
            "body": json.dumps(response),
        }

    context.logger.debug("message received", extra=request_log_context(params))

    process_request(context, params)

    return {
        "statusCode": 200,
        "headers": {
            "Content-Type": "application/json",
        },
        "body": json.dumps(
            {
                "status": "success",
            },
        ),
    }


def extend_visibility_timeout(message, receipt_handle, timeout_duration, stop_event):
    max_runtime_minutes = 295
    start_time = time.time()
    max_runtime_seconds = max_runtime_minutes * 60
    try:
        sqs_library = SQSLibrary(context)
        while not stop_event.is_set():
            # Wait until 10 seconds before the visibility timeout expires, or until stop_event is set
            stop_event.wait(timeout_duration - 10)

            # Check if maximum runtime has been reached
            elapsed_time = time.time() - start_time
            if elapsed_time >= max_runtime_seconds:
                status = sqs_library.delete_message(receipt_handle)
                if status:
                    # Static title so Sentry groups it; never log the raw body, it carries credentials.
                    params = json.loads(message["Body"])
                    context.logger.warning(
                        "Maximum runtime has been reached. Deleted message from queue",
                        extra={
                            "templateType": params.get("templateType"),
                            "eventId": params.get("eventId"),
                            "handle": receipt_handle,
                            "status": status,
                        },
                    )
                break

            if stop_event.is_set():
                break

            logging.debug(f"Extending visibilityTimeout for message: {receipt_handle}")

            status = sqs_library.change_message_visibility(
                receipt_handle,
                timeout_duration,
            )
            if status:
                context.logger.debug(
                    "Successfully Extended message visibility",
                    extra={
                        "message_handle": receipt_handle,
                        "duration": timeout_duration,
                    },
                )
            else:
                context.logger.debug(
                    "Failed to Extend message visibility",
                    extra={
                        "message_handle": receipt_handle,
                        "duration": timeout_duration,
                    },
                )

    except Exception as e:
        logging.error(f"Error extending visibilityTimeout: {str(e)}")


def message_log_context(message: dict) -> dict:
    """Identifiers of an SQS message that are safe to log (see request_log_context)."""
    try:
        params = json.loads(message["Body"])
    except (KeyError, TypeError, ValueError):
        params = None
    if not isinstance(params, dict):
        return {"messageId": message.get("MessageId")}
    return {**request_log_context(params), "messageId": message.get("MessageId")}


def process_message(context: AppContext, message: dict):
    # Never log message["Body"]: it carries externalId (AWS) or refreshToken (Azure).
    log_context = message_log_context(message)
    context.logger.debug("Processing message", extra=log_context)

    is_success = False
    try:
        receipt_handle = message["ReceiptHandle"]

        stop_event = threading.Event()

        # Extend Visibility Timeout by 5 mins each time
        visibility_extension_thread = Thread(
            target=extend_visibility_timeout,
            args=(message, receipt_handle, 120, stop_event),
            daemon=True,
        )

        visibility_extension_thread.start()

        params = json.loads(message["Body"])
        context.logger.debug(
            "Received",
            extra={**log_context, "handle": receipt_handle},
        )

        process_request(context, params)

        is_success = True

        context.logger.debug(
            "Message processed successfully",
            extra={
                **log_context,
                "handle": receipt_handle,
                "success": is_success,
            },
        )

    except Exception as e:
        context.logger.error(
            "Error processing message",
            extra={
                "error": str(e),
                **log_context,
                "handle": message["ReceiptHandle"],
                "success": is_success,
            },
        )
        is_success = False

    finally:
        stop_event.set()

        if is_success:
            # Delete message if processing completed successfully
            sqs_library = SQSLibrary(context)
            status = sqs_library.delete_message(message["ReceiptHandle"])
            if status:
                context.logger.debug(
                    "Successfully deleted message from queue",
                    extra={
                        **log_context,
                        "handle": receipt_handle,
                        "status": status,
                    },
                )
            else:
                context.logger.debug(
                    "Failed to delete message from queue",
                    extra={
                        **log_context,
                        "handle": receipt_handle,
                        "status": status,
                    },
                )
        else:
            context.logger.info(
                "Processing did not complete successfully. Not deleting message so it can be re-processed.",
                extra={
                    **log_context,
                    "handle": receipt_handle,
                },
            )

        visibility_extension_thread.join()

        stop_event = None
        visibility_extension_thread = None


def poll_messages(context: AppContext):
    context.logger.debug("Polling for messages from the queue...")

    start_time = time.time()
    # INFO: poll messages from sqs, fetch one message, process it and die
    processed_count: int = 0
    while True:
        if shutdown_event.is_set():
            context.logger.info("Shutdown signal received. Exiting poll loop.")
            break

        context.logger.debug("fetching messages")

        try:
            sqs_library = SQSLibrary(context)

            # Pull messages from SQS
            messages = sqs_library.fetch_messages()
            context.logger.debug(
                "Messages fetched from Queue",
                extra={"count": len(messages)},
            )

            if len(messages) > 0:
                if shutdown_event.is_set():
                    context.logger.info("Shutdown signal received after fetching messages. Exiting without processing.")
                    break

                for message in messages:
                    process_message(context, message)
                    processed_count += 1
                    break

                if processed_count >= 1:
                    context.logger.debug(f"Processed {processed_count} messages.")
                    break

            else:
                # Log when no messages are available
                context.logger.debug("No messages available in the queue.")

            time.sleep(30)

            if time.time() - start_time > 60:
                context.logger.debug("Exiting after 1 minute of polling")
                break

        except Exception as e:
            context.logger.error(f"Error polling messages from SQS: {str(e)}")

    context.logger.debug("Process Exiting...")
    return


def init_app_context() -> AppContext:
    context = AppContext(
        region=os.environ["CDX_DEFAULT_REGION"],
        log_level=os.environ["CDX_LOG_LEVEL"],
        app_env=os.environ["CDX_APP_ENV"],
    )
    context.logger = get_logger(context.log_level)

    decrypted_value = ""

    # Read from config files in the project
    with open(current_config(context.app_env)) as f:
        decrypted_value = f.read()

    context.parse(decrypted_value)

    set_cross_account_role(context)

    return context


if __name__ == "__main__":
    print("Service started...")

    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)

    if os.environ.get("CDX_RUN_AS") == "EKS":
        context = init_app_context()
        poll_messages(context)
