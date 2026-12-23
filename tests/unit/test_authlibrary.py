from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

from libraries.authlibrary import AuthLibrary
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError
from utils.errors import CdxConfigError
from utils.errors import CdxRoleError

ACCOUNT = "123456789012"
PREFIX = "cdx-customer-conn-"
# Not the production values, so a literal left in code cannot pass.
DURATION = 1800
SESSION_NAME = "configured-session"
STS_REGION = "eu-west-1"
CONNECTION = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-abc123"
COMMON = f"arn:aws:iam::{ACCOUNT}:role/common-role"
CUSTOMER_ROLE = "arn:aws:iam::111111111111:role/customer"
EXTERNAL_ID = "external-id-must-never-be-logged"

# Values that are never a usable role, whatever the flag says.
INVALID = [
    "arn:aws:iam::210987654321:role/cdx-customer-conn-abc123",  # another account
    f"arn:aws:iam::{ACCOUNT}:role/other-role",  # another name
    f"arn:aws:iam::{ACCOUNT}:role/path/cdx-customer-conn-abc123",  # role path
    f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-ABC123",  # upper case
    f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-abc-123",  # hyphen in the id
    f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-",  # no id
    CONNECTION + "\n",  # trailing newline ("$" would accept it)
    CONNECTION + " ",
    " " + CONNECTION,
    COMMON + "\n",
    {"arn": CONNECTION},
    ["not", "a", "string"],
    123,
]


def _context(allowed=True, account=ACCOUNT, common=COMMON, prefix=PREFIX):
    return MagicMock(
        cross_account_role_arn=common,
        cdx_aws_account_id=account,
        cdx_connection_role_prefix=prefix,
        common_role_allowed=allowed,
        assume_role_duration_seconds=DURATION,
        cdx_role_session_name=SESSION_NAME,
        sts_region=STS_REGION,
    )


def _creds(expiration=None):
    creds = {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}
    if expiration:
        creds["Expiration"] = expiration
    return {"Credentials": creds}


def _args(cdx_role):
    return {
        "customer_role_arn": CUSTOMER_ROLE,
        "customer_role_session_name": "s",
        "customer_external_id": EXTERNAL_ID,
        "cdx_customer_assume_role_arn": cdx_role,
        "log_context": {"eventId": "evt-1", "workspace": {"id_string": "ws"}},
    }


@pytest.mark.parametrize("allowed", [True, False])
def test_connection_role_is_used_whatever_the_flag(allowed):
    context = _context(allowed=allowed)
    assert AuthLibrary(context).resolve_cdx_role_arn(CONNECTION) == CONNECTION
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("requested", [None, "", COMMON])
def test_common_role_path_kept_while_allowed(requested):
    context = _context(allowed=True)
    assert AuthLibrary(context).resolve_cdx_role_arn(requested) == COMMON
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("requested", [None, "", COMMON])
def test_common_role_and_missing_value_rejected_after_cutover(requested):
    context = _context(allowed=False)
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn(requested, {"eventId": "evt-1"})
    context.logger.error.assert_called_once()
    assert context.logger.error.call_args.kwargs["extra"]["eventId"] == "evt-1"


@pytest.mark.parametrize("allowed", [True, False])
@pytest.mark.parametrize("requested", INVALID)
def test_invalid_value_fails_and_never_falls_back(allowed, requested):
    context = _context(allowed=allowed)
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn(requested)
    context.logger.error.assert_called_once()


@pytest.mark.parametrize("allowed", [True, False])
def test_connection_role_rejected_without_account_id(allowed):
    context = _context(allowed=allowed, account="")
    with pytest.raises(CdxConfigError, match="CDX_AWS_ACCOUNT_ID"):
        AuthLibrary(context).resolve_cdx_role_arn(CONNECTION)


@pytest.mark.parametrize("allowed", [True, False])
def test_connection_role_rejected_without_prefix(allowed):
    context = _context(allowed=allowed, prefix="")
    with pytest.raises(CdxConfigError, match="CDX_CUSTOMER_CONNECTION_ROLE_PREFIX"):
        AuthLibrary(context).resolve_cdx_role_arn(CONNECTION)


def test_connection_role_uses_the_configured_prefix():
    context = _context(prefix="team-conn-")
    role = f"arn:aws:iam::{ACCOUNT}:role/team-conn-abc123"
    assert AuthLibrary(context).resolve_cdx_role_arn(role) == role
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn(CONNECTION)  # another prefix


@pytest.mark.parametrize("lookalike", ["cdxXconnYabc123", "cdx.connabc123"])
def test_regex_metacharacters_in_the_prefix_are_literal(lookalike):
    # "." and "+" are valid in IAM role names; unescaped they would be regex operators.
    context = _context(prefix="cdx.conn+")
    allowed = f"arn:aws:iam::{ACCOUNT}:role/cdx.conn+abc123"
    assert AuthLibrary(context).resolve_cdx_role_arn(allowed) == allowed
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn(f"arn:aws:iam::{ACCOUNT}:role/{lookalike}")


def test_missing_value_fails_when_no_common_role_configured():
    context = _context(allowed=True, common="")
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn(None)
    with pytest.raises(CdxRoleError):
        AuthLibrary(context).resolve_cdx_role_arn("")


def test_cross_account_session_uses_the_given_role_only():
    context = _context()
    with patch("libraries.authlibrary.boto3.client") as client, patch("libraries.authlibrary.Session"):
        client.return_value.assume_role.return_value = _creds()
        AuthLibrary(context)._get_cross_account_session(CONNECTION)
    kwargs = client.return_value.assume_role.call_args.kwargs
    assert kwargs["RoleArn"] == CONNECTION
    assert kwargs["RoleSessionName"] == SESSION_NAME
    assert client.call_args.kwargs["region_name"] == STS_REGION


@pytest.mark.parametrize("requested, expected", [(CONNECTION, CONNECTION), (None, COMMON)])
def test_assume_role_chains_resolved_role_then_customer_role(requested, expected):
    context = _context()
    auth = AuthLibrary(context)
    with patch.object(auth, "_get_cross_account_session") as get_session:
        get_session.return_value.client.return_value.assume_role.return_value = _creds("x")
        auth.assume_role(_args(requested))
        get_session.assert_called_once_with(expected)
        kwargs = get_session.return_value.client.return_value.assume_role.call_args.kwargs
    assert kwargs["RoleArn"] == CUSTOMER_ROLE
    assert kwargs["ExternalId"] == EXTERNAL_ID


def test_assume_role_logs_role_used():
    context = _context()
    auth = AuthLibrary(context)
    with patch.object(auth, "_get_cross_account_session") as get_session:
        get_session.return_value.client.return_value.assume_role.return_value = _creds("x")
        auth.assume_role(_args(CONNECTION))
    extra = context.logger.info.call_args.kwargs["extra"]
    assert extra["cdx_role_arn"] == CONNECTION
    assert extra["cdx_role_kind"] == "connection"
    assert extra["customer_role_arn"] == CUSTOMER_ROLE
    assert extra["eventId"] == "evt-1"


def test_assume_role_rejected_before_any_sts_call():
    context = _context(allowed=False)
    auth = AuthLibrary(context)
    with patch.object(auth, "_get_cross_account_session") as get_session:
        with pytest.raises(CdxRoleError):
            auth.assume_role(_args(COMMON))
    get_session.assert_not_called()


@pytest.mark.parametrize("requested", [CONNECTION, "bogus"])
def test_external_id_never_logged(requested):
    context = _context()
    auth = AuthLibrary(context)
    with patch.object(auth, "_get_cross_account_session") as get_session:
        get_session.return_value.client.return_value.assume_role.return_value = _creds("x")
        try:
            auth.assume_role(_args(requested))
        except CdxRoleError:
            pass
    logged = [str(c) for c in context.logger.mock_calls]
    assert logged
    assert not any(EXTERNAL_ID in line for line in logged)


def test_both_hops_use_the_configured_duration_session_name_and_region():
    context = _context()
    auth = AuthLibrary(context)
    with patch("libraries.authlibrary.boto3.client") as client, patch("libraries.authlibrary.Session") as session:
        client.return_value.assume_role.return_value = _creds()
        customer_sts = session.return_value.client.return_value
        customer_sts.assume_role.return_value = _creds("x")
        auth.assume_role(_args(CONNECTION))
    first_hop = client.return_value.assume_role.call_args.kwargs
    assert first_hop["DurationSeconds"] == DURATION
    assert first_hop["RoleSessionName"] == SESSION_NAME
    assert client.call_args.kwargs["region_name"] == STS_REGION
    customer_sts.assume_role.assert_called_once()
    assert customer_sts.assume_role.call_args.kwargs["DurationSeconds"] == DURATION
    assert customer_sts.assume_role.call_args.kwargs["RoleSessionName"] == "s"  # the request's own session name
    assert session.return_value.client.call_args.kwargs["region_name"] == STS_REGION


@pytest.mark.parametrize(
    "setting, env_var",
    [
        ("assume_role_duration_seconds", "CDX_ASSUME_ROLE_DURATION_SECONDS"),
        ("cdx_role_session_name", "CDX_ROLE_SESSION_NAME"),
        ("sts_region", "CDX_STS_REGION"),
    ],
)
@pytest.mark.parametrize("bad", [None, ""])
def test_missing_assume_setting_refuses_before_any_sts_call(setting, env_var, bad):
    context = _context()
    setattr(context, setting, bad)
    with patch("libraries.authlibrary.boto3.client") as client:
        with pytest.raises(CdxConfigError, match=env_var):
            AuthLibrary(context).assume_role(_args(CONNECTION))
    client.assert_not_called()


@pytest.mark.parametrize("code", ["AccessDenied", "ValidationError"])
def test_customer_hop_failure_is_not_retried(code):
    context = _context()
    auth = AuthLibrary(context)
    error = ClientError({"Error": {"Code": code, "Message": "denied"}}, "AssumeRole")
    with patch.object(auth, "_get_cross_account_session") as get_session:
        customer_sts = get_session.return_value.client.return_value
        customer_sts.assume_role.side_effect = error
        with pytest.raises((AWSPermissionError, AWSRequestError)):
            auth.assume_role(_args(CONNECTION))
    customer_sts.assume_role.assert_called_once()
    extra = context.logger.exception.call_args.kwargs["extra"]
    assert extra["cdx_role_arn"] == CONNECTION
    assert EXTERNAL_ID not in str(context.logger.mock_calls)


@pytest.mark.parametrize("code, raised", [("AccessDenied", AWSPermissionError), ("Throttling", AWSRequestError)])
def test_first_hop_failure_is_classified_with_role_context(code, raised):
    context = _context()
    auth = AuthLibrary(context)
    error = ClientError({"Error": {"Code": code, "Message": "denied"}}, "AssumeRole")
    with patch("libraries.authlibrary.boto3.client") as client:
        client.return_value.assume_role.side_effect = error
        with pytest.raises(raised):
            auth.assume_role(_args(CONNECTION))
    extra = context.logger.exception.call_args.kwargs["extra"]
    assert extra["cdx_role_arn"] == CONNECTION
    assert extra["eventId"] == "evt-1"
    assert EXTERNAL_ID not in str(context.logger.mock_calls)
