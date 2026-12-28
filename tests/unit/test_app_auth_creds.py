from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import app
from utils.errors import CdxRoleError

ACCOUNT = "123456789012"
MAIN_ROLE = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-main1"
MAIN_EXTERNAL_ID = "main-external-id"
LOGGING_EXTERNAL_ID = "logging-external-id"


def _request(**overrides):
    request = {
        "templateType": "AWSINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "session-1",
        "dc": "US",
        "workspace": {"id_string": "ws1", "account_id": "111111111111"},
        "cdxCustomerAssumeRoleArn": MAIN_ROLE,
        "primaryRegion": "us-east-1",
        "headers": {
            "x-cloudanix-aws-external-role-arn": "arn:aws:iam::111111111111:role/customer",
            "x-cloudanix-aws-external-id": MAIN_EXTERNAL_ID,
            "x-cloudanix-aws-logging-account-external-role-arn": "arn:aws:iam::222222222222:role/logging",
            "x-cloudanix-aws-logging-account-external-id": LOGGING_EXTERNAL_ID,
        },
    }
    request.update(overrides)
    return request


def _assume_role_params(get_creds, request):
    context = MagicMock(app_env="PRODUCTION")
    with patch("app.AuthLibrary") as auth:
        auth.return_value.assume_role.return_value = {"aws_access_key_id": "a"}
        get_creds(context, request)
    return auth.return_value.assume_role.call_args.args[0]


COMMON_ROLE = "arn:aws:iam::123456789012:role/common-role"


@pytest.fixture(autouse=True)
def _valid_role_env(monkeypatch):
    """Every role setting valid; a test overrides the one it is about."""
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", ACCOUNT)
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", "true")
    monkeypatch.setenv("CDX_CUSTOMER_CONNECTION_ROLE_PREFIX", "cdx-customer-conn-")
    monkeypatch.setenv("CDX_ASSUME_ROLE_DURATION_SECONDS", "3600")
    monkeypatch.setenv("CDX_ROLE_SESSION_NAME", "cdx-cross-account-session-cartography")
    monkeypatch.setenv("CDX_STS_REGION", "us-east-1")


def _logged_env_vars(context):
    return [call.kwargs["extra"]["env_var"] for call in context.logger.error.call_args_list]


def _set_or_unset(monkeypatch, name, value):
    if value is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, value)


def test_valid_settings_are_read_without_error():
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.assume_role_duration_seconds == 3600
    assert context.cdx_role_session_name == "cdx-cross-account-session-cartography"
    assert context.sts_region == "us-east-1"
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value, expected", [("900", 900), (" 1800 ", 1800), ("3600", 3600)])
def test_configured_duration_is_read(monkeypatch, value, expected):
    monkeypatch.setenv("CDX_ASSUME_ROLE_DURATION_SECONDS", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.assume_role_duration_seconds == expected
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value", [None, "", "899", "3601", "14400", "-900", "1800.0", "1e3", "abc", "１８００"])
def test_missing_or_invalid_duration_refuses_assume(monkeypatch, value):
    _set_or_unset(monkeypatch, "CDX_ASSUME_ROLE_DURATION_SECONDS", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.assume_role_duration_seconds is None
    assert _logged_env_vars(context) == ["CDX_ASSUME_ROLE_DURATION_SECONDS"]


@pytest.mark.parametrize("value", ["ab", "a" * 64, "svc+name=x,y.z@w-1"])
def test_configured_session_name_is_read(monkeypatch, value):
    monkeypatch.setenv("CDX_ROLE_SESSION_NAME", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.cdx_role_session_name == value
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value", [None, "", "a", "a" * 65, "has space", "has/slash", "sessión"])
def test_missing_or_invalid_session_name_refuses_assume(monkeypatch, value):
    _set_or_unset(monkeypatch, "CDX_ROLE_SESSION_NAME", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.cdx_role_session_name == ""
    assert _logged_env_vars(context) == ["CDX_ROLE_SESSION_NAME"]


@pytest.mark.parametrize("value", ["us-east-1", "eu-west-2", "us-gov-west-1", "ap-southeast-4"])
def test_configured_sts_region_is_read(monkeypatch, value):
    monkeypatch.setenv("CDX_STS_REGION", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.sts_region == value
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value", [None, "", "US-EAST-1", "us-east", "useast1", "us-east-1/x"])
def test_missing_or_invalid_sts_region_refuses_assume(monkeypatch, value):
    _set_or_unset(monkeypatch, "CDX_STS_REGION", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.sts_region == ""
    assert _logged_env_vars(context) == ["CDX_STS_REGION"]


def test_configured_prefix_is_read(monkeypatch):
    monkeypatch.setenv("CDX_CUSTOMER_CONNECTION_ROLE_PREFIX", " team-conn- ")
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.cdx_connection_role_prefix == "team-conn-"
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value", [None, "", "  ", "cdx/conn-", "cdx conn-", "cdx-\nconn-", "cdx-cönn-", "cdx-conn-*"])
def test_missing_or_invalid_prefix_fails_closed(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("CDX_CUSTOMER_CONNECTION_ROLE_PREFIX", raising=False)
    else:
        monkeypatch.setenv("CDX_CUSTOMER_CONNECTION_ROLE_PREFIX", value)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.cdx_connection_role_prefix == ""
    assert _logged_env_vars(context) == ["CDX_CUSTOMER_CONNECTION_ROLE_PREFIX"]


@pytest.mark.parametrize(
    "env, expected",
    [("true", True), ("TRUE", True), (" true ", True), ("false", False), ("False", False), (" FALSE ", False)],
)
def test_common_role_flag_only_off_for_literal_false(monkeypatch, env, expected):
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", env)
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", ACCOUNT)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.common_role_allowed is expected
    assert context.cdx_aws_account_id == ACCOUNT
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("env", [None, "", "  ", "0", "no", "off", "flase", "yes"])
def test_missing_or_unknown_common_role_flag_is_logged_and_keeps_the_common_role(monkeypatch, env):
    if env is None:
        monkeypatch.delenv("CDX_COMMON_ROLE_ALLOWED", raising=False)
    else:
        monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", env)
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", ACCOUNT)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.common_role_allowed is True
    assert _logged_env_vars(context) == ["CDX_COMMON_ROLE_ALLOWED"]


@pytest.mark.parametrize("allowed", ["true", "false"])
@pytest.mark.parametrize("value", [None, "", "   "])
def test_missing_account_id_fails_closed_and_is_logged(monkeypatch, allowed, value):
    if value is None:
        monkeypatch.delenv("CDX_AWS_ACCOUNT_ID", raising=False)
    else:
        monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", value)
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", allowed)
    context = MagicMock(cross_account_role_arn=COMMON_ROLE)
    app.set_cdx_role_config(context)
    assert context.cdx_aws_account_id == ""
    assert _logged_env_vars(context) == ["CDX_AWS_ACCOUNT_ID"]


def test_account_id_is_never_derived_from_the_common_role(monkeypatch):
    monkeypatch.delenv("CDX_AWS_ACCOUNT_ID", raising=False)
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", "true")
    context = MagicMock(cross_account_role_arn=COMMON_ROLE)
    app.set_cdx_role_config(context)
    assert context.cdx_aws_account_id == ""


def test_configured_account_id_is_read(monkeypatch):
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", " 210987654321 ")
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", "true")
    context = MagicMock(cross_account_role_arn=COMMON_ROLE)
    app.set_cdx_role_config(context)
    assert context.cdx_aws_account_id == "210987654321"
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("value", ["12345678901", "1234567890123", "12345678901a", "123456789012\n1", "１２３４５６７８９０１２"])
def test_malformed_account_id_fails_closed(monkeypatch, value):
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", value)
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", "true")
    context = MagicMock(cross_account_role_arn=COMMON_ROLE)
    app.set_cdx_role_config(context)
    assert context.cdx_aws_account_id == ""
    assert _logged_env_vars(context) == ["CDX_AWS_ACCOUNT_ID"]


def test_main_source_uses_top_level_role_and_safe_log_context():
    params = _assume_role_params(app.get_auth_creds, _request())
    assert params["cdx_customer_assume_role_arn"] == MAIN_ROLE
    assert params["customer_external_id"] == MAIN_EXTERNAL_ID
    assert params["log_context"]["auth_source"] == "main"
    assert params["log_context"]["eventId"] == "evt-1"
    assert MAIN_EXTERNAL_ID not in str(params["log_context"])


def test_request_log_context_has_no_secrets():
    request = _request(credentials={"awsAccessKeyID": "AKIA-SECRET", "awsSecretAccessKey": "SECRET"})
    logged = str(app.request_log_context(request))
    assert MAIN_EXTERNAL_ID not in logged
    assert "SECRET" not in logged
    assert "session-1" in logged


LOGGING_ROLE = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-log1"


def _logging_account(**overrides):
    logging_account = {
        "bucketName": "trail",
        "cdxCustomerAssumeRoleArn": LOGGING_ROLE,
    }
    logging_account.update(overrides)
    return logging_account


def test_logging_account_uses_its_own_role_not_the_main_one():
    params = _assume_role_params(app.get_logging_account_auth_creds, _request(loggingAccount=_logging_account()))
    assert params["cdx_customer_assume_role_arn"] == LOGGING_ROLE
    assert params["customer_role_arn"] == "arn:aws:iam::222222222222:role/logging"
    assert params["customer_external_id"] == LOGGING_EXTERNAL_ID
    assert params["log_context"]["auth_source"] == "loggingAccount"
    assert LOGGING_EXTERNAL_ID not in str(params["log_context"])


def test_logging_account_never_borrows_the_top_level_role():
    logging_account = _logging_account()
    del logging_account["cdxCustomerAssumeRoleArn"]
    params = _assume_role_params(app.get_logging_account_auth_creds, _request(loggingAccount=logging_account))
    assert params["cdx_customer_assume_role_arn"] is None


def test_logging_account_without_role_after_cutover_fails_closed():
    context = MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="arn:aws:iam::123456789012:role/common-role",
        cdx_aws_account_id=ACCOUNT, common_role_allowed=False,
    )
    logging_account = _logging_account()
    del logging_account["cdxCustomerAssumeRoleArn"]
    with patch("libraries.authlibrary.boto3.client") as client:
        with pytest.raises(CdxRoleError):
            app.get_logging_account_auth_creds(context, _request(loggingAccount=logging_account))
    client.assert_not_called()


HEADER_ROLE = "arn:aws:iam::333333333333:role/from-header"
HEADER_CDX_ROLE = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-header1"
HEADER_EXTERNAL_ID = "header-external-id"
# Get-creds function, header prefix and the connection role in the body of each source.
SOURCES = [
    (app.get_auth_creds, "X-Cloudanix-Aws-", MAIN_ROLE),
    (app.get_logging_account_auth_creds, "x-cloudanix-aws-logging-account-", LOGGING_ROLE),
]
BODY_CREDENTIALS = {"externalRoleArn": "arn:aws:iam::444444444444:role/from-body", "externalId": "from-body"}


@pytest.mark.parametrize("get_creds, prefix, _role", SOURCES)
def test_credentials_come_from_the_headers(get_creds, prefix, _role):
    headers = {
        f"{prefix}external-role-arn": HEADER_ROLE,
        f"{prefix}external-id": HEADER_EXTERNAL_ID,
        f"{prefix}cdx-customer-assume-role-arn": HEADER_CDX_ROLE,
    }
    request = _request(loggingAccount=_logging_account(**BODY_CREDENTIALS), headers=headers, **BODY_CREDENTIALS)
    params = _assume_role_params(get_creds, request)
    assert params["customer_role_arn"] == HEADER_ROLE
    assert params["customer_external_id"] == HEADER_EXTERNAL_ID
    assert params["cdx_customer_assume_role_arn"] == HEADER_CDX_ROLE
    assert HEADER_EXTERNAL_ID not in str(params["log_context"])


@pytest.mark.parametrize("get_creds, prefix, role", SOURCES)
def test_connection_role_falls_back_to_the_body(get_creds, prefix, role):
    # Not a credential, and still sent both ways.
    headers = {
        f"{prefix}external-role-arn": HEADER_ROLE,
        f"{prefix}external-id": HEADER_EXTERNAL_ID,
        f"{prefix}cdx-customer-assume-role-arn": " ",
    }
    params = _assume_role_params(get_creds, _request(loggingAccount=_logging_account(), headers=headers))
    assert params["cdx_customer_assume_role_arn"] == role


@pytest.mark.parametrize("headers", [None, {}, {"x-cloudanix-aws-external-id": " "}])
def test_main_credentials_in_the_body_are_ignored(headers):
    params = _assume_role_params(app.get_auth_creds, _request(headers=headers, **BODY_CREDENTIALS))
    assert params["customer_role_arn"] is None
    assert params["customer_external_id"] is None


def test_logging_account_credentials_in_the_body_are_ignored():
    request = _request(loggingAccount=_logging_account(**BODY_CREDENTIALS), headers={})
    with patch("app.AuthLibrary") as auth, pytest.raises(CdxRoleError):
        app.get_logging_account_auth_creds(MagicMock(app_env="PRODUCTION"), request)
    auth.return_value.assume_role.assert_not_called()


def test_logging_account_never_borrows_the_main_headers():
    headers = {
        "x-cloudanix-aws-external-role-arn": HEADER_ROLE,
        "x-cloudanix-aws-external-id": HEADER_EXTERNAL_ID,
    }
    request = _request(loggingAccount=_logging_account(), headers=headers)
    with patch("app.AuthLibrary") as auth, pytest.raises(CdxRoleError):
        app.get_logging_account_auth_creds(MagicMock(app_env="PRODUCTION"), request)
    auth.return_value.assume_role.assert_not_called()


def test_request_log_context_names_the_role_from_the_header():
    context = app.request_log_context(_request(headers={"X-Cloudanix-Aws-External-Role-Arn": HEADER_ROLE}))
    assert context["externalRoleArn"] == HEADER_ROLE
