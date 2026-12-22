from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import app
from utils.errors import CdxRoleError

ACCOUNT = "123456789012"
MAIN_ROLE = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-main1"
MAIN_EXTERNAL_ID = "main-external-id"


def _request(**overrides):
    request = {
        "templateType": "AWSINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "session-1",
        "dc": "US",
        "workspace": {"id_string": "ws1", "account_id": "111111111111"},
        "externalRoleArn": "arn:aws:iam::111111111111:role/customer",
        "externalId": MAIN_EXTERNAL_ID,
        "cdxCustomerAssumeRoleArn": MAIN_ROLE,
        "primaryRegion": "us-east-1",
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


def _logged_env_vars(context):
    return [call.kwargs["extra"]["env_var"] for call in context.logger.error.call_args_list]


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
    [("true", True), ("TRUE", True), ("yes", True), ("false", False), ("False", False), (" FALSE ", False)],
)
def test_common_role_flag_only_off_for_literal_false(monkeypatch, env, expected):
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", env)
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", ACCOUNT)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.common_role_allowed is expected
    assert context.cdx_aws_account_id == ACCOUNT
    context.logger.error.assert_not_called()


@pytest.mark.parametrize("env", [None, "", "  "])
def test_missing_common_role_flag_is_logged_and_keeps_the_common_role(monkeypatch, env):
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
LOGGING_EXTERNAL_ID = "logging-external-id"


def _logging_account(**overrides):
    logging_account = {
        "externalRoleArn": "arn:aws:iam::222222222222:role/logging",
        "externalId": LOGGING_EXTERNAL_ID,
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
