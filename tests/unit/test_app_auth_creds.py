from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import app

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


@pytest.mark.parametrize(
    "env, expected",
    [
        (None, True), ("true", True), ("TRUE", True), ("yes", True),
        ("false", False), ("False", False), (" FALSE ", False),
    ],
)
def test_common_role_flag_only_off_for_literal_false(monkeypatch, env, expected):
    if env is None:
        monkeypatch.delenv("CDX_COMMON_ROLE_ALLOWED", raising=False)
    else:
        monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", env)
    monkeypatch.setenv("CDX_AWS_ACCOUNT_ID", ACCOUNT)
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.common_role_allowed is expected
    assert context.cdx_aws_account_id == ACCOUNT
    context.logger.error.assert_not_called()


def test_missing_account_id_logged_at_startup(monkeypatch):
    monkeypatch.delenv("CDX_AWS_ACCOUNT_ID", raising=False)
    monkeypatch.setenv("CDX_COMMON_ROLE_ALLOWED", "false")
    context = MagicMock()
    app.set_cdx_role_config(context)
    assert context.cdx_aws_account_id == ""
    context.logger.error.assert_called_once()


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
