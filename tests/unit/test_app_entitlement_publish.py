import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from botocore.exceptions import EndpointConnectionError

import app
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError
from utils.errors import CdxRoleError

ACCOUNT = "123456789012"
MAIN_EXTERNAL_ID = "main-external-id-secret"
LOGGING_EXTERNAL_ID = "logging-external-id-secret"
LOGGING_ROLE_HEADER = "x-cloudanix-aws-logging-account-external-role-arn"
LOGGING_EXTERNAL_ID_HEADER = "x-cloudanix-aws-logging-account-external-id"


def _request():
    return {
        "templateType": "AWSINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "session-1",
        "workspace": {"id_string": "ws1", "account_id": "111111111111"},
        "externalRoleArn": "arn:aws:iam::111111111111:role/customer",
        "externalId": MAIN_EXTERNAL_ID,
        "headers": {
            "x-cloudanix-aws-external-role-arn": "arn:aws:iam::111111111111:role/customer",
            "x-cloudanix-aws-external-id": MAIN_EXTERNAL_ID,
            LOGGING_ROLE_HEADER: "arn:aws:iam::222222222222:role/logging",
            LOGGING_EXTERNAL_ID_HEADER: LOGGING_EXTERNAL_ID,
        },
        "cdxCustomerAssumeRoleArn": f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-main1",
        "iamEntitlementRequestTopic": "entitlement-topic",
        "loggingAccount": {
            "externalRoleArn": "arn:aws:iam::222222222222:role/logging",
            "externalId": LOGGING_EXTERNAL_ID,
            "bucketName": "trail-bucket",
        },
    }


def _context(allowed):
    return MagicMock(
        app_env="PRODUCTION", cross_account_role_arn=f"arn:aws:iam::{ACCOUNT}:role/common-role",
        cdx_aws_account_id=ACCOUNT, cdx_connection_role_prefix="cdx-customer-conn-", common_role_allowed=allowed,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
    )


def _publish(context, request, logging_side_effect=None):
    """Run publish_request_iam_entitlement with STS mocked; return the published request."""
    customer = {"Credentials": {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c", "Expiration": "x"}}
    with patch("libraries.authlibrary.boto3.client") as client, \
            patch("libraries.authlibrary.Session") as session, \
            patch("app.SNSLibrary") as sns:
        client.return_value.assume_role.return_value = customer
        session.return_value.client.return_value.assume_role.return_value = customer
        if logging_side_effect:
            with patch("app.get_logging_account_auth_creds", side_effect=logging_side_effect):
                app.publish_request_iam_entitlement(context, request, {})
        else:
            app.publish_request_iam_entitlement(context, request, {})
    sns.return_value.publish.assert_called_once()
    return json.loads(sns.return_value.publish.call_args.args[0])


def test_logging_account_without_role_after_cutover_still_publishes():
    # The logging account sends no connection role: rejected after cutover, never the main source's role.
    context = _context(allowed=False)
    published = _publish(context, _request())
    assert "loggingAccount" not in published
    assert published["credentials"]["type"] == "assumerole"
    context.logger.error.assert_called_once()  # the resolver's ERROR, with identifiers
    assert context.logger.error.call_args.kwargs["extra"]["auth_source"] == "loggingAccount"


@pytest.mark.parametrize(
    "error",
    [CdxRoleError("no role"), AWSPermissionError("denied"), AWSRequestError("throttled")],
)
def test_logging_account_role_or_sts_failure_drops_logging_account(error):
    context = _context(allowed=True)
    published = _publish(context, _request(), logging_side_effect=error)
    assert "loggingAccount" not in published
    assert published["loggingAccountError"] == type(error).__name__
    assert published["credentials"]["aws_access_key_id"] == "a"


def test_logging_account_first_hop_access_denied_drops_logging_account():
    context = _context(allowed=True)
    request = _request()
    request["loggingAccount"]["cdxCustomerAssumeRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-log1"
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "AssumeRole")
    real_assume = app.AuthLibrary.assume_role

    def deny_logging(self, args):
        if args["log_context"]["auth_source"] == "loggingAccount":
            with patch.object(self, "_get_cross_account_session", side_effect=denied):
                return real_assume(self, args)
        return real_assume(self, args)

    with patch.object(app.AuthLibrary, "assume_role", deny_logging):
        published = _publish(context, request)
    assert "loggingAccount" not in published
    context.logger.exception.assert_called_once()


@pytest.mark.parametrize(
    "header, key", [(LOGGING_ROLE_HEADER, "externalRoleArn"), (LOGGING_EXTERNAL_ID_HEADER, "externalId")],
)
def test_logging_account_without_role_or_external_id_still_publishes(header, key):
    context = _context(allowed=True)
    request = _request()
    del request["headers"][header]
    published = _publish(context, request)
    assert "loggingAccount" not in published
    context.logger.error.assert_called_once()
    assert key in context.logger.error.call_args.args[0]
    assert context.logger.error.call_args.kwargs["extra"]["auth_source"] == "loggingAccount"


def test_logging_account_endpoint_error_still_publishes_and_is_logged():
    context = _context(allowed=True)
    error = EndpointConnectionError(endpoint_url="https://sts.example")
    published = _publish(context, _request(), logging_side_effect=error)
    assert "loggingAccount" not in published
    context.logger.error.assert_called_once()  # nothing logged it where it was raised


def test_logging_account_creds_attached_on_success():
    context = _context(allowed=True)
    request = _request()
    request["loggingAccount"]["cdxCustomerAssumeRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-log1"
    published = _publish(context, request)
    creds = published["loggingAccount"]["creds"]
    assert creds["type"] == "assumerole"
    assert "expiration" not in creds
    assert published["loggingAccount"]["bucketName"] == "trail-bucket"
    assert "loggingAccountError" not in published


def test_unexpected_logging_account_error_still_raises():
    context = _context(allowed=True)
    with pytest.raises(KeyError):
        _publish(context, _request(), logging_side_effect=KeyError("bug"))


@pytest.mark.parametrize("with_logging_role", [True, False])
def test_published_request_carries_no_external_id(with_logging_role):
    context = _context(allowed=True)
    request = _request()
    if with_logging_role:
        request["loggingAccount"]["cdxCustomerAssumeRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-log1"
    published = _publish(context, request)
    raw = json.dumps(published)
    assert MAIN_EXTERNAL_ID not in raw
    assert LOGGING_EXTERNAL_ID not in raw
    assert "headers" not in published
    assert "externalId" not in published
    assert "externalId" not in published.get("loggingAccount", {})
    # What the consumer does read is still there.
    assert published["externalRoleArn"] == "arn:aws:iam::111111111111:role/customer"
    assert published["workspace"]["account_id"] == "111111111111"


def test_entitlement_request_leaves_the_request_untouched():
    request = dict(_request(), headers={"x-cloudanix-aws-external-id": MAIN_EXTERNAL_ID})
    app.entitlement_request(request)
    assert request["headers"] == {"x-cloudanix-aws-external-id": MAIN_EXTERNAL_ID}
    assert request["externalId"] == MAIN_EXTERNAL_ID
    assert request["loggingAccount"]["externalId"] == LOGGING_EXTERNAL_ID
    assert app.entitlement_request({"loggingAccount": None}) == {"loggingAccount": None}
