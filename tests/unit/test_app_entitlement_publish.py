import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

import app
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError
from utils.errors import CdxRoleError

ACCOUNT = "123456789012"
MAIN_EXTERNAL_ID = "main-external-id-secret"
LOGGING_EXTERNAL_ID = "logging-external-id-secret"


def _request():
    return {
        "templateType": "AWSINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "session-1",
        "workspace": {"id_string": "ws1", "account_id": "111111111111"},
        "externalRoleArn": "arn:aws:iam::111111111111:role/customer",
        "externalId": MAIN_EXTERNAL_ID,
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
        cdx_aws_account_id=ACCOUNT, common_role_allowed=allowed,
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


def test_logging_account_creds_attached_on_success():
    context = _context(allowed=True)
    request = _request()
    request["loggingAccount"]["cdxCustomerAssumeRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/cdx-customer-conn-log1"
    published = _publish(context, request)
    creds = published["loggingAccount"]["creds"]
    assert creds["type"] == "assumerole"
    assert "expiration" not in creds
    assert published["loggingAccount"]["bucketName"] == "trail-bucket"


def test_unexpected_logging_account_error_still_raises():
    context = _context(allowed=True)
    with pytest.raises(KeyError):
        _publish(context, _request(), logging_side_effect=KeyError("bug"))
