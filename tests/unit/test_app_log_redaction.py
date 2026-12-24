import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

import app

EXTERNAL_ID = "main-external-id-secret"
LOGGING_EXTERNAL_ID = "logging-external-id-secret"
REQUEST = {
    "templateType": "AWSINVENTORYVIEWS",
    "eventId": "evt-1",
    "sessionString": "session-1",
    "dc": "US",
    "workspace": {"id_string": "ws1"},
    "externalRoleArn": "arn:aws:iam::111111111111:role/customer",
    "externalId": EXTERNAL_ID,
    "cdxCustomerAssumeRoleArn": "arn:aws:iam::123456789012:role/cdx-customer-conn-abc1",
    "loggingAccount": {"externalId": LOGGING_EXTERNAL_ID},
    "params": {"resultTopic": "topic"},
}


def _logged(context):
    return str(context.logger.mock_calls)


def _assert_no_secrets(context):
    logged = _logged(context)
    assert EXTERNAL_ID not in logged
    assert LOGGING_EXTERNAL_ID not in logged


@pytest.mark.parametrize("fails", [False, True])
def test_process_message_logs_identifiers_not_the_body(fails):
    context = MagicMock()
    message = {"Body": json.dumps(REQUEST), "ReceiptHandle": "h", "MessageId": "m-1"}
    with patch("app.SQSLibrary"), patch("app.process_request") as process_request:
        if fails:
            process_request.side_effect = RuntimeError("boom")
        app.process_message(context, message)
    _assert_no_secrets(context)
    assert "evt-1" in _logged(context)
    if fails:
        assert context.logger.error.call_args.kwargs["extra"]["eventId"] == "evt-1"


def test_auth_failure_log_has_identifiers_not_the_request(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.setenv(name, "x")
    context = MagicMock()
    with patch("app.get_auth_creds", side_effect=RuntimeError("denied")), patch("app.SNSLibrary"):
        app.process_request(context, dict(REQUEST))
    _assert_no_secrets(context)
    assert context.logger.error.call_args.kwargs["extra"]["eventId"] == "evt-1"


@pytest.mark.parametrize("body", ["not json", json.dumps(["a"]), None])
def test_message_log_context_survives_bad_bodies(body):
    assert app.message_log_context({"Body": body, "MessageId": "m-1"}) == {"messageId": "m-1"}


def _neo4j_env(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.setenv(name, "x")


def test_role_rejection_is_one_error_event_with_identifiers(monkeypatch):
    _neo4j_env(monkeypatch)
    context = MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="arn:aws:iam::123456789012:role/common-role",
        cdx_aws_account_id="123456789012", cdx_connection_role_prefix="cdx-customer-conn-",
        common_role_allowed=False,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
    )
    with patch("libraries.authlibrary.boto3.client") as client, patch("app.SNSLibrary") as sns:
        app.process_request(context, dict(REQUEST, cdxCustomerAssumeRoleArn=None))
    client.assert_not_called()
    context.logger.error.assert_called_once()
    context.logger.exception.assert_not_called()
    extra = context.logger.error.call_args.kwargs["extra"]
    assert extra["eventId"] == "evt-1"
    assert extra["auth_source"] == "main"
    _assert_no_secrets(context)
    # The failure is still published to resultTopic, so the message completes.
    sns.return_value.publish.assert_called_once()


@pytest.mark.parametrize(
    "overrides, topic",
    [
        ({"resultTopic": "top", "partial": True}, "top"),
        ({"resultTopic": "top", "inventoryReturn": True}, "top"),
        ({"resultTopic": "top"}, None),  # a full run: publish_response sends no result there either
        ({"partial": True}, None),
        ({"params": {"resultTopic": "nested"}}, "nested"),
    ],
)
def test_role_rejection_is_published_to_the_topic_the_success_path_uses(monkeypatch, overrides, topic):
    _neo4j_env(monkeypatch)
    context = MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="", cdx_aws_account_id="123456789012",
        cdx_connection_role_prefix="cdx-customer-conn-", common_role_allowed=False,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
    )
    request = dict(REQUEST, cdxCustomerAssumeRoleArn=None)
    del request["params"]
    request.update(overrides)
    with patch("app.SNSLibrary") as sns:
        app.process_request(context, request)
    publish = sns.return_value.publish
    if topic is None:
        publish.assert_not_called()
        return
    publish.assert_called_once()
    message, published_topic = publish.call_args.args
    assert published_topic == topic
    payload = json.loads(message)
    assert payload["status"] == "failure"
    if topic == "top":
        assert payload["params"]["eventId"] == "evt-1"
        assert payload["params"]["sessionString"] == "session-1"


@pytest.mark.parametrize(
    "setting",
    [
        "cdx_aws_account_id", "cdx_connection_role_prefix", "assume_role_duration_seconds",
        "cdx_role_session_name", "sts_region",
    ],
)
def test_invalid_setting_keeps_the_message_on_the_queue(monkeypatch, setting):
    _neo4j_env(monkeypatch)
    context = MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="", cdx_aws_account_id="123456789012",
        cdx_connection_role_prefix="cdx-customer-conn-", common_role_allowed=True,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
    )
    setattr(context, setting, "")
    message = {"Body": json.dumps(REQUEST), "ReceiptHandle": "h", "MessageId": "m-1"}
    with patch("libraries.authlibrary.boto3.client") as client, patch("app.SNSLibrary") as sns, \
            patch("app.SQSLibrary") as sqs:
        app.process_message(context, message)
    client.assert_not_called()
    sns.return_value.publish.assert_not_called()
    sqs.return_value.delete_message.assert_not_called()
    assert context.logger.error.call_args.args[0] == "Error processing message"
    _assert_no_secrets(context)


def test_sts_failure_is_one_error_event(monkeypatch):
    _neo4j_env(monkeypatch)
    context = MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="", cdx_aws_account_id="123456789012",
        cdx_connection_role_prefix="cdx-customer-conn-", common_role_allowed=True,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
    )
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "AssumeRole")
    with patch("libraries.authlibrary.boto3.client") as client, patch("app.SNSLibrary"):
        client.return_value.assume_role.side_effect = error
        app.process_request(context, dict(REQUEST))
    context.logger.exception.assert_called_once()
    context.logger.error.assert_not_called()
    assert context.logger.exception.call_args.kwargs["extra"]["eventId"] == "evt-1"
    _assert_no_secrets(context)


def test_sync_result_is_not_logged(monkeypatch):
    _neo4j_env(monkeypatch)
    context = MagicMock()
    result = {"status": "success", "message": EXTERNAL_ID}
    with patch("app.get_auth_creds", return_value={}), patch("app.publish_response"), \
            patch("app.cartography.cli.run_aws", return_value=result):
        app.process_request(context, dict(REQUEST))
    _assert_no_secrets(context)
    assert "successfully processed cartography" in _logged(context)
