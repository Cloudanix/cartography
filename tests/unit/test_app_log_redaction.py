import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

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
