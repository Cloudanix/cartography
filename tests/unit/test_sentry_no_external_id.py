# Captures real Sentry events (real Logger, in-memory transport): a mocked logger cannot see frame locals.
import importlib
import json
import logging
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
import sentry_sdk
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from sentry_sdk.transport import Transport

import app
import utils.sentry
from utils.logger import Logger

EXTERNAL_ID = "external-id-must-never-reach-sentry"
REQUEST = {
    "templateType": "AWSINVENTORYVIEWS",
    "eventId": "evt-1",
    "sessionString": "session-1",
    "workspace": {"id_string": "ws1"},
    "externalRoleArn": "arn:aws:iam::111111111111:role/customer",
    "externalId": EXTERNAL_ID,
    "cdxCustomerAssumeRoleArn": "arn:aws:iam::123456789012:role/cdx-customer-conn-abc1",
}


class MemoryTransport(Transport):
    def __init__(self):
        super().__init__()
        self.envelopes = []

    def capture_envelope(self, envelope):
        self.envelopes.append(envelope)

    def events(self):
        return [item.get_event() for env in self.envelopes for item in env.items if item.get_event()]


@pytest.fixture
def transport(monkeypatch):
    """Re-run utils.sentry's own init, so its real options are under test, with an in-memory transport."""
    memory = MemoryTransport()
    real_init = sentry_sdk.init
    monkeypatch.setenv("CDX_APP_ENV", "PRODUCTION")
    monkeypatch.setenv("CDX_SENTRY_DSN", "https://key@sentry.invalid/1")
    with patch("sentry_sdk.init", lambda **options: real_init(**options, transport=memory)):
        importlib.reload(utils.sentry)
    yield memory
    real_init()  # no DSN: Sentry is off again for the other tests


@pytest.fixture
def context(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.setenv(name, "x")
    stdlib_logger = logging.getLogger("utils.logger")
    handlers = list(stdlib_logger.handlers)
    yield MagicMock(
        app_env="PRODUCTION", cross_account_role_arn="", cdx_aws_account_id="123456789012",
        cdx_connection_role_prefix="cdx-customer-conn-", common_role_allowed=True,
        assume_role_duration_seconds=1800, cdx_role_session_name="configured-session", sts_region="eu-west-1",
        logger=Logger("INFO"),
    )
    stdlib_logger.handlers = handlers


def _assert_events_without_external_id(transport):
    events = transport.events()
    assert events
    assert EXTERNAL_ID not in json.dumps(events, default=str)


def _process(context):
    message = {"Body": json.dumps(REQUEST), "ReceiptHandle": "h", "MessageId": "m-1"}
    with patch("app.SQSLibrary"), patch("app.SNSLibrary"):
        app.process_message(context, message)


def test_first_hop_failure(transport, context):
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "AssumeRole")
    with patch("libraries.authlibrary.boto3.client") as client:
        client.return_value.assume_role.side_effect = denied
        _process(context)
    _assert_events_without_external_id(transport)


def test_customer_hop_failure(transport, context):
    # A real botocore client: its _make_api_call frame holds ExternalId in api_params.
    session = app.AuthLibrary(context).get_session(
        {"type": "assumerole", "aws_access_key_id": "a", "aws_secret_access_key": "b", "session_token": "c"},
    )
    sts = session.client("sts", region_name="eu-west-1")
    with Stubber(sts) as stubber, patch.object(app.AuthLibrary, "_get_cross_account_session") as first_hop:
        stubber.add_client_error("assume_role", "AccessDenied")
        first_hop.return_value.client.return_value = sts
        _process(context)
    _assert_events_without_external_id(transport)


def test_unexpected_auth_error(transport, context):
    with patch.object(app.AuthLibrary, "_get_cross_account_session", side_effect=RuntimeError("boom")):
        _process(context)
    _assert_events_without_external_id(transport)


def test_message_processing_error(transport, context):
    with patch("app.process_request", side_effect=RuntimeError("boom")):
        _process(context)
    _assert_events_without_external_id(transport)
