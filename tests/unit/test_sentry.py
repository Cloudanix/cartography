"""
Sentry must never receive frame locals or credential-named values. Sync code keeps raw AWS API
responses (stack parameters, environment variables) in local variables, so these tests send real
events through a capturing transport and check the serialized envelopes.
"""
from typing import Any
from unittest import mock

import pytest
import sentry_sdk
from sentry_sdk.envelope import Envelope
from sentry_sdk.transport import Transport

from utils import sentry as sentry_util
from utils.sentry import FILTERED
from utils.sentry import scrub

PLANTED_VALUE = "planted-value-that-must-never-leave-0123456789"
DSN = "https://public@example.invalid/1"


class _CaptureTransport(Transport):
    def __init__(self) -> None:
        super().__init__()
        self.payloads: list[bytes] = []

    def capture_envelope(self, envelope: Envelope) -> None:
        self.payloads.append(envelope.serialize())


def _init_kwargs() -> dict[str, Any]:
    with mock.patch.object(sentry_sdk, "init") as fake_init:
        sentry_util.init_sentry(DSN)
    return dict(fake_init.call_args.kwargs)


@pytest.fixture
def transport(monkeypatch):
    """Re-run the real init with init_sentry's options plus a capturing transport."""
    monkeypatch.setenv("CDX_APP_ENV", "PRODUCTION")
    capture = _CaptureTransport()
    sentry_sdk.init(transport=capture, **_init_kwargs())
    yield capture
    sentry_sdk.get_client().close()
    sentry_sdk.init(dsn=None)
    # Tags, extras and breadcrumbs live on the scopes, not the client; keep them out of other tests.
    sentry_sdk.get_isolation_scope().clear()
    sentry_sdk.get_current_scope().clear()


def _sent(capture: _CaptureTransport) -> bytes:
    sentry_sdk.flush()
    return b"".join(capture.payloads)


def _raise_with_local_secret() -> None:
    # A frame local that Sentry would collect with include_local_variables=True.
    stack_parameters = [{"ParameterKey": "DbUrl", "ParameterValue": PLANTED_VALUE}]
    if stack_parameters:
        raise ValueError("sync failed")


def test_init_turns_off_locals_and_pii():
    kwargs = _init_kwargs()

    assert kwargs["include_local_variables"] is False
    assert kwargs["send_default_pii"] is False
    assert kwargs["before_send"] is sentry_util.scrub_event
    assert kwargs["before_send_transaction"] is sentry_util.scrub_event
    assert kwargs["before_breadcrumb"] is sentry_util.scrub_breadcrumb


def test_exception_frame_locals_never_sent(transport):
    try:
        _raise_with_local_secret()
    except ValueError as error:
        sentry_util.capture_error("sync failed", error, extra={"resource_id": "stack-1"})

    sent = _sent(transport)
    assert b"sync failed" in sent
    assert b"stack-1" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_frame_vars_dropped_even_if_collected(transport):
    # include_local_variables could be turned back on; before_send must still drop the locals.
    sentry_sdk.get_client().options["include_local_variables"] = True
    try:
        _raise_with_local_secret()
    except ValueError as error:
        sentry_sdk.capture_exception(error)

    sent = _sent(transport)
    assert b"sync failed" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_capture_error_extra_scrubbed_by_key(transport):
    try:
        raise ValueError("lookup failed")
    except ValueError as error:
        sentry_util.capture_error("lookup failed", error, extra={"resource_id": "r-1", "db_password": PLANTED_VALUE})

    sent = _sent(transport)
    assert b"r-1" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_capture_warning_context_scrubbed_by_key(transport):
    sentry_util.capture_warning("odd state", extra={"nested": {"api_key": PLANTED_VALUE}})

    sent = _sent(transport)
    assert b"odd state" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_tags_and_breadcrumbs_scrubbed(transport):
    sentry_sdk.set_tag("session_id", PLANTED_VALUE)
    sentry_sdk.add_breadcrumb(message="call", data={"SessionToken": PLANTED_VALUE})
    sentry_util.capture_warning("after breadcrumb")

    sent = _sent(transport)
    assert b"after breadcrumb" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_transaction_tags_scrubbed(transport):
    # traces_sample_rate is 0.1 in production; force sampling so the transaction is sent.
    with sentry_sdk.start_transaction(name="sync-transaction", sampled=True) as transaction:
        transaction.set_tag("SessionToken", PLANTED_VALUE)

    sent = _sent(transport)
    assert b"sync-transaction" in sent
    assert PLANTED_VALUE.encode() not in sent


def test_scrub_matches_pascal_case_keys_at_any_depth():
    value = {
        "context": {
            "KeyPair": {"PrivateKey": PLANTED_VALUE, "Name": "keep"},
            "Storage": [{"ConnectionString": PLANTED_VALUE, "AccountKey": PLANTED_VALUE}],
            "AccessKey": PLANTED_VALUE,
            "KeyMaterial": PLANTED_VALUE,
            "db-passwd": PLANTED_VALUE,
        },
    }

    scrubbed = scrub(value)

    assert PLANTED_VALUE not in repr(scrubbed)
    assert scrubbed["context"]["KeyPair"] == {"PrivateKey": FILTERED, "Name": "keep"}
    assert scrubbed["context"]["Storage"] == [{"ConnectionString": FILTERED, "AccountKey": FILTERED}]


def test_scrub_filters_external_id_keys():
    keys = ["externalId", "external_id", "X-Cloudanix-Aws-External-Id", "sts_externalid"]

    assert scrub({key: PLANTED_VALUE for key in keys}) == {key: FILTERED for key in keys}


def test_scrub_nested_and_does_not_mutate():
    value = {"a": [{"ClientSecret": "x"}], "b": ("y", {"token": "z"}), "id": "keep"}

    assert scrub(value) == {"a": [{"ClientSecret": FILTERED}], "b": ("y", {"token": FILTERED}), "id": "keep"}
    assert value["a"] == [{"ClientSecret": "x"}]
