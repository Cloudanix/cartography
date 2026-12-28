import json
import threading
import time
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import main
from cartography import util

SUCCESS = {"status": "success", "updateTag": 1, "pagination": None}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("CDX_TOKEN_URI", "https://token.example")
    monkeypatch.setenv("CDX_PROJECT_ID", "project")
    monkeypatch.setenv("CDX_CARTOGRAPHY_RESULT_TOPIC", "result-topic")


@pytest.fixture
def short_timeout(monkeypatch):
    """The watchdog publishes 0.1s into the run."""
    monkeypatch.setenv("CDX_GCP_WORKER_TIMEOUT_SECONDS", "5.1")
    monkeypatch.setenv("CDX_GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS", "5")


def _params(**extra):
    return {
        "templateType": "GCPINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "sess-1",
        "headers": {"x-cloudanix-gcp-account-email": "sa@example.com"},
        "workspace": {"account_id": "p1", "id_string": "ws", "data_center": "US"},
        "services": [{"name": "compute"}],
        "partial": True,
        "resultTopic": "inventory-topic",
        **extra,
    }


def _slow_sync(step=None):
    def run(_body):
        if step:
            util.set_sync_step(step)
        time.sleep(0.4)
        return dict(SUCCESS)
    return run


@patch("main.publish_response")
@patch("main.cartography.cli.run_gcp", return_value=dict(SUCCESS))
def test_success_reply_is_published_before_the_timeout(run_gcp, publish):
    main.gcp_process_request(MagicMock(), _params())

    publish.assert_called_once()
    assert publish.call_args.args[2]["status"] == "success"


@patch("main.publish_response")
@patch("main.cartography.cli.run_gcp", side_effect=_slow_sync("vm_precheck:project-1"))
def test_timeout_publishes_failure_before_the_function_is_killed(run_gcp, publish, short_timeout):
    # cloudanix-web #5688 / #5336: a killed worker publishes nothing, so the group stays running.
    main.gcp_process_request(MagicMock(), _params())

    # The sync's own late success is not published on top of the failure.
    publish.assert_called_once()
    resp = publish.call_args.args[2]
    assert resp["status"] == "failure"
    assert resp["timedOut"] is True
    assert "timed out" in resp["message"]
    assert "vm_precheck:project-1" in resp["message"]


@patch("main.cartography.cli.run_gcp", side_effect=_slow_sync())
def test_handler_waits_for_a_timeout_reply_still_being_published(run_gcp, short_timeout):
    # The sync returns while the watchdog is mid-publish. Returning then could drop the reply.
    finished = threading.Event()

    def slow_publish(*_args):
        time.sleep(0.8)
        finished.set()

    with patch("main.publish_response", side_effect=slow_publish):
        main.gcp_process_request(MagicMock(), _params())
        assert finished.is_set()


@patch("main.publish_response")
@patch("main.cartography.cli.run_gcp", side_effect=_slow_sync())
def test_timeout_reply_does_not_name_the_step_of_an_earlier_request(run_gcp, publish, short_timeout):
    util.set_sync_step("compute:project-of-an-earlier-request")
    main.gcp_process_request(MagicMock(), _params())

    message = publish.call_args.args[2]["message"]
    assert "project-of-an-earlier-request" not in message
    assert "last step: starting" in message


@pytest.mark.parametrize("result_topic, published_to", [("inventory-topic", "inventory-topic"), (None, "result-topic")])
@patch("main.cartography.cli.run_gcp", side_effect=_slow_sync())
def test_timeout_does_not_start_entitlement_processing(run_gcp, short_timeout, result_topic, published_to):
    params = _params(resultTopic=result_topic, iamEntitlementRequestTopic="entitlement-topic")
    with patch("main.PubSubLibrary") as pubsub:
        main.gcp_process_request(MagicMock(), params)

    published = {call.args[2]: json.loads(call.args[1]) for call in pubsub.return_value.publish.call_args_list}
    assert list(published) == [published_to]
    assert published[published_to]["status"] == "failure"
