import threading
import time
from unittest.mock import MagicMock
from unittest.mock import patch

import main
from cartography import util


def _params():
    return {
        "templateType": "GCPINVENTORYVIEWS",
        "eventId": "evt-1",
        "sessionString": "sess-1",
        "accountEmail": "sa@example.com",
        "workspace": {"account_id": "p1", "id_string": "ws", "data_center": "US"},
        "services": [{"name": "compute"}],
        "partial": True,
        "resultTopic": "inventory-views-requests",
    }


@patch("main.publish_response")
@patch("main.cartography.cli.run_gcp")
def test_success_reply_is_published_before_the_timeout(run_gcp, publish, monkeypatch):
    monkeypatch.setenv("CDX_TOKEN_URI", "https://token.example")
    monkeypatch.setenv("CDX_GCP_WORKER_TIMEOUT_SECONDS", "2")
    monkeypatch.setenv("CDX_GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS", "1")
    run_gcp.return_value = {"status": "success", "updateTag": 1, "pagination": None}

    main.gcp_process_request(MagicMock(), _params())

    publish.assert_called_once()
    assert publish.call_args.args[2]["status"] == "success"


@patch("main.publish_response")
@patch("main.cartography.cli.run_gcp")
def test_timeout_publishes_failure_before_the_function_is_killed(run_gcp, publish, monkeypatch):
    # cloudanix-web #5688 / #5336: a 540s kill publishes nothing, so the group stays running.
    monkeypatch.setenv("CDX_TOKEN_URI", "https://token.example")
    monkeypatch.setenv("CDX_GCP_WORKER_TIMEOUT_SECONDS", "0.3")
    monkeypatch.setenv("CDX_GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS", "0.15")

    def slow_sync(_body):
        util.set_sync_step("vm_precheck:pickme-production-210708")
        time.sleep(0.5)
        return {"status": "success", "updateTag": 1, "pagination": None}

    run_gcp.side_effect = slow_sync
    main.gcp_process_request(MagicMock(), _params())

    assert publish.call_count == 1
    resp = publish.call_args.args[2]
    assert resp["status"] == "failure"
    assert resp["timedOut"] is True
    assert "timed out" in resp["message"]
    assert "vm_precheck:pickme-production-210708" in resp["message"]


def test_sync_step_is_visible_from_another_thread():
    util.set_sync_step("compute:p1")
    seen = []

    def reader():
        seen.append(util.current_sync_step())

    thread = threading.Thread(target=reader)
    thread.start()
    thread.join()
    assert seen == ["compute:p1"]
