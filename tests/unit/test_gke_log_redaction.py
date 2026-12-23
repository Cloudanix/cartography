import json
from unittest.mock import MagicMock
from unittest.mock import patch

import gke

TOKEN = "placeholder-credential"


def test_worker_logs_identifiers_not_the_message(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.setenv(name, "x")
    request = {
        "templateType": "GITHUBINVENTORYVIEWS",
        "eventId": "evt-1",
        "token": TOKEN,
        "headers": {"x-cloudanix-github-auth-token": TOKEN},
    }
    received = MagicMock(ack_id="ack-1")
    received.message.data = json.dumps(request).encode()
    logger = MagicMock()
    with patch("gke.lgr.get_logger", return_value=logger), \
            patch("gke.github_process_request", return_value={"status": "success"}):
        assert gke.task_processing_handler(MagicMock(), "subscription", received) is True
    logged = str(logger.mock_calls)
    assert TOKEN not in logged
    assert "evt-1" in logged
