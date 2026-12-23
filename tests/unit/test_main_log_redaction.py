import base64
import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import main

SECRET = "placeholder-credential"
RUNNERS = {
    "GCPINVENTORYVIEWS": "run_gcp",
    "GITHUBINVENTORYVIEWS": "run_github",
    "BITBUCKETINVENTORYVIEWS": "run_bitbucket",
    "GITLABINVENTORYVIEWS": "run_gitlab",
    "AZUREDEVOPSINVENTORYVIEWS": "run_azure_devops",
    "OCIINVENTORYVIEWS": "run_oci",
}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD", "CDX_TOKEN_URI", "OCI_CONFIG"):
        monkeypatch.setenv(name, "x")


def _event(template_type):
    request = {
        "templateType": template_type,
        "eventId": "evt-1",
        "workspace": {"account_id": "ws", "id_string": "acct"},
        "accountEmail": SECRET,
        "token": SECRET,
        "accessToken": SECRET,
        "userOcid": SECRET,
        "headers": {"x-cloudanix-github-auth-token": SECRET},
    }
    return {"data": base64.b64encode(json.dumps(request).encode())}


@pytest.mark.parametrize("template_type, runner", RUNNERS.items())
def test_worker_logs_identifiers_not_the_message_or_the_result(template_type, runner):
    logger = MagicMock()
    result = {"status": "success", "message": SECRET}
    with patch("main.lgr.get_logger", return_value=logger), \
            patch(f"main.cartography.cli.{runner}", return_value=result), \
            patch("main.publish_response"):
        main.gcp_cartography_worker(_event(template_type), None)
    logged = str(logger.mock_calls)
    assert SECRET not in logged
    assert "evt-1" in logged


def test_unparseable_message_is_not_logged():
    logger = MagicMock()
    with patch("main.lgr.get_logger", return_value=logger):
        result = main.gcp_cartography_worker({"data": base64.b64encode(SECRET.encode())}, None)
    assert result["status"] == "failure"
    assert SECRET not in str(logger.mock_calls)
