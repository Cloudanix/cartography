from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import app


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.setenv(name, "x")


def _sync_body(**overrides):
    """Run an Azure request with the sync mocked; return the body the sync got."""
    request = {"templateType": "AZUREINVENTORYVIEWS", "eventId": "evt-1", "workspace": {"account_id": "sub"}}
    request.update(overrides)
    with patch("app.cartography.cli.run_azure", return_value={"status": "success"}) as run_azure, \
            patch("app.publish_response"):
        app.process_request(MagicMock(), request)
    return run_azure.call_args.args[0]


@pytest.mark.parametrize("name", ["x-cloudanix-azure-refresh-token", "X-Cloudanix-Azure-Refresh-Token"])
@pytest.mark.parametrize("body", [{}, {"refreshToken": "from-body"}])
def test_refresh_token_header_wins_over_body(name, body):
    assert _sync_body(headers={name: "from-header"}, **body)["azure"]["refresh_token"] == "from-header"


@pytest.mark.parametrize("request_headers", [{}, {"headers": {}}, {"headers": {"x-cloudanix-azure-refresh-token": ""}}])
def test_refresh_token_falls_back_to_body(request_headers):
    assert _sync_body(refreshToken="from-body", **request_headers)["azure"]["refresh_token"] == "from-body"


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({"x-cloudanix-azure-auth-mode": "service_principal"}, "service_principal"),
        ({"X-Cloudanix-Azure-Auth-Mode": "service_principal"}, "service_principal"),
        ({}, "user_impersonation"),
        (None, "user_impersonation"),
    ],
)
def test_auth_mode_header_is_read_in_any_case(headers, expected):
    params = _sync_body(headers=headers)["params"]
    assert params["authMode"] == expected
    assert "headers" not in params
