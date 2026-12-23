import base64
import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import main


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("CDX_TOKEN_URI", "https://token.example")
    monkeypatch.setenv("OCI_CONFIG", "config")


def _github_token(body):
    return json.loads(base64.b64decode(body["github_config"]))["organization"][0]["token"]


# Handler, sync runner, body field, header, and how the sync body exposes the value.
CREDENTIALS = [
    (
        main.gcp_process_request, "run_gcp", "accountEmail", "x-cloudanix-gcp-account-email",
        lambda body: body["credentials"]["account_email"],
    ),
    (
        main.oci_process_request, "run_oci", "tenancyOcid", "x-cloudanix-oci-tenancy-ocid",
        lambda body: body["params"]["tenancyOCID"],
    ),
    (
        main.oci_process_request, "run_oci", "userOcid", "x-cloudanix-oci-user-ocid",
        lambda body: body["params"]["userOcid"],
    ),
    (
        main.oci_process_request, "run_oci", "fingerprint", "x-cloudanix-oci-fingerprint",
        lambda body: body["params"]["fingerprint"],
    ),
    (main.github_process_request, "run_github", "token", "x-cloudanix-github-auth-token", _github_token),
    (
        main.bitbucket_process_request, "run_bitbucket", "accessToken", "x-cloudanix-bitbucket-access-token",
        lambda body: body["bitbucket"]["access_token"],
    ),
    (
        main.gitlab_process_request, "run_gitlab", "accessToken", "x-cloudanix-gitlab-access-token",
        lambda body: body["gitlab"]["access_token"],
    ),
]


def _sync_body(handler, runner, **overrides):
    """Run a request with the sync mocked; return the body the sync got."""
    params = {"eventId": "evt-1", "workspace": {"account_id": "ws", "id_string": "acct"}, **overrides}
    with patch(f"main.cartography.cli.{runner}", return_value={"status": "success"}) as run, \
            patch("main.publish_response"):
        handler(MagicMock(), params)
    return run.call_args.args[0]


@pytest.mark.parametrize("handler, runner, field, header, read", CREDENTIALS)
def test_header_wins_over_body(handler, runner, field, header, read):
    # Cloud Run forwards Title-Case names, other receivers lower-case ones.
    for name in (header, header.title()):
        for from_body in ({}, {field: "from-body"}):
            assert read(_sync_body(handler, runner, headers={name: "from-header"}, **from_body)) == "from-header"


@pytest.mark.parametrize("handler, runner, field, header, read", CREDENTIALS)
def test_absent_or_blank_header_falls_back_to_body(handler, runner, field, header, read):
    for headers in (None, {}, {header: ""}, {"Other": "o"}):
        assert read(_sync_body(handler, runner, headers=headers, **{field: "from-body"})) == "from-body"


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({"X-Cloudanix-Gitlab-Hosted-Domain": "https://git.example"}, "https://git.example"),
        ({"x-cloudanix-gitlab-hosted-domain": "https://git.example"}, "https://git.example"),
        ({}, "https://gitlab.com"),
    ],
)
def test_gitlab_hosted_domain_header_is_read_in_any_case(headers, expected):
    body = _sync_body(main.gitlab_process_request, "run_gitlab", headers=headers)
    assert body["gitlab"]["hosted_domain"] == expected
