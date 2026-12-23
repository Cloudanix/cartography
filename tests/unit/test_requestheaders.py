import pytest

from utils.requestheaders import get_header
from utils.requestheaders import HEADER_GITHUB_AUTH_TOKEN


@pytest.mark.parametrize(
    "name", ["x-cloudanix-github-auth-token", "X-Cloudanix-Github-Auth-Token", "X-CLOUDANIX-GITHUB-AUTH-TOKEN"],
)
def test_header_is_found_in_any_case(name):
    assert get_header({"headers": {"Other": "o", name: " value "}}, HEADER_GITHUB_AUTH_TOKEN) == "value"


@pytest.mark.parametrize(
    "request_body",
    [
        {},
        {"headers": None},
        {"headers": {}},
        {"headers": {"Other": "o"}},
        {"headers": {HEADER_GITHUB_AUTH_TOKEN: ""}},
        {"headers": {HEADER_GITHUB_AUTH_TOKEN: "  "}},
        {"headers": {HEADER_GITHUB_AUTH_TOKEN: None}},
    ],
)
def test_absent_or_blank_header_is_none(request_body):
    assert get_header(request_body, HEADER_GITHUB_AUTH_TOKEN) is None
