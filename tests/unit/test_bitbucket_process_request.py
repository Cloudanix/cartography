from unittest.mock import MagicMock
from unittest.mock import patch

import main


def _params(**overrides):
    params = {
        "templateType": "BITBUCKETINVENTORYVIEWS",
        "eventId": "evt-1",
        "workspace": {"account_id": "ws", "id_string": "acct", "data_center": "US"},
        "services": [],
    }
    params.update(overrides)
    return params


@patch("main.publish_response")
@patch("main.cartography.cli.run_bitbucket")
def test_uses_only_access_token(run_bitbucket, _publish):
    run_bitbucket.return_value = {"status": "success"}

    params = _params(
        headers={"x-cloudanix-bitbucket-access-token": "at-1"},
        accessToken="body", refreshToken="rt", workspaceAccessToken="wat",
    )
    main.bitbucket_process_request(MagicMock(), params)

    body = run_bitbucket.call_args.args[0]
    assert body["bitbucket"] == {"access_token": "at-1"}


@patch("main.publish_response")
@patch("main.cartography.cli.run_bitbucket")
def test_missing_access_token_header_has_no_fallback(run_bitbucket, _publish):
    # Nothing in the body may be used instead. The sync itself refuses a missing token.
    run_bitbucket.return_value = {"status": "success"}

    params = _params(accessToken="body", workspaceAccessToken="wat", refreshToken="rt")
    main.bitbucket_process_request(MagicMock(), params)

    assert run_bitbucket.call_args.args[0]["bitbucket"] == {"access_token": None}


def test_no_backend_refresh_helper():
    assert not hasattr(main, "get_bitbucket_access_token")
