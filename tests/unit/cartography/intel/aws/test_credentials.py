from datetime import datetime
from datetime import timedelta
from datetime import timezone
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import ClientError

from cartography.intel.aws.credentials import attach_refresh
from cartography.intel.aws.credentials import CredentialRefreshError
from cartography.intel.aws.credentials import ensure_fresh_credentials
from cartography.intel.aws.credentials import is_expired_token_error
from cartography.intel.aws.credentials import refresh_failed
from cartography.intel.aws.credentials import reset_refresh_failure
from cartography.intel.aws.credentials import session_from_credentials


@pytest.fixture(autouse=True)
def _reset_refresh_failure(monkeypatch):
    monkeypatch.setattr("cartography.intel.aws.credentials._REFRESH_RETRY_SECONDS", 0)
    reset_refresh_failure()
    yield
    reset_refresh_failure()


def _assumerole_creds(expiration, refresh=None):
    creds = {
        "type": "assumerole",
        "aws_access_key_id": "old-key",
        "aws_secret_access_key": "old-secret",
        "session_token": "old-token",
        "expiration": expiration,
    }
    if refresh is not None:
        attach_refresh(creds, refresh)
    return creds


def _fresh_creds():
    return {
        "type": "assumerole",
        "aws_access_key_id": "new-key",
        "aws_secret_access_key": "new-secret",
        "session_token": "new-token",
        "expiration": datetime.now(timezone.utc) + timedelta(hours=1),
    }


def test_refresh_runs_when_less_than_five_minutes_remain():
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=4), refresh)

    ensure_fresh_credentials(creds)

    refresh.assert_called_once()
    assert creds["aws_access_key_id"] == "new-key"
    assert creds["session_token"] == "new-token"
    assert callable(creds["refresh"])


def test_refresh_is_skipped_when_more_than_five_minutes_remain():
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=20), refresh)

    ensure_fresh_credentials(creds)

    refresh.assert_not_called()
    assert creds["aws_access_key_id"] == "old-key"


def test_force_refresh_runs_even_when_the_token_is_still_valid():
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=20), refresh)

    ensure_fresh_credentials(creds, force=True)

    refresh.assert_called_once()
    assert creds["aws_access_key_id"] == "new-key"


def test_refresh_failure_raises_and_keeps_the_old_keys():
    refresh = MagicMock(side_effect=RuntimeError("assume failed"))
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=1), refresh)

    with pytest.raises(CredentialRefreshError):
        ensure_fresh_credentials(creds)

    assert creds["aws_access_key_id"] == "old-key"
    assert refresh_failed(creds)
    assert refresh.call_count == 3


def test_self_credentials_are_not_refreshed():
    refresh = MagicMock()
    creds = {
        "type": "self",
        "aws_access_key_id": "a",
        "aws_secret_access_key": "b",
        "refresh": refresh,
    }

    ensure_fresh_credentials(creds)

    refresh.assert_not_called()


def test_expired_token_codes_are_detected():
    error = ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "DescribeInstances")
    wrapped = RuntimeError("sync failed")
    wrapped.__cause__ = error

    assert is_expired_token_error(error)
    assert is_expired_token_error(wrapped)
    assert not is_expired_token_error(
        ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeInstances"),
    )


def test_session_from_credentials_uses_refreshed_keys():
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=1), refresh)

    session = session_from_credentials(creds)

    refresh.assert_called_once()
    frozen = session.get_credentials().get_frozen_credentials()
    assert frozen.access_key == "new-key"
    assert frozen.token == "new-token"
    assert isinstance(session.get_credentials(), RefreshableCredentials)


def test_refreshable_session_reassumes_when_the_live_token_is_near_expiry():
    reset_refresh_failure()
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=20), refresh)

    session = session_from_credentials(creds)
    refresh.assert_not_called()

    near_expiry = datetime.now(timezone.utc) + timedelta(minutes=4)
    creds["expiration"] = near_expiry
    session.get_credentials()._expiry_time = near_expiry
    frozen = session.get_credentials().get_frozen_credentials()

    refresh.assert_called_once()
    assert frozen.access_key == "new-key"
    assert frozen.token == "new-token"
    assert creds["aws_access_key_id"] == "new-key"


def test_refresh_failure_blocks_cleanup_until_reset():
    reset_refresh_failure()
    refresh = MagicMock(side_effect=RuntimeError("assume failed"))
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=1), refresh)

    with pytest.raises(CredentialRefreshError):
        ensure_fresh_credentials(creds)

    assert refresh_failed()
    reset_refresh_failure(creds)
    assert not refresh_failed()
    assert "_refresh_failed" not in creds


def test_successful_refresh_does_not_clear_an_earlier_failure():
    refresh = MagicMock(side_effect=[RuntimeError("throttled"), RuntimeError("throttled"), RuntimeError("throttled"), _fresh_creds()])
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=1), refresh)

    with pytest.raises(CredentialRefreshError):
        ensure_fresh_credentials(creds)
    assert refresh_failed()

    creds["expiration"] = datetime.now(timezone.utc) + timedelta(minutes=1)
    ensure_fresh_credentials(creds)

    assert creds["aws_access_key_id"] == "new-key"
    assert refresh_failed()


def test_force_refresh_skips_when_another_thread_already_renewed_the_key():
    refresh = MagicMock(return_value=_fresh_creds())
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=20), refresh)
    creds["aws_access_key_id"] = "new-key"

    ensure_fresh_credentials(creds, force=True, stale_key_id="old-key")

    refresh.assert_not_called()
    assert creds["aws_access_key_id"] == "new-key"


def test_refresh_retries_a_transient_assume_error():
    refresh = MagicMock(side_effect=[RuntimeError("throttled"), _fresh_creds()])
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=1), refresh)

    ensure_fresh_credentials(creds)

    assert refresh.call_count == 2
    assert creds["aws_access_key_id"] == "new-key"
    assert not refresh_failed()


def test_assumerole_session_without_refresh_callback_stays_static():
    creds = _assumerole_creds(datetime.now(timezone.utc) + timedelta(minutes=20))

    with patch("cartography.intel.aws.credentials.boto3.Session") as session:
        session_from_credentials(creds)

    session.assert_called_once_with(
        aws_access_key_id="old-key",
        aws_secret_access_key="old-secret",
        aws_session_token="old-token",
    )
