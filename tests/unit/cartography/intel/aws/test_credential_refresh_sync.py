from datetime import datetime
from datetime import timedelta
from datetime import timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

import cartography.intel.aws
from cartography.intel.aws.credentials import attach_refresh
from cartography.intel.aws.credentials import CredentialRefreshError
from cartography.intel.aws.credentials import reset_refresh_failure


@pytest.fixture(autouse=True)
def _reset_refresh_failure(monkeypatch):
    monkeypatch.setattr("cartography.intel.aws.credentials._REFRESH_RETRY_SECONDS", 0)
    reset_refresh_failure()
    yield
    reset_refresh_failure()


def _expired():
    return ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "DescribeInstances")


def test_service_retries_once_after_expired_token(monkeypatch):
    monkeypatch.setenv("LOCAL_RUN", "1")
    calls = {"n": 0}

    def sync_ec2(**_kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise _expired()

    refresh = MagicMock(
        return_value={
            "type": "assumerole",
            "aws_access_key_id": "new-key",
            "aws_secret_access_key": "new-secret",
            "session_token": "new-token",
            "expiration": datetime.now(timezone.utc) + timedelta(hours=1),
        },
    )
    creds = {
        "type": "assumerole",
        "aws_access_key_id": "old-key",
        "aws_secret_access_key": "old-secret",
        "session_token": "old-token",
        "expiration": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    attach_refresh(creds, refresh)

    monkeypatch.setattr(cartography.intel.aws, "RESOURCE_FUNCTIONS", {"ec2:instance": sync_ec2})
    monkeypatch.setattr(cartography.intel.aws, "_resolve_sync_regions", lambda *_: ["us-east-1"])
    monkeypatch.setattr(cartography.intel.aws, "sync_eks_node_links", lambda *_: None)
    monkeypatch.setattr(cartography.intel.aws.post_sync, "run", lambda *_: None)
    monkeypatch.setattr(cartography.intel.aws, "merge_module_sync_metadata", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        "cartography.intel.aws.credentials.boto3.Session",
        lambda **_kwargs: MagicMock(),
    )

    config = MagicMock()
    config.aws_excluded_regions = None
    config.refresh_entitlements = False
    config.params = {"workspace": {}}

    cartography.intel.aws._sync_one_account(
        MagicMock(),
        MagicMock(),
        "111111111111",
        42,
        {"AWS_ID": "111111111111"},
        ["us-east-1"],
        ["ec2:instance"],
        creds=creds,
        config=config,
    )

    assert calls["n"] == 2
    refresh.assert_called()
    assert creds["aws_access_key_id"] == "new-key"


def test_swallowed_refresh_failure_still_fails_the_account_sync(monkeypatch):
    monkeypatch.setenv("LOCAL_RUN", "1")

    def sync_ec2(**_kwargs):
        creds["_refresh_failed"] = True

    refresh = MagicMock(
        return_value={
            "type": "assumerole",
            "aws_access_key_id": "new-key",
            "aws_secret_access_key": "new-secret",
            "session_token": "new-token",
            "expiration": datetime.now(timezone.utc) + timedelta(hours=1),
        },
    )
    creds = {
        "type": "assumerole",
        "aws_access_key_id": "old-key",
        "aws_secret_access_key": "old-secret",
        "session_token": "old-token",
        "expiration": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    attach_refresh(creds, refresh)

    monkeypatch.setattr(cartography.intel.aws, "RESOURCE_FUNCTIONS", {"ec2:instance": sync_ec2})
    monkeypatch.setattr(cartography.intel.aws, "_resolve_sync_regions", lambda *_: ["us-east-1"])
    monkeypatch.setattr(
        "cartography.intel.aws.credentials.boto3.Session",
        lambda **_kwargs: MagicMock(),
    )

    config = MagicMock()
    config.aws_excluded_regions = None
    config.refresh_entitlements = False
    config.params = {"workspace": {}}

    with pytest.raises(CredentialRefreshError):
        cartography.intel.aws._sync_one_account(
            MagicMock(),
            MagicMock(),
            "111111111111",
            42,
            {"AWS_ID": "111111111111"},
            ["us-east-1"],
            ["ec2:instance"],
            creds=creds,
            config=config,
        )


def test_refresh_failure_fails_the_account_sync(monkeypatch):
    monkeypatch.setenv("LOCAL_RUN", "1")
    refresh = MagicMock(side_effect=RuntimeError("assume failed"))
    creds = {
        "type": "assumerole",
        "aws_access_key_id": "old-key",
        "aws_secret_access_key": "old-secret",
        "session_token": "old-token",
        "expiration": datetime.now(timezone.utc) + timedelta(minutes=1),
    }
    attach_refresh(creds, refresh)

    monkeypatch.setattr(cartography.intel.aws, "RESOURCE_FUNCTIONS", {"ec2:instance": lambda **_: None})
    monkeypatch.setattr(cartography.intel.aws, "_resolve_sync_regions", lambda *_: ["us-east-1"])
    monkeypatch.setattr(
        "cartography.intel.aws.credentials.boto3.Session",
        lambda **_kwargs: MagicMock(),
    )

    config = MagicMock()
    config.aws_excluded_regions = None
    config.refresh_entitlements = False
    config.params = {"workspace": {}}

    with pytest.raises(CredentialRefreshError):
        cartography.intel.aws._sync_one_account(
            MagicMock(),
            MagicMock(),
            "111111111111",
            42,
            {"AWS_ID": "111111111111"},
            ["us-east-1"],
            ["ec2:instance"],
            creds=creds,
            config=config,
        )
