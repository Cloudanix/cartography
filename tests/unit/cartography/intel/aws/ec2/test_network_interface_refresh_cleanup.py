from unittest.mock import MagicMock

from cartography.intel.aws.credentials import CredentialRefreshError
from cartography.intel.aws.credentials import reset_refresh_failure
from cartography.intel.aws.credentials import _mark_refresh_failed
from cartography.intel.aws.ec2 import network_interfaces


def test_sync_network_interfaces_skips_cleanup_after_refresh_failure(monkeypatch):
    reset_refresh_failure()
    statement_run = MagicMock()
    monkeypatch.setattr("cartography.graph.statement.GraphStatement.run", statement_run)
    monkeypatch.setattr(network_interfaces, "load_network_data", lambda *_, **__: None)

    boto3_session = MagicMock()
    paginator = boto3_session.client.return_value.get_paginator.return_value

    def _paginate():
        _mark_refresh_failed({})
        raise CredentialRefreshError("Failed to refresh AWS assumerole session")

    paginator.paginate.side_effect = _paginate

    network_interfaces.sync_network_interfaces(
        MagicMock(),
        boto3_session,
        ["us-east-1"],
        "111111111111",
        42,
        {
            "UPDATE_TAG": 42,
            "AWS_ID": "111111111111",
            "ORGANIZATION_ID": "o-1",
            "WORKSPACE_ID": "ws-1",
            "LIMIT_SIZE": 100,
        },
    )

    statement_run.assert_not_called()
    reset_refresh_failure()
