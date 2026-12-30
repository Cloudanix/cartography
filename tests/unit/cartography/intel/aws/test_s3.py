from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from botocore.exceptions import EndpointConnectionError

from cartography.intel.aws import s3

ACCOUNT_ID = '123456789012'
ACCOUNT_BLOCK = {
    'PublicAccessBlockConfiguration': {
        'BlockPublicAcls': True, 'IgnorePublicAcls': True,
        'BlockPublicPolicy': False, 'RestrictPublicBuckets': True,
    },
}


def _session(response=None, error=None):
    session = MagicMock()
    get_block = session.client.return_value.get_public_access_block
    get_block.return_value = response
    get_block.side_effect = error
    return session


def _client_error(code):
    return ClientError({'Error': {'Code': code, 'Message': code}}, 'GetPublicAccessBlock')


def test_account_public_access_block_set():
    session = _session(response=ACCOUNT_BLOCK)

    block = s3.get_account_public_access_block(session, ACCOUNT_ID, 'eu-west-1')

    assert s3.parse_account_public_access_block(block) == {
        's3_block_public_acls': True,
        's3_ignore_public_acls': True,
        's3_block_public_policy': False,
        's3_restrict_public_buckets': True,
    }
    session.client.assert_called_once()
    assert session.client.call_args.args == ('s3control',)
    assert session.client.call_args.kwargs['region_name'] == 'eu-west-1'
    session.client.return_value.get_public_access_block.assert_called_once_with(AccountId=ACCOUNT_ID)


def test_account_public_access_block_not_configured_blocks_nothing():
    block = s3.get_account_public_access_block(
        _session(error=_client_error('NoSuchPublicAccessBlockConfiguration')), ACCOUNT_ID, 'us-east-1',
    )

    assert s3.parse_account_public_access_block(block) == {
        's3_block_public_acls': False,
        's3_ignore_public_acls': False,
        's3_block_public_policy': False,
        's3_restrict_public_buckets': False,
    }


def test_account_public_access_block_unknown_when_unreadable():
    # Unknown is stored as null, which the exposure gate reads as "not blocked" (fail-safe).
    unknown = dict.fromkeys(
        ['s3_block_public_acls', 's3_ignore_public_acls', 's3_block_public_policy', 's3_restrict_public_buckets'],
    )
    for error in (_client_error('AccessDenied'), EndpointConnectionError(endpoint_url='https://s3-control')):
        block = s3.get_account_public_access_block(_session(error=error), ACCOUNT_ID, 'us-east-1')

        assert block is None
        assert s3.parse_account_public_access_block(block) == unknown


def _bucket_block(response=None, error=None):
    """The row stored for a bucket when the AWS call gives this response or error."""
    client = MagicMock()
    client.get_public_access_block.return_value = response
    client.get_public_access_block.side_effect = error
    row = s3.parse_public_access_block('bucket-1', s3.get_public_access_block({'Name': 'bucket-1'}, client))
    client.get_public_access_block.assert_called_once_with(Bucket='bucket-1')
    return row


def test_bucket_public_access_block_set():
    assert _bucket_block(response=ACCOUNT_BLOCK) == {
        'bucket': 'bucket-1',
        'block_public_acls': True,
        'ignore_public_acls': True,
        'block_public_policy': False,
        'restrict_public_buckets': True,
    }


def test_bucket_public_access_block_not_configured_blocks_nothing():
    assert _bucket_block(error=_client_error('NoSuchPublicAccessBlockConfiguration')) == {
        'bucket': 'bucket-1',
        'block_public_acls': False,
        'ignore_public_acls': False,
        'block_public_policy': False,
        'restrict_public_buckets': False,
    }


def test_bucket_public_access_block_unknown_when_unreadable():
    # The row is still loaded, so its nulls clear what an earlier sync stored.
    for error in (
        _client_error('AccessDenied'), _client_error('NoSuchBucket'),
        EndpointConnectionError(endpoint_url='https://s3'),
    ):
        assert _bucket_block(error=error) == {
            'bucket': 'bucket-1',
            'block_public_acls': None,
            'ignore_public_acls': None,
            'block_public_policy': None,
            'restrict_public_buckets': None,
        }


def test_bucket_public_access_block_other_errors_are_raised():
    with pytest.raises(ClientError):
        _bucket_block(error=_client_error('SlowDown'))


def _run_sync(monkeypatch, failing_step=None):
    """Runs s3.sync() with every step stubbed. Returns the steps in order, with the values set on the buckets."""
    calls = []

    def stub(name, result=None):
        def run(*args, **kwargs):
            calls.append(name)
            if name == failing_step:
                raise RuntimeError(name)
            return result
        monkeypatch.setattr(s3, name, run)

    stub('get_s3_bucket_list', {'Buckets': []})
    stub('get_account_public_access_block', {})
    for name in (
        'load_s3_buckets', 'load_account_public_access_block', 'get_s3_bucket_details', 'load_s3_details',
        'cleanup_s3_bucket_acl_and_policy', 'cleanup_s3_buckets', 'merge_module_sync_metadata',
    ):
        stub(name)
    monkeypatch.setattr(
        s3, 'set_account_restrict_on_buckets', lambda _session, account_id, value: calls.append((account_id, value)),
    )
    try:
        s3.sync(MagicMock(), MagicMock(), ['us-east-1'], ACCOUNT_ID, 1, {})
    except RuntimeError:
        assert failing_step
    return calls


def test_sync_clears_the_account_setting_first_and_sets_it_after_the_cleanup(monkeypatch):
    calls = _run_sync(monkeypatch)

    assert calls[0] == (ACCOUNT_ID, None)
    assert calls.index((ACCOUNT_ID, False)) == calls.index('cleanup_s3_buckets') + 1


def test_failed_sync_leaves_the_account_setting_unknown(monkeypatch):
    for step in ('get_s3_bucket_list', 'load_s3_details', 'cleanup_s3_buckets'):
        calls = _run_sync(monkeypatch, failing_step=step)

        assert [call for call in calls if isinstance(call, tuple)] == [(ACCOUNT_ID, None)]


def test_old_policy_documents_are_cleared_before_the_new_ones_are_loaded(monkeypatch):
    writes = []
    monkeypatch.setattr(s3, 'run_write_query', lambda _session, query, **params: writes.append((query, params)))
    monkeypatch.setattr(s3, 'load_graph_data', lambda _session, _query, rows, **_params: writes.append(rows))

    # No bucket has a policy any more: there is nothing to load, and the old ones must still go.
    s3._load_s3_policies(MagicMock(), [], ACCOUNT_ID, 1, MagicMock())

    (query, params), rows = writes
    assert 'REMOVE s.policy_document' in query
    assert params == {'AWS_ACCOUNT_ID': ACCOUNT_ID}
    assert rows == []
