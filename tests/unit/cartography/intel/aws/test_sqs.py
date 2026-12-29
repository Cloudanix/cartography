from unittest.mock import MagicMock

import pytest

from cartography.intel.aws import sqs

ACCOUNT_ID = '111111111111'
QUEUE_ARN = f'arn:aws:sqs:us-east-1:{ACCOUNT_ID}:orders'


def _loaded_queue(mocker, **attributes):
    load = mocker.patch.object(sqs, 'load_graph_data')
    queue = {'QueueArn': QUEUE_ARN, 'CreatedTimestamp': '1', 'LastModifiedTimestamp': '1', **attributes}
    sqs.load_sqs_queues(MagicMock(), {'https://queue': queue}, 'us-east-1', ACCOUNT_ID, 1)
    # The queues are loaded first, the dead-letter links second.
    return load.call_args_list[0].args[2][0]


@pytest.mark.parametrize(
    'attributes, expected', [
        ({'SqsManagedSseEnabled': 'true'}, True),
        ({'SqsManagedSseEnabled': 'false'}, False),
        ({}, None),
    ],
)
def test_managed_encryption_is_stored_as_a_boolean_and_unknown_stays_unknown(mocker, attributes, expected):
    assert _loaded_queue(mocker, **attributes)['sqs_managed_sse_enabled'] is expected
