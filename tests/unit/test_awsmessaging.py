from types import SimpleNamespace
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from botocore.exceptions import EndpointConnectionError

from libraries.awsmessaging import AwsMessaging
from libraries.awsmessaging import dead_letter_queue
from libraries.awsmessaging import is_sns_topic
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError

QUEUE_URL = "https://sqs.us-east-2.amazonaws.com/123456789012/cdx-git-github-cartography-events"
FIFO_URL = "https://sqs.us-east-2.amazonaws.com/123456789012/inventory-requests.fifo"
TOPIC_ARN = "arn:aws:sns:us-east-2:123456789012:inventory-results"


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "boom"}}, "Operation")


@pytest.fixture
def aws():
    """AwsMessaging with its SQS and SNS clients replaced by mocks."""
    sqs, sns = MagicMock(), MagicMock()
    sqs.get_queue_url.return_value = {"QueueUrl": QUEUE_URL}
    sqs.send_message.return_value = {"MessageId": "m-1"}
    sns.publish.return_value = {"MessageId": "m-2"}

    clients = {"sqs": sqs, "sns": sns}
    with patch("libraries.awsmessaging.boto3.client", side_effect=lambda service, **kwargs: clients[service]):
        yield SimpleNamespace(messaging=AwsMessaging(region="us-east-2"), sqs=sqs, sns=sns)


def test_dead_letter_queue_name_url_and_fifo():
    assert dead_letter_queue("cdx-git-github-cartography-events") == "cdx-git-github-cartography-events-dlq"
    assert dead_letter_queue(QUEUE_URL) == f"{QUEUE_URL}-dlq"
    assert dead_letter_queue(FIFO_URL) == FIFO_URL.replace(".fifo", "-dlq.fifo")


@pytest.mark.parametrize(
    "destination, expected",
    [
        (TOPIC_ARN, True),
        ("arn:aws-cn:sns:cn-north-1:123456789012:results", True),
        ("arn:aws:sqs:us-east-2:123456789012:queue", False),
        (QUEUE_URL, False),
        ("cdx-git-github-cartography-events", False),
    ],
)
def test_is_sns_topic(destination, expected):
    assert is_sns_topic(destination) is expected


def test_queue_url_is_used_as_is(aws):
    assert aws.messaging.queue_url(QUEUE_URL) == QUEUE_URL
    aws.sqs.get_queue_url.assert_not_called()


def test_queue_name_is_resolved_once(aws):
    assert aws.messaging.queue_url("cdx-git-github-cartography-events") == QUEUE_URL
    assert aws.messaging.queue_url("cdx-git-github-cartography-events") == QUEUE_URL

    aws.sqs.get_queue_url.assert_called_once_with(QueueName="cdx-git-github-cartography-events")


def test_unknown_queue_name_raises_request_error(aws):
    aws.sqs.get_queue_url.side_effect = _client_error("AWS.SimpleQueueService.NonExistentQueue")

    with pytest.raises(AWSRequestError):
        aws.messaging.queue_url("missing")


def test_publish_to_queue_by_name(aws):
    assert aws.messaging.publish("cdx-git-github-cartography-events", '{"a": 1}') is True

    aws.sqs.send_message.assert_called_once_with(QueueUrl=QUEUE_URL, MessageBody='{"a": 1}')
    aws.sns.publish.assert_not_called()


def test_publish_carries_attributes_and_skips_empty_ones(aws):
    aws.messaging.publish(QUEUE_URL, "{}", {"accountString": "acct", "trace_id": ""})

    assert aws.sqs.send_message.call_args.kwargs["MessageAttributes"] == {
        "accountString": {"DataType": "String", "StringValue": "acct"},
    }


def test_publish_to_fifo_queue_gets_a_new_group_and_dedup_id_each_time(aws):
    aws.messaging.publish(FIFO_URL, "{}")
    aws.messaging.publish(FIFO_URL, "{}")

    first, second = (call.kwargs for call in aws.sqs.send_message.call_args_list)
    assert first["MessageGroupId"] and first["MessageDeduplicationId"]
    assert first["MessageGroupId"] != second["MessageGroupId"]
    assert first["MessageDeduplicationId"] != second["MessageDeduplicationId"]


def test_publish_to_standard_queue_sends_no_fifo_fields(aws):
    aws.messaging.publish(QUEUE_URL, "{}")

    assert "MessageGroupId" not in aws.sqs.send_message.call_args.kwargs
    assert "MessageDeduplicationId" not in aws.sqs.send_message.call_args.kwargs


def test_publish_to_sns_topic(aws):
    assert aws.messaging.publish(TOPIC_ARN, '{"a": 1}', {"accountString": "acct"}) is True

    aws.sns.publish.assert_called_once_with(
        TopicArn=TOPIC_ARN,
        Message='{"a": 1}',
        MessageAttributes={"accountString": {"DataType": "String", "StringValue": "acct"}},
    )
    aws.sqs.send_message.assert_not_called()


def test_publish_access_denied_is_a_permission_error(aws):
    aws.sqs.send_message.side_effect = _client_error("AccessDenied")

    with pytest.raises(AWSPermissionError):
        aws.messaging.publish(QUEUE_URL, "{}")


def test_publish_other_aws_error_is_a_request_error(aws):
    aws.sns.publish.side_effect = _client_error("InternalError")

    with pytest.raises(AWSRequestError):
        aws.messaging.publish(TOPIC_ARN, "{}")


def test_publish_connection_error_is_a_request_error(aws):
    aws.sqs.send_message.side_effect = EndpointConnectionError(endpoint_url="https://sqs.example")

    with pytest.raises(AWSRequestError):
        aws.messaging.publish(QUEUE_URL, "{}")


def test_publish_reports_false_without_a_message_id(aws):
    aws.sqs.send_message.return_value = {}

    assert aws.messaging.publish(QUEUE_URL, "{}") is False


def test_receive_pulls_one_message_without_deleting_it(aws):
    message = {"Body": "{}", "ReceiptHandle": "rh-1"}
    aws.sqs.receive_message.return_value = {"Messages": [message]}

    assert aws.messaging.receive(QUEUE_URL, wait_seconds=20) == message

    aws.sqs.receive_message.assert_called_once_with(
        QueueUrl=QUEUE_URL,
        MaxNumberOfMessages=1,
        WaitTimeSeconds=20,
        MessageAttributeNames=["All"],
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    )
    aws.sqs.delete_message.assert_not_called()


def test_receive_on_an_empty_queue_returns_none(aws):
    aws.sqs.receive_message.return_value = {}

    assert aws.messaging.receive(QUEUE_URL) is None


def test_receive_error_is_raised(aws):
    aws.sqs.receive_message.side_effect = _client_error("AccessDenied")

    with pytest.raises(AWSPermissionError):
        aws.messaging.receive(QUEUE_URL)


def test_delete_succeeds(aws):
    assert aws.messaging.delete(QUEUE_URL, "rh-1") is True

    aws.sqs.delete_message.assert_called_once_with(QueueUrl=QUEUE_URL, ReceiptHandle="rh-1")


def test_delete_refused_returns_false_instead_of_raising(aws):
    aws.sqs.delete_message.side_effect = _client_error("ReceiptHandleIsInvalid")

    assert aws.messaging.delete(QUEUE_URL, "expired") is False


def test_delete_returns_false_when_the_queue_cannot_be_resolved(aws):
    aws.sqs.get_queue_url.side_effect = _client_error("AWS.SimpleQueueService.NonExistentQueue")

    assert aws.messaging.delete("missing", "rh-1") is False
