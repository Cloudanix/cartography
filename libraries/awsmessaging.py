"""SQS and SNS access for the git inventory workers on EKS (eks.py and main.publish_response).

On GCP the request names a Pub/Sub topic in ``requestTopic`` / ``resultTopic``. On AWS the same fields hold the
destination as the sender wrote it:

* an SNS topic ARN (``arn:aws:sns:...``), published with ``sns:Publish``;
* an SQS queue URL (``https://sqs...``) or a bare queue name, sent with ``sqs:SendMessage``.

A FIFO destination (name ends in ``.fifo``) gets a fresh message group and deduplication id for every message,
so messages never wait behind one another and none is dropped as a duplicate.

Every queue has a ``<queue>-dlq`` partner (``<queue>-dlq.fifo`` for FIFO). Workers delete a message as soon as
they receive it, so the queue's own redrive never fires for them; the worker sends a request whose retries are
used up to the dead-letter queue itself (see ``dead_letter_queue``).
"""
import logging
import os
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError
from botocore.exceptions import ClientError

from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError

DEAD_LETTER_SUFFIX = "-dlq"
FIFO_SUFFIX = ".fifo"
ACCESS_DENIED_CODES = {"AccessDenied", "AccessDeniedException", "AuthorizationError", "UnauthorizedOperation"}

logger = logging.getLogger(__name__)


def is_sns_topic(destination):
    """True for an SNS topic ARN of any partition (arn:aws:sns:..., arn:aws-cn:sns:...)."""
    return destination.startswith("arn:") and destination.split(":")[2:3] == ["sns"]


def dead_letter_queue(queue):
    """The dead-letter partner of a queue name or URL: ``<name>-dlq``, or ``<name>-dlq.fifo`` for a FIFO queue."""
    if queue.endswith(FIFO_SUFFIX):
        return f"{queue[:-len(FIFO_SUFFIX)]}{DEAD_LETTER_SUFFIX}{FIFO_SUFFIX}"

    return f"{queue}{DEAD_LETTER_SUFFIX}"


def _message_attributes(attributes):
    """SQS/SNS message attributes for a dict of strings; empty values are left out (AWS rejects them)."""
    return {
        name: {"DataType": "String", "StringValue": str(value)}
        for name, value in (attributes or {}).items()
        if value
    }


class AwsMessaging:
    def __init__(self, region=None):
        # Empty means "let boto3 decide" (AWS_REGION is set in the pod by the EKS pod identity webhook).
        self.region = region or os.environ.get("CDX_DEFAULT_REGION") or None
        self._clients = {}
        self._queue_urls = {}

    def _client(self, service):
        """One client per service, built on first use so constructing this class never needs AWS."""
        if service not in self._clients:
            self._clients[service] = boto3.client(
                service,
                region_name=self.region,
                config=Config(retries={"max_attempts": 5, "mode": "standard"}),
            )

        return self._clients[service]

    def queue_url(self, queue):
        """The URL of a queue: a value that already is a URL is used as is, a name is looked up once."""
        if queue.startswith(("https://", "http://")):
            return queue

        if queue not in self._queue_urls:
            try:
                self._queue_urls[queue] = self._client("sqs").get_queue_url(QueueName=queue)["QueueUrl"]

            except (ClientError, BotoCoreError) as e:
                raise self._error(f"failed to resolve queue {queue}", e) from e

        return self._queue_urls[queue]

    def receive(self, queue, wait_seconds=10):
        """Pull at most one message, long-polling up to ``wait_seconds`` (SQS allows 0 to 20).

        The message is not deleted; the caller decides when (``delete``).

        :return: The raw SQS message (Body, ReceiptHandle, MessageId, MessageAttributes, Attributes), or None
            when the queue stayed empty for the whole wait.
        :raises AWSRequestError / AWSPermissionError: SQS refused or could not be reached.
        """
        try:
            response = self._client("sqs").receive_message(
                QueueUrl=self.queue_url(queue),
                MaxNumberOfMessages=1,
                WaitTimeSeconds=wait_seconds,
                MessageAttributeNames=["All"],
                MessageSystemAttributeNames=["ApproximateReceiveCount"],
            )

        except (ClientError, BotoCoreError) as e:
            raise self._error(f"failed to receive from queue {queue}", e) from e

        messages = response.get("Messages", [])
        return messages[0] if messages else None

    def delete(self, queue, receipt_handle):
        """Delete a received message. False (after a warning) when SQS refuses, for example an expired handle."""
        try:
            self._client("sqs").delete_message(QueueUrl=self.queue_url(queue), ReceiptHandle=receipt_handle)
            return True

        except (ClientError, BotoCoreError, AWSRequestError, AWSPermissionError) as e:
            logger.warning(f"failed to delete message from {queue}: {e}")
            return False

    def publish(self, destination, message, attributes=None):
        """Send ``message`` (a JSON string) to an SNS topic or an SQS queue.

        :param attributes: Optional string message attributes, carried along unchanged.
        :return: True when AWS accepted the message.
        :raises AWSRequestError / AWSPermissionError: AWS refused or could not be reached.
        """
        message_attributes = _message_attributes(attributes)

        try:
            if is_sns_topic(destination):
                params = {"TopicArn": destination, "Message": message}
                if destination.endswith(FIFO_SUFFIX):
                    params.update(MessageGroupId=str(uuid.uuid4()), MessageDeduplicationId=str(uuid.uuid4()))

                if message_attributes:
                    params["MessageAttributes"] = message_attributes

                response = self._client("sns").publish(**params)

            else:
                queue_url = self.queue_url(destination)
                params = {"QueueUrl": queue_url, "MessageBody": message}
                if queue_url.endswith(FIFO_SUFFIX):
                    params.update(MessageGroupId=str(uuid.uuid4()), MessageDeduplicationId=str(uuid.uuid4()))

                if message_attributes:
                    params["MessageAttributes"] = message_attributes

                response = self._client("sqs").send_message(**params)

        except (ClientError, BotoCoreError) as e:
            raise self._error(f"failed to publish message to {destination}", e) from e

        message_id = response.get("MessageId")
        logger.info(f"published message to {destination}: {message_id}")
        return bool(message_id)

    @staticmethod
    def _error(message, cause):
        """AWSPermissionError when AWS said access denied, AWSRequestError for anything else."""
        code = cause.response.get("Error", {}).get("Code") if isinstance(cause, ClientError) else None
        error_class = AWSPermissionError if code in ACCESS_DENIED_CODES else AWSRequestError
        return error_class(f"{message}: {cause}")
