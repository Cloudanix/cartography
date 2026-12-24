# EKS worker for the github, bitbucket and gitlab inventory refresh (image command: python eks.py).
#
# It replaces gke.py: requests come from an SQS queue instead of a Pub/Sub subscription. The AWS and Azure
# workers run from app.py. One KEDA ScaledJob per SCM runs this file (CDX_SCM_PROVIDER_TYPE = github | gitlab |
# bitbucket); KEDA starts a pod per waiting message and scales back to zero.
#
# A pod handles one message and exits. The message is deleted from the queue as soon as it is received
# (at-most-once, as gke.py acknowledged on receipt), so a long sync never depends on the SQS visibility timeout.
# A request that fails, or is cut short by SIGTERM (spot reclaim, node drain), goes back to its own queue with a
# retry count, and to the dead-letter queue (<queue>-dlq) once CDX_MAX_RETRIES are used up. Results and
# pagination continuations are published by main.publish_response, to the SNS topic or SQS queue the request names.
#
# Environment (values are set by the deployment, secrets are mounted as files):
#   CDX_SCM_PROVIDER_TYPE                    github | gitlab | bitbucket
#   CDX_SQS_<SCM>_CARTOGRAPHY_EVENTS_QUEUE   queue name or URL (default cdx-git-<scm>-cartography-events)
#   CDX_MAX_RETRIES (3), CDX_MIN_RUNTIME (60, never lower), CDX_LOG_LEVEL, CDX_APP_ENV, CDX_DEFAULT_REGION
#   CDX_APP_NEO4J_URI / _USER / _PWD         US database; CDX_IN_APP_NEO4J_* the same for the IN data center
#   <name>_FILE                              path of a mounted secret file holding <name> (see SECRET_ENV_VARS)
#   CDX_CARTOGRAPHY_RESULT_TOPIC             only for a request that carries no resultTopic
import copy
import json
import logging
import os
import signal
import sys
import time
from dataclasses import dataclass

import utils.logger as lgr
from libraries.awsmessaging import AwsMessaging
from libraries.awsmessaging import dead_letter_queue
from main import bitbucket_process_request
from main import github_process_request
from main import gitlab_process_request
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError

CDX_GITHUB_SERVICE = "github"
CDX_BITBUCKET_SERVICE = "bitbucket"
CDX_GITLAB_SERVICE = "gitlab"

CDX_GITHUB_TEMPLATE_TYPE = "GITHUBINVENTORYVIEWS"
CDX_BITBUCKET_TEMPLATE_TYPE = "BITBUCKETINVENTORYVIEWS"
CDX_GITLAB_TEMPLATE_TYPE = "GITLABINVENTORYVIEWS"

TEMPLATE_HANDLERS = {
    CDX_GITHUB_TEMPLATE_TYPE: github_process_request,
    CDX_BITBUCKET_TEMPLATE_TYPE: bitbucket_process_request,
    CDX_GITLAB_TEMPLATE_TYPE: gitlab_process_request,
}

# Variable holding the queue each worker consumes, and the queue name used when it is not set.
QUEUE_SETTINGS = {
    CDX_GITHUB_SERVICE: ("CDX_SQS_GITHUB_CARTOGRAPHY_EVENTS_QUEUE", "cdx-git-github-cartography-events"),
    CDX_BITBUCKET_SERVICE: ("CDX_SQS_BITBUCKET_CARTOGRAPHY_EVENTS_QUEUE", "cdx-git-bitbucket-cartography-events"),
    CDX_GITLAB_SERVICE: ("CDX_SQS_GITLAB_CARTOGRAPHY_EVENTS_QUEUE", "cdx-git-gitlab-cartography-events"),
}

# Each name may be set directly or through <name>_FILE, the path of a file the Secrets Store CSI driver mounted.
SECRET_ENV_VARS = (
    "CDX_APP_NEO4J_URI",
    "CDX_APP_NEO4J_USER",
    "CDX_APP_NEO4J_PWD",
    "CDX_IN_APP_NEO4J_URI",
    "CDX_IN_APP_NEO4J_USER",
    "CDX_IN_APP_NEO4J_PWD",
)

LONG_POLL_SECONDS = 20  # SQS allows at most 20
MIN_RUNTIME_FLOOR_SECONDS = 60

logger = lgr.get_logger(os.environ.get("CDX_LOG_LEVEL", "INFO"))
messaging = AwsMessaging()


@dataclass
class InFlight:
    """The request being processed, kept so a SIGTERM can hand it back to the queue.

    Two flags keep a SIGTERM from losing or doubling the request:

    * ``deleted`` is False while the SQS delete is still running. The original message is on the queue until it
      completes, so the SIGTERM handler must not publish a copy then; the main flow hands the request back right
      after the delete (or SQS redelivers the original if the pod dies first).
    * ``handed_back`` is set by whoever starts putting the request back (the failure path or the SIGTERM
      handler). The other one then leaves it alone, so the request is published once and its retry count moves
      once.
    """

    queue: str
    template_type: str
    # The request as it came off the queue, as JSON text (an SNS wrapper removed). A retry is parsed from this, so
    # what a handler changes in the request it was given (the Neo4j connection, for one) never reaches the queue.
    raw_body: str
    attributes: dict
    deleted: bool = False
    handed_back: bool = False


# The request currently being processed: set before it is deleted from the queue, cleared once it is finished,
# including any hand-back.
_in_flight = None
# Set by the SIGTERM handler so code still unwinding can tell a shutdown is under way.
_sigterm_received = False


def load_mounted_secrets():
    """Set each SECRET_ENV_VARS name from the file named by <name>_FILE, unless the name is already set.

    :raises OSError: A named file cannot be read. The pod then fails before it takes a message off the queue.
    """
    for name in SECRET_ENV_VARS:
        path = os.environ.get(f"{name}_FILE")
        if path and name not in os.environ:
            with open(path) as secret_file:
                os.environ[name] = secret_file.read().strip()


def queue_for(scm_provider):
    """The queue a worker consumes, or None when the provider is not one of the three."""
    settings = QUEUE_SETTINGS.get(scm_provider)
    if settings is None:
        return None

    variable, default = settings
    return os.environ.get(variable) or default


def neo4j_config(payload):
    """The Neo4j connection for a request: the IN database for dc IN, the US database for anything else.

    The address and credentials always come from the environment; other keys of a ``neo4j`` block in the request
    are kept.
    """
    config = payload.get("neo4j") or {}
    prefix = "CDX_IN_APP_NEO4J" if payload.get("dc", "US") == "IN" else "CDX_APP_NEO4J"

    config["uri"] = os.environ[f"{prefix}_URI"]
    config["user"] = os.environ[f"{prefix}_USER"]
    config["pwd"] = os.environ[f"{prefix}_PWD"]
    config.setdefault("connection_lifetime", 200)

    return config


def parse_body(raw_body):
    """The request as a dict. A body that an SNS topic wrapped (no raw message delivery) is unwrapped first.

    :raises ValueError: The body is not a JSON object.
    """
    body = json.loads(raw_body)
    if isinstance(body, dict) and body.get("Type") == "Notification" and isinstance(body.get("Message"), str):
        body = json.loads(body["Message"])

    if not isinstance(body, dict):
        raise ValueError("request body is not a JSON object")

    return body


def republish_message(payload, queue, attributes, retry_reason):
    """Put a failed or interrupted request back on its queue, or on the dead-letter queue when retries are used up.

    :param retry_reason: Why (``sigterm``, ``handler_failure``, ``exception``); stored in the message metadata so
        later logs can tell an infrastructure kill from a code error.
    :return: True when the request was queued again (or dead-lettered); False when that failed.
    """
    template_type = payload.get("templateType")

    try:
        retry_count = payload.get("_retry_count", 0)
        max_retries = int(os.environ.get("CDX_MAX_RETRIES", "3"))

        if retry_count >= max_retries:
            logger.warning(
                "request exhausted its retries, sending it to the dead-letter queue",
                extra={
                    "queue": queue,
                    "retry_count": retry_count,
                    "max_retries": max_retries,
                    "template_type": template_type,
                    "retry_reason": retry_reason,
                },
            )
            return messaging.publish(dead_letter_queue(queue), json.dumps(payload), attributes)

        payload["_retry_count"] = retry_count + 1

        # `or {}` (not just a default) so a present-but-None metadata value is replaced as well.
        metadata = payload.get("metadata") or {}
        metadata["retryCount"] = payload["_retry_count"]
        metadata["retryTimestamp"] = time.time()
        metadata["isRetry"] = True
        metadata["retryReason"] = retry_reason
        payload["metadata"] = metadata

        published = messaging.publish(queue, json.dumps(payload), attributes)
        logger.info(
            "republished request",
            extra={
                "queue": queue,
                "retry_count": payload["_retry_count"],
                "template_type": template_type,
                "retry_reason": retry_reason,
            },
        )
        return published

    except (AWSRequestError, AWSPermissionError) as e:
        logger.error(
            "failed to republish request",
            extra={"queue": queue, "template_type": template_type, "retry_reason": retry_reason, "error": str(e)},
        )
        return False


def hand_back(in_flight, retry_reason):
    """Put the in-flight request back on its queue (or its DLQ), at most once.

    Every path that gives a request back (a failed handler, an exception, SIGTERM) ends here, so it is published
    once and its retry count moves once, however those paths interleave.

    :return: True when the request was queued again or dead-lettered, or was already handed back.
    """
    if in_flight.handed_back:
        return True

    in_flight.handed_back = True

    return republish_message(json.loads(in_flight.raw_body), in_flight.queue, in_flight.attributes, retry_reason)


def process_message(received, queue):
    """Run one received SQS message to completion.

    :return: True when the handler succeeded; False when the message was unreadable, unroutable or its handler
        failed (a failed request is already handed back).
    """
    global _in_flight

    raw_body = received.get("Body", "")
    receipt_handle = received["ReceiptHandle"]
    attributes = {
        name: value["StringValue"]
        for name, value in received.get("MessageAttributes", {}).items()
        if "StringValue" in value
    }

    try:
        payload = parse_body(raw_body)

    except ValueError as e:
        # Left on the queue on purpose: SQS redelivers it and, after maxReceiveCount, moves it to the DLQ.
        logger.warning(
            "unreadable message left on the queue for redelivery",
            extra={"queue": queue, "message_id": received.get("MessageId"), "error": str(e)},
        )
        return False

    template_type = payload.get("templateType")
    handler = TEMPLATE_HANDLERS.get(template_type)
    logger.debug("processing message", extra={"template_type": template_type, "queue": queue})

    if handler is None:
        # Nothing here can handle it and a retry would not help: drop it.
        messaging.delete(queue, receipt_handle)
        logger.warning("invalid template type, request dropped", extra={"template_type": template_type, "queue": queue})
        return False

    # A SNS-wrapped message is retried as the request it carries, not as the wrapper.
    in_flight = InFlight(
        queue=queue,
        template_type=template_type,
        raw_body=json.dumps(payload),
        attributes=attributes,
    )
    # Registered BEFORE the delete, so a SIGTERM at any point from here on finds the request.
    _in_flight = in_flight

    try:
        # Acknowledge right after receiving: at-most-once, as the Pub/Sub worker always did.
        if not messaging.delete(queue, receipt_handle):
            # Not deleted: SQS will deliver it again, so processing now would run it twice.
            return False

        in_flight.deleted = True
        logger.debug("message deleted from the queue", extra={"template_type": template_type})

        if _sigterm_received:
            # SIGTERM landed while the delete was running; its handler left the request to this code.
            logger.info("SIGTERM during acknowledgement, handing the request back unprocessed")
            hand_back(in_flight, "sigterm")
            return False

        try:
            # The handler gets its own copy: it adds the Neo4j connection to it.
            request = copy.deepcopy(payload)
            request["neo4j"] = neo4j_config(request)
            response = handler(logger, request)

        except Exception as e:
            logger.error(
                f"unhandled exception while processing a request, republishing it: {e}",
                extra={"template_type": template_type, "queue": queue},
            )
            hand_back(in_flight, "exception")
            return False

        logger.debug("processing finished", extra={"template_type": template_type, "response": response})

        if response.get("status") == "success":
            return True

        if response.get("retry") is False:
            # The handler said a retry cannot help (it has already reported the failure).
            logger.warning(
                "handler returned a failure that must not be retried, request dropped",
                extra={"template_type": template_type, "queue": queue, "response": response},
            )
            return False

        logger.warning(
            "handler returned failure, republishing for retry",
            extra={"template_type": template_type, "queue": queue, "response": response},
        )
        hand_back(in_flight, "handler_failure")
        return False

    finally:
        # Cleared only now, after any hand-back has finished: a SIGTERM during that publish must still find the
        # request, and see that it is already being put back.
        _in_flight = None


def process_messages():
    """Consume one request from the queue of CDX_SCM_PROVIDER_TYPE, then exit the process."""
    queue = None

    try:
        # The workers of this file always run on EKS: results go to SNS/SQS, never to Pub/Sub.
        os.environ["CDX_RUN_AS"] = "EKS"

        scm_provider_type = os.environ.get("CDX_SCM_PROVIDER_TYPE", "")
        queue = queue_for(scm_provider_type)
        if queue is None:
            logger.warning("invalid provider, exiting", extra={"scm_provider_type": scm_provider_type})
            sys.exit(1)

        signal.signal(signal.SIGTERM, handle_sigterm)
        load_mounted_secrets()

        min_runtime = max(int(os.environ.get("CDX_MIN_RUNTIME", MIN_RUNTIME_FLOOR_SECONDS)), MIN_RUNTIME_FLOOR_SECONDS)
        logger.debug(
            "worker starting",
            extra={"scm_provider_type": scm_provider_type, "queue": queue, "min_runtime": min_runtime},
        )

        started = time.time()

        while True:
            received = messaging.receive(queue, wait_seconds=LONG_POLL_SECONDS)

            if received is not None:
                success = process_message(received, queue)
                logger.debug("message handled", extra={"success": success})
                break  # one message per pod

            logger.debug("no messages available", extra={"queue": queue})
            if time.time() - started >= min_runtime:
                logger.debug("minimum runtime completed with no messages", extra={"min_runtime": min_runtime})
                break

        logger.debug("worker exiting")
        sys.exit(0)

    except KeyboardInterrupt:
        logger.debug("worker interrupted by user, exiting")
        sys.exit(0)

    except SystemExit:
        raise

    except (AWSRequestError, AWSPermissionError) as e:
        logger.error(f"could not reach the queue, exiting: {e}", extra={"queue": queue})
        sys.exit(1)

    except Exception as e:
        logger.error(f"worker crashed with exception: {e}")
        sys.exit(1)


def handle_sigterm(signum, frame):
    """SIGTERM (spot reclaim, node drain): hand the in-flight request back to its queue, then exit.

    The handler runs in the main thread, in the middle of whatever that thread was doing. It returns without
    exiting in two narrow cases, so it never cuts across work that is about to finish:

    * the main flow is already putting the request back (``handed_back``): exiting here would abort that publish;
      returning lets it complete and the pod exits right after;
    * the SQS delete is still running (``not deleted``): the original message is still on the queue, so
      publishing a copy now could double it. The main flow hands the request back as soon as the delete returns,
      and if the pod is killed first SQS redelivers the original.
    """
    global _sigterm_received
    _sigterm_received = True

    logger.warning("SIGTERM received, initiating graceful shutdown")

    in_flight = _in_flight
    if in_flight is None:
        logger.info("SIGTERM received but no in-flight request, nothing to republish")
        sys.exit(0)

    if in_flight.handed_back:
        logger.info("SIGTERM received while the request is being put back, letting that finish")
        return

    if not in_flight.deleted:
        logger.info("SIGTERM received while the message is being acknowledged, handing it back after that")
        return

    # info, not warning: a SIGTERM from spot reclaim is expected.
    logger.info(
        "SIGTERM received, republishing the in-flight request for retry",
        extra={"queue": in_flight.queue, "template_type": in_flight.template_type, "retry_reason": "sigterm"},
    )
    hand_back(in_flight, "sigterm")

    sys.exit(0)


def configure_logging(log_level):
    """Set the level of every logger this worker prints from to ``log_level`` (a name such as INFO or DEBUG).

    The AWS and HTTP client libraries are never set below WARNING, whatever the level: at DEBUG they log every
    request body, and a request here carries the customer's access token.

    :raises ValueError: ``log_level`` is not a level name.
    """
    for name in (
        "root",
        "werkzeug",
        "cartography",
        "cartography.graph",
        "cartography.intel",
        "cartography.sync",
        "cartography.cartography",
        "cloudconsolelink.clouds",
    ):
        logging.getLogger(name).setLevel(log_level)

    quiet_level = max(logging.getLogger().level, logging.WARNING)
    for name in ("botocore", "boto3", "urllib3", "urllib3.connectionpool"):
        logging.getLogger(name).setLevel(quiet_level)


logging.basicConfig(
    level=logging.DEBUG,
    stream=sys.stdout,
)

if __name__ == "__main__":
    configure_logging(os.environ.get("CDX_LOG_LEVEL", "INFO"))

    logging.debug("EKS Git Cartography Processing Service started...")

    process_messages()
