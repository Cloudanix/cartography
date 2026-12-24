import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import main
from utils.errors import AWSPermissionError
from utils.errors import AWSRequestError
from utils.errors import PubSubPublishError

REQUEST_TOPIC = "https://sqs.us-east-2.amazonaws.com/123456789012/cdx-git-github-cartography-events"
RESULT_TOPIC = "arn:aws:sns:us-east-2:123456789012:inventory-results"
ENTITLEMENT_TOPIC = "arn:aws:sns:us-east-2:123456789012:entitlements"


@pytest.fixture
def transports(monkeypatch):
    """Both transports mocked, so a test can see which one a message took."""
    monkeypatch.setenv("CDX_PROJECT_ID", "gcp-project")
    monkeypatch.delenv("CDX_RUN_AS", raising=False)
    with patch.object(main, "PubSubLibrary") as pubsub, patch.object(main, "AwsMessaging") as aws:
        pubsub.return_value.publish.return_value = True
        aws.return_value.publish.return_value = True
        yield MagicMock(pubsub=pubsub.return_value, aws=aws.return_value)


def _body(**params):
    body_params = {
        "eventId": "evt-1",
        "templateType": "GITHUBINVENTORYVIEWS",
        "workspace": {"id_string": "acct", "data_center": "US"},
        "services": [],
    }
    body_params.update(params)
    return {"params": body_params, "credentials": {"account_email": "a@example.com"}}


def test_gcp_publishes_to_pubsub_in_the_project(transports):
    assert main.publish_to_topic("some-topic", '{"a": 1}') is True

    transports.pubsub.publish.assert_called_once_with("gcp-project", '{"a": 1}', "some-topic")
    transports.aws.publish.assert_not_called()


def test_eks_publishes_to_aws_with_the_destination_as_written(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")

    assert main.publish_to_topic(RESULT_TOPIC, '{"a": 1}') is True

    transports.aws.publish.assert_called_once_with(RESULT_TOPIC, '{"a": 1}')
    transports.pubsub.publish.assert_not_called()


def test_eks_does_not_need_a_gcp_project(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    monkeypatch.delenv("CDX_PROJECT_ID")

    main.publish_to_topic(RESULT_TOPIC, "{}")

    transports.aws.publish.assert_called_once()


@pytest.mark.parametrize("run_as", ["GKE", "", "LAMBDA"])
def test_anything_but_eks_keeps_the_pubsub_behaviour(transports, monkeypatch, run_as):
    monkeypatch.setenv("CDX_RUN_AS", run_as)

    main.publish_to_topic("some-topic", "{}")

    transports.pubsub.publish.assert_called_once()
    transports.aws.publish.assert_not_called()


# --- publish_response routes the same way as before, on either transport


def test_pagination_goes_back_to_the_request_topic_on_gcp(transports):
    body = _body(requestTopic="git-cartography-events-request", resultTopic="inventory-result")

    main.publish_response(MagicMock(), body, {"status": "success", "services": ["repos"]}, {})

    transports.aws.publish.assert_not_called()
    project, message, topic = transports.pubsub.publish.call_args.args
    assert (project, topic) == ("gcp-project", "git-cartography-events-request")
    assert json.loads(message)["response"]["services"] == ["repos"]


def test_pagination_goes_back_to_the_request_topic_on_eks(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    body = _body(requestTopic=REQUEST_TOPIC, resultTopic=RESULT_TOPIC)

    main.publish_response(MagicMock(), body, {"status": "success", "services": ["repos"]}, {})

    transports.pubsub.publish.assert_not_called()
    destination, message = transports.aws.publish.call_args.args
    assert destination == REQUEST_TOPIC
    assert json.loads(message)["response"]["services"] == ["repos"]


def test_a_partial_result_goes_to_the_result_topic_on_eks(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    body = _body(requestTopic=REQUEST_TOPIC, resultTopic=RESULT_TOPIC, partial=True)

    main.publish_response(MagicMock(), body, {"status": "success"}, {})

    destination, message = transports.aws.publish.call_args.args
    assert destination == RESULT_TOPIC
    assert json.loads(message)["status"] == "success"
    assert json.loads(message)["eventId"] == "evt-1"


def test_a_full_result_is_not_published_when_a_result_topic_is_given(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    body = _body(requestTopic=REQUEST_TOPIC, resultTopic=RESULT_TOPIC)

    main.publish_response(MagicMock(), body, {"status": "success"}, {})

    transports.aws.publish.assert_not_called()
    transports.pubsub.publish.assert_not_called()


def test_the_entitlement_request_goes_to_its_own_topic(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    body = _body(resultTopic=RESULT_TOPIC, iamEntitlementRequestTopic=ENTITLEMENT_TOPIC)

    main.publish_response(MagicMock(), body, {"status": "success"}, {"originalRequest": True})

    destination, message = transports.aws.publish.call_args.args
    assert destination == ENTITLEMENT_TOPIC
    assert json.loads(message) == {"originalRequest": True}


def test_without_a_result_topic_the_default_one_is_used(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    monkeypatch.setenv("CDX_CARTOGRAPHY_RESULT_TOPIC", RESULT_TOPIC)

    main.publish_response(MagicMock(), _body(), {"status": "success"}, {})

    assert transports.aws.publish.call_args.args[0] == RESULT_TOPIC


def test_gcp_default_result_topic_is_unchanged(transports, monkeypatch):
    monkeypatch.setenv("CDX_CARTOGRAPHY_RESULT_TOPIC", "cartography-result")

    main.publish_response(MagicMock(), _body(), {"status": "success"}, {})

    project, _, topic = transports.pubsub.publish.call_args.args
    assert (project, topic) == ("gcp-project", "cartography-result")


def test_nothing_is_published_when_authentication_failed(transports, monkeypatch):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")

    main.publish_response(MagicMock(), _body(resultTopic=RESULT_TOPIC, partial=True), {"authFailed": True}, {})

    transports.aws.publish.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [AWSRequestError("sqs down"), AWSPermissionError("denied"), PubSubPublishError("pubsub down")],
)
def test_a_publish_error_is_logged_and_does_not_escape(transports, monkeypatch, error):
    monkeypatch.setenv("CDX_RUN_AS", "EKS")
    transports.aws.publish.side_effect = error
    logger = MagicMock()
    body = _body(resultTopic=RESULT_TOPIC, partial=True)

    main.publish_response(logger, body, {"status": "success"}, {})

    logger.error.assert_called_once()
    assert str(error) in logger.error.call_args.args[0]
