import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import eks
from utils.errors import AWSRequestError

QUEUE = "cdx-git-github-cartography-events"

NEO4J_ENV = {
    "CDX_APP_NEO4J_URI": "bolt://us-host:7687",
    "CDX_APP_NEO4J_USER": "us-user",
    "CDX_APP_NEO4J_PWD": "us-secret",
    "CDX_IN_APP_NEO4J_URI": "bolt://in-host:7687",
    "CDX_IN_APP_NEO4J_USER": "in-user",
    "CDX_IN_APP_NEO4J_PWD": "in-secret",
}


@pytest.fixture(autouse=True)
def worker_state(monkeypatch):
    """A clean worker for every test: no in-flight request, no SIGTERM, Neo4j set, no retry overrides."""
    monkeypatch.setattr(eks, "_in_flight", None)
    monkeypatch.setattr(eks, "_sigterm_received", False)
    monkeypatch.delenv("CDX_MAX_RETRIES", raising=False)
    monkeypatch.delenv("CDX_MIN_RUNTIME", raising=False)
    monkeypatch.delenv("CDX_SCM_PROVIDER_TYPE", raising=False)
    for name in eks.SECRET_ENV_VARS:
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    for name, value in NEO4J_ENV.items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def messaging():
    """The worker's SQS/SNS access, replaced by a mock that accepts every delete and publish."""
    with patch.object(eks, "messaging") as mocked:
        mocked.delete.return_value = True
        mocked.publish.return_value = True
        yield mocked


@pytest.fixture
def handler():
    """The github handler, replaced by a mock that succeeds."""
    mocked = MagicMock(return_value={"status": "success"})
    with patch.dict(eks.TEMPLATE_HANDLERS, {eks.CDX_GITHUB_TEMPLATE_TYPE: mocked}):
        yield mocked


def _request(**overrides):
    request = {
        "templateType": eks.CDX_GITHUB_TEMPLATE_TYPE,
        "eventId": "evt-1",
        "workspace": {"id_string": "acct", "data_center": "US"},
        "requestTopic": "https://sqs.us-east-2.amazonaws.com/123456789012/cdx-git-github-cartography-events",
        "resultTopic": "arn:aws:sns:us-east-2:123456789012:inventory-results",
        "accessToken": "token-1",
    }
    request.update(overrides)
    return request


def _message(body=None, attributes=None):
    message = {
        "Body": body if isinstance(body, str) else json.dumps(_request() if body is None else body),
        "ReceiptHandle": "rh-1",
        "MessageId": "m-1",
    }
    if attributes:
        message["MessageAttributes"] = {
            name: {"DataType": "String", "StringValue": value} for name, value in attributes.items()
        }
    return message


def _published(messaging):
    """(destination, body as dict, attributes) of the one message the worker published."""
    messaging.publish.assert_called_once()
    destination, body, attributes = messaging.publish.call_args.args
    return destination, json.loads(body), attributes


# --- queue_for, secrets, Neo4j, body parsing


def test_queue_defaults_follow_the_naming_convention():
    assert eks.queue_for("github") == "cdx-git-github-cartography-events"
    assert eks.queue_for("bitbucket") == "cdx-git-bitbucket-cartography-events"
    assert eks.queue_for("gitlab") == "cdx-git-gitlab-cartography-events"


def test_queue_can_be_set_by_name_or_url(monkeypatch):
    monkeypatch.setenv("CDX_SQS_GITLAB_CARTOGRAPHY_EVENTS_QUEUE", "https://sqs.example/123/other-queue")

    assert eks.queue_for("gitlab") == "https://sqs.example/123/other-queue"
    assert eks.queue_for("github") == "cdx-git-github-cartography-events"


def test_unknown_provider_has_no_queue():
    assert eks.queue_for("azuredevops") is None
    assert eks.queue_for("") is None


def test_mounted_secret_files_fill_the_environment(monkeypatch, tmp_path):
    for name in NEO4J_ENV:
        monkeypatch.delenv(name)
    (tmp_path / "uri").write_text("bolt://from-file:7687\n")
    (tmp_path / "pwd").write_text("file-secret")
    monkeypatch.setenv("CDX_APP_NEO4J_URI_FILE", str(tmp_path / "uri"))
    monkeypatch.setenv("CDX_APP_NEO4J_PWD_FILE", str(tmp_path / "pwd"))

    eks.load_mounted_secrets()

    assert eks.os.environ["CDX_APP_NEO4J_URI"] == "bolt://from-file:7687"
    assert eks.os.environ["CDX_APP_NEO4J_PWD"] == "file-secret"
    assert "CDX_APP_NEO4J_USER" not in eks.os.environ


def test_a_variable_that_is_already_set_wins_over_its_file(monkeypatch, tmp_path):
    (tmp_path / "pwd").write_text("file-secret")
    monkeypatch.setenv("CDX_APP_NEO4J_PWD_FILE", str(tmp_path / "pwd"))

    eks.load_mounted_secrets()

    assert eks.os.environ["CDX_APP_NEO4J_PWD"] == "us-secret"


def test_an_unreadable_secret_file_fails_before_any_message_is_taken(monkeypatch, tmp_path):
    monkeypatch.delenv("CDX_APP_NEO4J_PWD")
    monkeypatch.setenv("CDX_APP_NEO4J_PWD_FILE", str(tmp_path / "missing"))

    with pytest.raises(OSError):
        eks.load_mounted_secrets()


def test_neo4j_for_the_us_data_center():
    config = eks.neo4j_config({"dc": "US"})

    assert config == {"uri": "bolt://us-host:7687", "user": "us-user", "pwd": "us-secret", "connection_lifetime": 200}


def test_neo4j_for_the_in_data_center():
    config = eks.neo4j_config({"dc": "IN"})

    assert (config["uri"], config["user"], config["pwd"]) == ("bolt://in-host:7687", "in-user", "in-secret")


@pytest.mark.parametrize("payload", [{}, {"dc": "EW1"}, {"dc": "anything"}])
def test_neo4j_defaults_to_the_us_database(payload):
    assert eks.neo4j_config(payload)["uri"] == "bolt://us-host:7687"


def test_neo4j_environment_wins_over_the_request_but_other_keys_stay():
    config = eks.neo4j_config({"neo4j": {"uri": "bolt://from-request", "connection_lifetime": 50, "database": "x"}})

    assert config["uri"] == "bolt://us-host:7687"
    assert config["connection_lifetime"] == 50
    assert config["database"] == "x"


def test_an_in_request_does_not_need_the_us_variables(monkeypatch):
    for name in ("CDX_APP_NEO4J_URI", "CDX_APP_NEO4J_USER", "CDX_APP_NEO4J_PWD"):
        monkeypatch.delenv(name)

    assert eks.neo4j_config({"dc": "IN"})["user"] == "in-user"


def test_missing_neo4j_variable_raises():
    with patch.dict(eks.os.environ, clear=False):
        eks.os.environ.pop("CDX_APP_NEO4J_URI")

        with pytest.raises(KeyError):
            eks.neo4j_config({})


def test_parse_body_plain_and_sns_wrapped():
    request = _request()

    assert eks.parse_body(json.dumps(request)) == request
    assert eks.parse_body(json.dumps({"Type": "Notification", "Message": json.dumps(request)})) == request


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", '"text"', ""])
def test_parse_body_rejects_what_is_not_a_json_object(raw):
    with pytest.raises(ValueError):
        eks.parse_body(raw)


# --- process_message: the happy path


def test_a_request_is_deleted_first_then_handled(messaging, handler):
    calls = []
    messaging.delete.side_effect = lambda *args: calls.append("delete") or True
    handler.side_effect = lambda *args: calls.append("handler") or {"status": "success"}

    assert eks.process_message(_message(), QUEUE) is True

    assert calls == ["delete", "handler"]
    messaging.delete.assert_called_once_with(QUEUE, "rh-1")
    messaging.publish.assert_not_called()
    assert eks._in_flight is None


def test_the_handler_gets_the_request_with_the_neo4j_connection(messaging, handler):
    eks.process_message(_message(_request(dc="IN")), QUEUE)

    logger_arg, request = handler.call_args.args
    assert logger_arg is eks.logger
    assert request["eventId"] == "evt-1"
    assert request["neo4j"]["uri"] == "bolt://in-host:7687"


def test_each_template_type_goes_to_its_own_handler(messaging):
    handlers = {name: MagicMock(return_value={"status": "success"}) for name in eks.TEMPLATE_HANDLERS}

    with patch.dict(eks.TEMPLATE_HANDLERS, handlers):
        for template_type in handlers:
            eks.process_message(_message(_request(templateType=template_type)), QUEUE)

    assert all(mocked.call_count == 1 for mocked in handlers.values())


# --- process_message: failures hand the request back


def test_an_exception_hands_the_original_request_back_without_the_neo4j_secret(messaging, handler):
    handler.side_effect = RuntimeError("boom")
    attributes = {"accountString": "acct", "trace_id": "t-1"}

    assert eks.process_message(_message(attributes=attributes), QUEUE) is False

    destination, body, published_attributes = _published(messaging)
    assert destination == QUEUE
    assert published_attributes == attributes
    assert body["_retry_count"] == 1
    assert body["metadata"]["retryReason"] == "exception"
    assert body["metadata"]["isRetry"] is True
    assert body["accessToken"] == "token-1"
    assert "neo4j" not in body
    assert "us-secret" not in json.dumps(body)


def test_a_handler_that_changes_its_request_does_not_change_the_retry(messaging, handler):
    def change_then_fail(logger, request):
        request["accessToken"] = "changed"
        request.pop("eventId")
        raise RuntimeError("boom")

    handler.side_effect = change_then_fail

    eks.process_message(_message(), QUEUE)

    _, body, _ = _published(messaging)
    assert body["accessToken"] == "token-1"
    assert body["eventId"] == "evt-1"


def test_a_failure_response_hands_the_request_back(messaging, handler):
    handler.return_value = {"status": "failure", "message": "x"}

    assert eks.process_message(_message(), QUEUE) is False

    # _published asserts a single publish: gke.py published a failed request twice.
    destination, body, _ = _published(messaging)
    assert destination == QUEUE
    assert body["_retry_count"] == 1
    assert body["metadata"]["retryReason"] == "handler_failure"
    # The handler got the Neo4j connection, but the republished request must not carry it (gke.py republished the
    # payload it had added it to).
    assert handler.call_args.args[1]["neo4j"]["pwd"] == "us-secret"
    assert "neo4j" not in body
    assert "us-secret" not in json.dumps(body)


def test_a_failure_is_retried_whatever_else_the_result_says(messaging, handler):
    # No cartography handler sets a retry flag, and gke.py never looked at one: a failure is always handed back.
    handler.return_value = {"status": "failure", "retry": False}

    assert eks.process_message(_message(), QUEUE) is False

    destination, body, _ = _published(messaging)
    assert destination == QUEUE
    assert body["_retry_count"] == 1
    assert body["metadata"]["retryReason"] == "handler_failure"


def test_a_missing_neo4j_variable_hands_the_request_back(messaging, handler):
    with patch.dict(eks.os.environ, clear=False):
        eks.os.environ.pop("CDX_APP_NEO4J_PWD")

        assert eks.process_message(_message(), QUEUE) is False

    handler.assert_not_called()
    _, body, _ = _published(messaging)
    assert body["metadata"]["retryReason"] == "exception"


def test_the_retry_count_grows_with_each_hand_back(messaging, handler):
    handler.side_effect = RuntimeError("boom")

    eks.process_message(_message(_request(_retry_count=2, metadata={"keep": "me"})), QUEUE)

    _, body, _ = _published(messaging)
    assert body["_retry_count"] == 3
    assert body["metadata"]["retryCount"] == 3
    assert body["metadata"]["keep"] == "me"


def test_a_request_out_of_retries_goes_to_the_dead_letter_queue_unchanged(messaging, handler):
    handler.side_effect = RuntimeError("boom")

    eks.process_message(_message(_request(_retry_count=3)), QUEUE)

    destination, body, _ = _published(messaging)
    assert destination == f"{QUEUE}-dlq"
    assert body["_retry_count"] == 3
    assert "metadata" not in body


def test_the_retry_limit_can_be_set_from_the_environment(messaging, handler, monkeypatch):
    monkeypatch.setenv("CDX_MAX_RETRIES", "1")
    handler.side_effect = RuntimeError("boom")

    eks.process_message(_message(_request(_retry_count=1)), QUEUE)

    destination, _, _ = _published(messaging)
    assert destination == f"{QUEUE}-dlq"


def test_a_failed_republish_is_logged_and_does_not_raise(messaging, handler):
    handler.side_effect = RuntimeError("boom")
    messaging.publish.side_effect = AWSRequestError("sqs is down")

    assert eks.process_message(_message(), QUEUE) is False

    assert eks._in_flight is None


# --- process_message: messages the worker cannot or must not process


@pytest.mark.parametrize("body", ["not json", "[1]", ""])
def test_an_unreadable_message_stays_on_the_queue(messaging, handler, body):
    assert eks.process_message(_message(body=body), QUEUE) is False

    messaging.delete.assert_not_called()
    messaging.publish.assert_not_called()
    handler.assert_not_called()


@pytest.mark.parametrize("template_type", ["AWSINVENTORYVIEWS", "", None])
def test_an_unknown_template_type_is_deleted_and_dropped(messaging, handler, template_type):
    assert eks.process_message(_message(_request(templateType=template_type)), QUEUE) is False

    messaging.delete.assert_called_once_with(QUEUE, "rh-1")
    messaging.publish.assert_not_called()
    handler.assert_not_called()


def test_a_message_that_cannot_be_deleted_is_not_processed(messaging, handler):
    messaging.delete.return_value = False

    assert eks.process_message(_message(), QUEUE) is False

    handler.assert_not_called()
    messaging.publish.assert_not_called()
    assert eks._in_flight is None


def test_an_sns_wrapped_request_is_handled_and_retried_as_the_request_it_carries(messaging, handler):
    wrapped = json.dumps({"Type": "Notification", "Message": json.dumps(_request())})
    handler.side_effect = RuntimeError("boom")

    eks.process_message(_message(body=wrapped), QUEUE)

    assert handler.call_args.args[1]["eventId"] == "evt-1"
    _, body, _ = _published(messaging)
    assert body["templateType"] == eks.CDX_GITHUB_TEMPLATE_TYPE
    assert "Type" not in body


# --- SIGTERM


def test_sigterm_with_nothing_in_flight_exits_cleanly(messaging):
    with pytest.raises(SystemExit) as exit_info:
        eks.handle_sigterm(15, None)

    assert exit_info.value.code == 0
    messaging.publish.assert_not_called()


def test_sigterm_during_a_sync_hands_the_request_back_once_and_exits(messaging, handler):
    def interrupted(logger, request):
        eks.handle_sigterm(15, None)
        raise AssertionError("handle_sigterm must not return while a deleted request is running")

    handler.side_effect = interrupted

    with pytest.raises(SystemExit) as exit_info:
        eks.process_message(_message(attributes={"accountString": "acct"}), QUEUE)

    assert exit_info.value.code == 0
    destination, body, attributes = _published(messaging)
    assert destination == QUEUE
    assert attributes == {"accountString": "acct"}
    assert body["metadata"]["retryReason"] == "sigterm"
    assert body["_retry_count"] == 1
    assert "neo4j" not in body
    assert eks._in_flight is None


def test_sigterm_during_the_delete_waits_for_the_delete_and_leaves_the_hand_back_to_the_main_flow(
    messaging, handler,
):
    def interrupted_delete(*args):
        eks.handle_sigterm(15, None)  # returns: the message is not deleted yet
        return True

    messaging.delete.side_effect = interrupted_delete

    assert eks.process_message(_message(), QUEUE) is False

    handler.assert_not_called()
    _, body, _ = _published(messaging)
    assert body["metadata"]["retryReason"] == "sigterm"


def test_sigterm_while_the_request_is_being_put_back_lets_that_finish(messaging, handler):
    handler.side_effect = RuntimeError("boom")

    def sigterm_during_publish(*args):
        eks.handle_sigterm(15, None)  # returns: the hand-back is already under way
        return True

    messaging.publish.side_effect = sigterm_during_publish

    assert eks.process_message(_message(), QUEUE) is False

    messaging.publish.assert_called_once()


def test_hand_back_publishes_only_once(messaging):
    in_flight = eks.InFlight(queue=QUEUE, template_type="T", raw_body=json.dumps(_request()), attributes={})

    assert eks.hand_back(in_flight, "sigterm") is True
    assert eks.hand_back(in_flight, "exception") is True

    messaging.publish.assert_called_once()


# --- logging


@pytest.fixture
def restore_log_levels():
    names = ("", "cartography", "botocore", "boto3", "urllib3", "urllib3.connectionpool")
    before = {name: eks.logging.getLogger(name).level for name in names}
    yield
    for name, level in before.items():
        eks.logging.getLogger(name).setLevel(level)


def test_the_aws_client_libraries_never_log_below_warning(restore_log_levels):
    eks.configure_logging("DEBUG")

    assert eks.logging.getLogger("cartography").level == eks.logging.DEBUG
    for name in ("botocore", "boto3", "urllib3", "urllib3.connectionpool"):
        assert eks.logging.getLogger(name).level == eks.logging.WARNING


def test_a_level_above_warning_applies_to_the_client_libraries_too(restore_log_levels):
    eks.configure_logging("ERROR")

    assert eks.logging.getLogger("botocore").level == eks.logging.ERROR
    assert eks.logging.getLogger("cartography").level == eks.logging.ERROR


def test_an_invalid_log_level_is_rejected(restore_log_levels):
    with pytest.raises(ValueError):
        eks.configure_logging("LOUD")


# --- process_messages


@pytest.fixture
def worker_process(monkeypatch):
    """What process_messages needs from the outside: no real signal handler, a queue and no waiting."""
    monkeypatch.setenv("CDX_SCM_PROVIDER_TYPE", "github")
    # process_messages overwrites this; registering it here makes monkeypatch put the old state back afterwards.
    monkeypatch.setenv("CDX_RUN_AS", "GKE")
    with patch.object(eks.signal, "signal") as signal_mock, patch.object(eks, "process_message") as process:
        process.return_value = True
        yield MagicMock(signal=signal_mock, process=process)


def test_the_worker_takes_one_message_and_exits(messaging, worker_process):
    received = _message()
    messaging.receive.return_value = received

    with pytest.raises(SystemExit) as exit_info:
        eks.process_messages()

    assert exit_info.value.code == 0
    messaging.receive.assert_called_once_with(QUEUE, wait_seconds=20)
    worker_process.process.assert_called_once_with(received, QUEUE)
    worker_process.signal.assert_called_once_with(eks.signal.SIGTERM, eks.handle_sigterm)


def test_the_worker_forces_eks_publishing(messaging, worker_process):
    # worker_process starts with CDX_RUN_AS=GKE, as a manifest copied from GKE would have it.
    messaging.receive.return_value = _message()

    with pytest.raises(SystemExit):
        eks.process_messages()

    assert eks.os.environ["CDX_RUN_AS"] == "EKS"


def test_an_empty_queue_keeps_the_pod_for_the_minimum_runtime_then_exits(messaging, worker_process):
    messaging.receive.return_value = None

    # Clock readings: start, then after each empty 20 second poll.
    with patch.object(eks, "time") as clock:
        clock.time.side_effect = [0, 20, 40, 60]

        with pytest.raises(SystemExit) as exit_info:
            eks.process_messages()

    assert exit_info.value.code == 0
    assert messaging.receive.call_count == 3
    worker_process.process.assert_not_called()


def test_a_minimum_runtime_below_the_floor_is_raised_to_it(messaging, worker_process, monkeypatch):
    monkeypatch.setenv("CDX_MIN_RUNTIME", "5")
    messaging.receive.return_value = None

    with patch.object(eks, "time") as clock:
        clock.time.side_effect = [0, 20, 40, 60]

        with pytest.raises(SystemExit):
            eks.process_messages()

    assert messaging.receive.call_count == 3


def test_a_message_that_fails_still_ends_the_pod_cleanly(messaging, worker_process):
    messaging.receive.return_value = _message()
    worker_process.process.return_value = False

    with pytest.raises(SystemExit) as exit_info:
        eks.process_messages()

    assert exit_info.value.code == 0


def test_an_unknown_provider_exits_with_an_error_before_reading_the_queue(messaging, worker_process, monkeypatch):
    monkeypatch.setenv("CDX_SCM_PROVIDER_TYPE", "azuredevops")

    with pytest.raises(SystemExit) as exit_info:
        eks.process_messages()

    assert exit_info.value.code == 1
    messaging.receive.assert_not_called()


def test_a_queue_that_cannot_be_read_fails_the_pod(messaging, worker_process):
    messaging.receive.side_effect = AWSRequestError("no such queue")

    with pytest.raises(SystemExit) as exit_info:
        eks.process_messages()

    assert exit_info.value.code == 1


def test_a_secret_file_that_cannot_be_read_fails_the_pod_before_the_queue_is_read(
    messaging, worker_process, monkeypatch, tmp_path,
):
    monkeypatch.delenv("CDX_APP_NEO4J_PWD")
    monkeypatch.setenv("CDX_APP_NEO4J_PWD_FILE", str(tmp_path / "missing"))

    with pytest.raises(SystemExit) as exit_info:
        eks.process_messages()

    assert exit_info.value.code == 1
    messaging.receive.assert_not_called()
