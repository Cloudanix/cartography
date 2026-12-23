import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

import main

ACCOUNT_EMAIL = "scanner@example.iam.gserviceaccount.com"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("CDX_PROJECT_ID", "project")
    monkeypatch.setenv("CDX_CARTOGRAPHY_RESULT_TOPIC", "result-topic")


def _body(**params):
    return {
        "credentials": {"account_email": ACCOUNT_EMAIL},
        "params": {"templateType": "GCPINVENTORYVIEWS", "eventId": "evt-1", "workspace": {"id_string": "ws"}, **params},
    }


def _publish(body, params, resp=None):
    """Run publish_response with Pub/Sub mocked; return the published messages by topic."""
    with patch("main.PubSubLibrary") as pubsub:
        main.publish_response(MagicMock(), body, resp or {"status": "success"}, params)
    return {call.args[2]: json.loads(call.args[1]) for call in pubsub.return_value.publish.call_args_list}


@pytest.mark.parametrize("result_topic", ["inventory-topic", None])
def test_entitlement_request_has_the_account_email_and_no_headers(result_topic):
    params = {"eventId": "evt-1", "headers": {"X-Cloudanix-Gcp-Account-Email": ACCOUNT_EMAIL, "Other": "o"}}
    body = _body(iamEntitlementRequestTopic="entitlement-topic", resultTopic=result_topic)
    published = _publish(body, params)["entitlement-topic"]
    assert published == {"eventId": "evt-1", "accountEmail": ACCOUNT_EMAIL}
    assert "headers" in params


@pytest.mark.parametrize(
    "params, topic", [({}, "result-topic"), ({"resultTopic": "inventory-topic", "partial": True}, "inventory-topic")],
)
def test_result_has_no_connection_settings(params, topic):
    secret = "placeholder-credential"
    connection = {"ociConfig": secret, "tenancyOCID": secret, "userOcid": secret, "fingerprint": secret}
    request = {"headers": {"X-Cloudanix-Oci-User-Ocid": secret}, "token": secret}
    body = _body(compartmentOCID="compartment", **connection, **params)
    published = _publish(body, request)[topic]
    raw = json.dumps(published)
    assert secret not in raw
    assert ACCOUNT_EMAIL not in raw
    assert "headers" not in published
    assert published["params"]["compartmentOCID"] == "compartment"
    assert published["eventId"] == "evt-1"
    assert body["params"]["ociConfig"] == secret


def test_continuation_keeps_the_account_email():
    resp = {"status": "success", "services": [{"name": "compute"}]}
    published = _publish(_body(requestTopic="request-topic"), {}, resp)
    assert published["request-topic"]["accountEmail"] == ACCOUNT_EMAIL
