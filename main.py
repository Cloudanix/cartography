# Used by GCP Functions
# GCP Python API Docs - https://googleapis.github.io/google-api-python-client/docs/dyn/
import base64
import json
import logging
import os
import threading

import cartography.cli
import cartography.util
import utils.logger as lgr
from libraries.pubsublibrary import PubSubLibrary
from utils.errors import PubSubPublishError
from utils.requestheaders import get_header
from utils.requestheaders import HEADER_BITBUCKET_ACCESS_TOKEN
from utils.requestheaders import HEADER_GCP_ACCOUNT_EMAIL
from utils.requestheaders import HEADER_GITHUB_AUTH_TOKEN
from utils.requestheaders import HEADER_GITLAB_ACCESS_TOKEN
from utils.requestheaders import HEADER_GITLAB_HOSTED_DOMAIN
from utils.requestheaders import HEADER_OCI_FINGERPRINT
from utils.requestheaders import HEADER_OCI_TENANCY_OCID
from utils.requestheaders import HEADER_OCI_USER_OCID

# Cloud Function timeout. Publish a failure reply this many seconds before the kill so the web side
# learns the group failed (cloudanix-web #5336 / #5688). Override: CDX_GCP_WORKER_TIMEOUT_SECONDS.
GCP_WORKER_TIMEOUT_SECONDS = 540
GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS = 30

# Used by GCP Functions

# What a sync needs to connect to OCI. The consumers of a result read none of it.
OCI_CONNECTION_PARAMS = ("ociConfig", "tenancyOCID", "userOcid", "fingerprint")


def gcp_cartography_worker(event, ctx):
    logging.getLogger("cartography").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.graph").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.intel").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.sync").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cartography.cartography").setLevel(os.environ.get("CDX_LOG_LEVEL"))
    logging.getLogger("cloudconsolelink.clouds").setLevel(os.environ.get("CDX_LOG_LEVEL"))

    logger = lgr.get_logger("DEBUG")
    logger.info("inventory sync gcp worker request received via PubSub")

    if "data" in event:
        message = base64.b64decode(event["data"]).decode("utf-8")

    else:
        logger.info("invalid message format in PubSub")
        return {
            "status": "failure",
            "message": "unable to parse PubSub message",
        }

    try:
        params = json.loads(message)

    except Exception as e:
        logger.error(f"error while parsing request json: {e}")
        return {
            "status": "failure",
            "message": "unable to parse request",
        }

    logger.info("message from PubSub", extra=request_log_context(params))

    neo4j_config = params.get("neo4j", {})

    neo4j_config.setdefault("uri", os.environ["CDX_APP_NEO4J_URI"])
    neo4j_config.setdefault("user", os.environ["CDX_APP_NEO4J_USER"])
    neo4j_config.setdefault("pwd", os.environ["CDX_APP_NEO4J_PWD"])
    neo4j_config.setdefault("connection_lifetime", 200)

    # Connect to Data Center Specific database
    request_data_center = params.get("dc", "US")
    if request_data_center == "US":
        neo4j_config["uri"] = os.environ["CDX_APP_NEO4J_URI"]
        neo4j_config["user"] = os.environ["CDX_APP_NEO4J_USER"]
        neo4j_config["pwd"] = os.environ["CDX_APP_NEO4J_PWD"]

    elif request_data_center == "IN":
        neo4j_config["uri"] = os.environ["CDX_IN_APP_NEO4J_URI"]
        neo4j_config["user"] = os.environ["CDX_IN_APP_NEO4J_USER"]
        neo4j_config["pwd"] = os.environ["CDX_IN_APP_NEO4J_PWD"]

    elif request_data_center == "EW1":
        neo4j_config["uri"] = os.environ["CDX_EW1_APP_NEO4J_URI"]
        neo4j_config["user"] = os.environ["CDX_EW1_APP_NEO4J_USER"]
        neo4j_config["pwd"] = os.environ["CDX_EW1_APP_NEO4J_PWD"]

    else:
        neo4j_config["uri"] = os.environ["CDX_APP_NEO4J_URI"]
        neo4j_config["user"] = os.environ["CDX_APP_NEO4J_USER"]
        neo4j_config["pwd"] = os.environ["CDX_APP_NEO4J_PWD"]

    params["neo4j"] = neo4j_config

    if params.get("templateType") == "GCPINVENTORYVIEWS":
        gcp_process_request(logger, params)
    elif params.get("templateType") == "GITHUBINVENTORYVIEWS":
        github_process_request(logger, params)
    elif params.get("templateType") == "BITBUCKETINVENTORYVIEWS":
        bitbucket_process_request(logger, params)
    elif params.get("templateType") == "GITLABINVENTORYVIEWS":
        gitlab_process_request(logger, params)
    elif params.get("templateType") == "AZUREDEVOPSINVENTORYVIEWS":
        azure_devops_process_request(logger, params)
    elif params.get("templateType") == "OCIINVENTORYVIEWS":
        oci_process_request(logger, params)

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "status": "success",
            },
        ),
    }


def request_log_context(params):
    """Identifiers of a request that are safe to log. Never log the request or a result as a whole."""
    return {
        "templateType": params.get("templateType"),
        "eventId": params.get("eventId"),
        "sessionString": params.get("sessionString"),
        "dc": params.get("dc"),
        "workspace": params.get("workspace"),
    }


def gcp_process_request(logger, params):
    logger.info(f"request - {params.get('templateType')} - {params.get('eventId')} - {params.get('workspace')}")

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    body = {
        "credentials": {
            "account_email": get_header(params, HEADER_GCP_ACCOUNT_EMAIL) or params["accountEmail"],
            "google_workspace_user_email": params.get("workspaceUser"),
            "token_uri": os.environ["CDX_TOKEN_URI"],
        },
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "groups": params.get("groups", []),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
            "iamEntitlementRequestTopic": params.get("iamEntitlementRequestTopic"),
            "externalIdp": params.get("externalIdp"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = _run_gcp_with_timeout_reply(logger, body, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")


def oci_process_request(logger, params):
    logger.info(f"request - {params.get('templateType')} - {params.get('eventId')} - {params.get('workspace')}")

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    body = {
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "groups": params.get("groups", []),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
            "ociConfig": os.environ["OCI_CONFIG"],
            "tenancyOCID": get_header(params, HEADER_OCI_TENANCY_OCID) or params.get("tenancyOcid"),
            "compartmentOCID": params.get("compartmentOcid"),
            "defaultRegion": params.get("homeRegion", "PHX"),
            "regions": params.get("regions"),
            "userOcid": get_header(params, HEADER_OCI_USER_OCID) or params.get("userOcid"),
            "fingerprint": get_header(params, HEADER_OCI_FINGERPRINT) or params.get("fingerprint"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = cartography.cli.run_oci(body)

    if "status" in resp and resp["status"] == "success":
        if resp.get("pagination", None):
            services = []
            for service, pagination in resp.get("pagination", {}).items():
                if pagination.get("hasNextPage", False):
                    services.append(
                        {
                            "name": service,
                            "pagination": {
                                "pageSize": pagination.get("pageSize", 1),
                                "pageNo": pagination.get("pageNo", 0) + 1,
                            },
                        },
                    )
            if len(services) > 0:
                resp["services"] = services

            else:
                del resp["updateTag"]

            del resp["pagination"]

        logger.info("successfully processed cartography", extra=request_log_context(params))

    else:
        logger.info(f"failed to process cartography: {resp['message']}")

    publish_response(logger, body, resp, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")


def github_process_request(logger, params):
    logger.info(f"request - {params.get('templateType')} - {params.get('eventId')} - {params.get('workspace')}")

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    # github_config must be encoded
    # format={"organization":[{"token":"",url="","name":""}]}

    auth = {
        "organization": [
            {
                "token": get_header(params, HEADER_GITHUB_AUTH_TOKEN) or params.get("token"),
                "url": "https://api.github.com/graphql",
                "name": params.get("workspace", {}).get("account_id"),
            },
        ],
    }

    auth_json = json.dumps(auth)
    github_config = base64.b64encode(auth_json.encode())

    body = {
        "credentials": {},
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "github_config": github_config,
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = cartography.cli.run_github(body)

    if "status" in resp and resp["status"] == "success":
        if resp.get("pagination", None):
            services = []
            for service, pagination in resp.get("pagination", {}).items():
                if pagination.get("hasNextPage", False):
                    services.append(
                        {
                            "name": service,
                            "pagination": {
                                "pageSize": pagination.get("pageSize", 1),
                                "pageNo": pagination.get("pageNo", 0) + 1,
                            },
                        },
                    )
            if len(services) > 0:
                resp["services"] = services

            else:
                del resp["updateTag"]

            del resp["pagination"]

        logger.info("successfully processed cartography", extra=request_log_context(params))

    else:
        logger.info(f"failed to process cartography: {resp['message']}")

    publish_response(logger, body, resp, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")

    return {"status": "success"}


def azure_devops_process_request(logger, params):
    logger.info(f"request - {params.get('templateType')} - {params.get('eventId')} - {params.get('workspace')}")

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    azure_devops_config = {
        "organization": [
            {
                "tenant_id": params.get("workspace", {}).get("tenantId"),
                "client_id": os.environ.get("CDX_AZURE_CLIENT_ID"),
                "client_secret": os.environ.get("CDX_AZURE_CLIENT_SECRET"),
                "url": "https://dev.azure.com",
                "name": params.get("workspace", {}).get("account_id"),
            },
        ],
    }

    body = {
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "azure_devops_config": azure_devops_config,
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = cartography.cli.run_azure_devops(body)

    if "status" in resp and resp["status"] == "success":
        if resp.get("pagination", None):
            services = []
            for service, pagination in resp.get("pagination", {}).items():
                if pagination.get("hasNextPage", False):
                    services.append(
                        {
                            "name": service,
                            "pagination": {
                                "pageSize": pagination.get("pageSize", 1),
                                "pageNo": pagination.get("pageNo", 0) + 1,
                            },
                        },
                    )
            if len(services) > 0:
                resp["services"] = services

            else:
                del resp["updateTag"]

            del resp["pagination"]

        logger.info("successfully processed cartography", extra=request_log_context(params))

    else:
        logger.info(f"failed to process cartography: {resp['message']}")

    publish_response(logger, body, resp, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")

    return {"status": "success"}


def bitbucket_process_request(logger, params):
    logger.info(f"request - {params.get('templateType')} - {params.get('eventId')} - {params.get('workspace')}")

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    body = {
        "credentials": {},
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "bitbucket": {
            "access_token": get_header(params, HEADER_BITBUCKET_ACCESS_TOKEN) or params.get("accessToken"),
        },
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = cartography.cli.run_bitbucket(body)

    if "status" in resp and resp["status"] == "success":
        if resp.get("pagination", None):
            services = []
            for service, pagination in resp.get("pagination", {}).items():
                if pagination.get("hasNextPage", False):
                    services.append(
                        {
                            "name": service,
                            "pagination": {
                                "pageSize": pagination.get("pageSize", 1),
                                "pageNo": pagination.get("pageNo", 0) + 1,
                            },
                        },
                    )
            if len(services) > 0:
                resp["services"] = services

            else:
                del resp["updateTag"]

            del resp["pagination"]

        logger.info("successfully processed cartography", extra=request_log_context(params))

    else:
        logger.info(f"failed to process cartography: {resp['message']}")

    publish_response(logger, body, resp, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")

    return {"status": "success"}


def gitlab_process_request(logger, params):
    logger.info(
        "gitlab request received",
        extra={
            "template_type": params.get("templateType"),
            "event_id": params.get("eventId"),
            "workspace": params.get("workspace"),
        },
    )

    svcs = []
    for svc in params.get("services", []):
        page = svc.get("pagination", {}).get("pageSize")
        if page:
            svc["pagination"]["pageSize"] = 10000

        svcs.append(svc)

    GITLAB_CLOUD_DOMAIN = "https://gitlab.com"

    body = {
        "credentials": {},
        "neo4j": {
            "uri": params.get("neo4j", {}).get("uri", ""),
            "user": params.get("neo4j", {}).get("user", ""),
            "pwd": params.get("neo4j", {}).get("pwd", ""),
            "connection_lifetime": 200,
        },
        "logging": {
            "mode": "verbose",
        },
        "gitlab": {
            "access_token": get_header(params, HEADER_GITLAB_ACCESS_TOKEN) or params.get("accessToken"),
            "hosted_domain": get_header(params, HEADER_GITLAB_HOSTED_DOMAIN) or GITLAB_CLOUD_DOMAIN,
        },
        "params": {
            "sessionString": params.get("sessionString"),
            "eventId": params.get("eventId"),
            "templateType": params.get("templateType"),
            "workspace": params.get("workspace"),
            "actions": params.get("actions"),
            "resultTopic": params.get("resultTopic"),
            "requestTopic": params.get("requestTopic"),
            "partial": params.get("partial"),
            "services": params.get("services"),
        },
        "services": svcs,
        "updateTag": params.get("runTimestamp"),
    }

    resp = cartography.cli.run_gitlab(body)

    if "status" in resp and resp["status"] == "success":
        if resp.get("pagination", None):
            services = []
            for service, pagination in resp.get("pagination", {}).items():
                if pagination.get("hasNextPage", False):
                    services.append(
                        {
                            "name": service,
                            "pagination": {
                                "pageSize": pagination.get("pageSize", 1),
                                "pageNo": pagination.get("pageNo", 0) + 1,
                            },
                        },
                    )
            if len(services) > 0:
                resp["services"] = services
            else:
                del resp["updateTag"]
            del resp["pagination"]

        logger.info("successfully processed cartography", extra=request_log_context(params))

    else:
        logger.info(f"failed to process cartography: {resp['message']}")

    publish_response(logger, body, resp, params)

    logger.info(f"inventory sync gcp response - {params.get('eventId')}: {resp.get('status')}")

    return {"status": "success"}


def entitlement_request(params, body):
    """Copy of the request for the IAM entitlement service, which reads accountEmail and no request header."""
    request = {key: value for key, value in params.items() if key != "headers"}
    request["accountEmail"] = body.get("credentials", {}).get("account_email")
    return request


def _timeout_reply(step):
    return {
        "status": "failure",
        "message": f"cartographyworker timed out before completing; last step: {step}",
        "timedOut": True,
        "updateTag": None,
        "pagination": None,
    }


def _run_gcp_with_timeout_reply(logger, body, params):
    """Run the GCP sync and publish a reply. If the function is about to hit its timeout, publish failure first."""
    timeout_s = float(os.environ.get("CDX_GCP_WORKER_TIMEOUT_SECONDS", GCP_WORKER_TIMEOUT_SECONDS))
    reserve_s = float(os.environ.get("CDX_GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS", GCP_TIMEOUT_PUBLISH_RESERVE_SECONDS))
    publish_after = max(timeout_s - reserve_s, 0.1)
    done = threading.Event()
    lock = threading.Lock()
    published = []

    def publish_once(resp):
        with lock:
            if published:
                return
            published.append(resp)
        if resp.get("status") == "success":
            logger.info("successfully processed cartography", extra=request_log_context(params))
        else:
            logger.info(f"failed to process cartography: {resp.get('message')}")
        publish_response(logger, body, resp, params)

    def watchdog():
        if done.wait(publish_after):
            return
        step = cartography.util.current_sync_step()
        logger.error(f"cartographyworker approaching {timeout_s:.0f}s timeout; last step: {step}")
        publish_once(_timeout_reply(step))

    # A warm instance still holds the previous request's step, which can name another customer's project.
    cartography.util.set_sync_step("starting")
    watcher = threading.Thread(target=watchdog, name="gcp-timeout-watchdog", daemon=True)
    watcher.start()
    try:
        resp = cartography.cli.run_gcp(body)

        if "status" in resp and resp["status"] == "success":
            if resp.get("pagination", None):
                services = []
                for service, pagination in resp.get("pagination", {}).items():
                    if pagination.get("hasNextPage", False):
                        services.append(
                            {
                                "name": service,
                                "pagination": {
                                    "pageSize": pagination.get("pageSize", 1),
                                    "pageNo": pagination.get("pageNo", 0) + 1,
                                },
                            },
                        )
                if len(services) > 0:
                    resp["services"] = services

                else:
                    del resp["updateTag"]

                del resp["pagination"]

        publish_once(resp)
        return published[0]
    finally:
        done.set()
        # The watchdog may be publishing right now. Background threads get no CPU guarantee once the handler
        # returns, so wait for it.
        watcher.join(timeout=reserve_s)


def publish_response(logger, body, resp, params):
    if resp.get("authFailed"):
        # Do not publish a snapshot or a failure. Rails errors the inventory
        # run after five hours with no response, and does not deactivate assets.
        logger.info(
            "cartography did not complete; not publishing a dataset. "
            f"eventId={params.get('eventId')} message={resp.get('message')}",
        )
        return

    payload = {
        "status": resp["status"],
        "params": {key: value for key, value in body["params"].items() if key not in OCI_CONNECTION_PARAMS},
        "sessionString": body.get("params", {}).get("sessionString"),
        "eventId": body.get("params", {}).get("eventId"),
        "templateType": body.get("params", {}).get("templateType"),
        "workspace": body.get("params", {}).get("workspace"),
        "actions": body.get("params", {}).get("actions"),
        "resultTopic": body.get("params", {}).get("resultTopic"),
        "requestTopic": body.get("params", {}).get("requestTopic"),
        "partial": body.get("params", {}).get("partial"),
        "iamEntitlementRequestTopic": body.get("params", {}).get("iamEntitlementRequestTopic"),
        "response": resp,
        "services": body.get("params", {}).get("services", []),
        "runTimestamp": resp.get("updateTag", None),
        "dc": body.get("params", {}).get("workspace").get("data_center"),
    }

    # A sync cut off at the timeout is incomplete and may still be writing: do not start entitlement processing on it.
    entitlement_topic = None if resp.get("timedOut") else body.get("params", {}).get("iamEntitlementRequestTopic")

    pubsub_helper = PubSubLibrary()

    status = None
    try:
        # If cartography processing response object contains `services` object that means pagination is in progress. push the message back to the same queue for continuation.
        if resp.get("services", None):
            if body.get("params", {}).get("requestTopic"):
                # Result should be pushed to "requestTopic" passed in the request
                # The next page is a new request to this worker, so it needs the account email.
                continuation = {**payload, "accountEmail": body.get("credentials", {}).get("account_email")}
                status = pubsub_helper.publish(
                    os.environ["CDX_PROJECT_ID"],
                    json.dumps(continuation),
                    body.get("params", {}).get("requestTopic"),
                )

        elif body.get("params", {}).get("resultTopic"):
            if body.get("params", {}).get("partial"):
                # In case of a partial request processing, result should be pushed to "resultTopic" passed in the request
                status = pubsub_helper.publish(
                    os.environ["CDX_PROJECT_ID"],
                    json.dumps(payload),
                    body.get("params", {}).get("resultTopic"),
                )

            else:
                logger.info("Result not published anywhere. since we want to avoid query when inventory is refreshed")

            status = True

            if entitlement_topic:
                status = pubsub_helper.publish(
                    os.environ["CDX_PROJECT_ID"],
                    json.dumps(entitlement_request(params, body)),
                    entitlement_topic,
                )

        else:
            logger.info("publishing results to CDX_CARTOGRAPHY_RESULT_TOPIC")
            status = pubsub_helper.publish(
                os.environ["CDX_PROJECT_ID"],
                json.dumps(payload),
                os.environ["CDX_CARTOGRAPHY_RESULT_TOPIC"],
            )

            if entitlement_topic:
                status = pubsub_helper.publish(
                    os.environ["CDX_PROJECT_ID"],
                    json.dumps(entitlement_request(params, body)),
                    entitlement_topic,
                )

        logger.info(f"result published to PubSub with status: {status}")

    except PubSubPublishError as e:
        logger.error(f"Failed while publishing response to PubSub: {str(e)}")
