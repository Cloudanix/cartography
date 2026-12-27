import contextvars
import json
import logging
import os
import time
from collections import namedtuple
from concurrent.futures import as_completed
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Set

import googleapiclient.discovery
import neo4j
import requests
from google.oauth2 import credentials as creds
from googleapiclient.discovery import Resource
from neo4j import GraphDatabase
from oauth2client.client import ApplicationDefaultCredentialsError
from oauth2client.client import GoogleCredentials

from . import compute
from . import exposure_layers
from . import label
from . import loadbalancer
from .resources import RESOURCE_FUNCTIONS
from cartography.config import Config
from cartography.graph import write_timer
from cartography.graph.session import Session
from cartography.intel import post_sync
from cartography.intel.gcp import crm
from cartography.intel.gcp import vm_precheck
from cartography.intel.gcp.auth import AuthHelper
from cartography.intel.gcp.util.client import build_gcp_client
from cartography.intel.gcp.util.common import parse_and_validate_gcp_requested_syncs
from cartography.intel.gcp.util.errors import is_permission_error
from cartography.intel.gcp.util.errors import is_service_not_enabled_error as _is_service_not_enabled_error
from cartography.util import record_withheld_service
from cartography.util import run_cleanup_job
from cartography.util import set_sync_step
from cartography.util import SyncDeadlineExceeded
from cartography.util import timeit
from cartography.util import withheld_services

logger = logging.getLogger(__name__)

# Post-sync analysis of the project, in run order (see post_sync.Phases).
GCP_PHASES = post_sync.Phases(
    exposure=(
        "gcp_bigquery_dataset_analysis.json",
        # Before the load balancer job: it adds external_load_balancer only to functions this job flags public.
        "gcp_cloud_function_analysis.json",
        "gcp_compute_firewall_analysis.json",
        "gcp_compute_instance_analysis.json",
        "gcp_gke_asset_exposure.json",
        "gcp_kms_keyring_analysis.json",
        "gcp_load_balancer_exposure.json",
        # After the load balancer job: a service behind an external load balancer is read off the flagged NEG.
        "gcp_cloudrun_service_exposure.json",
        "gcp_sql_instance_analysis.json",
        "gcp_storage_bucket_policy_analysis.json",
    ),
    posture=("gcp_gke_basic_auth.json",),
)

Resources = namedtuple(
    "Resources",
    "compute storage gke dns cloudfunction crm_v1 crm_v2 cloudkms cloudrun "
    "iam admin apigateway sql bigtable firestore apikey pubsub dataproc cloudmonitoring cloud_logging cloudcdn "
    "loadbalancer bigquery dataflow spanner pubsublite cloudtasks artifacts vertexai serviceusage policyanalyzer "
    "osconfig iap",
)

# Mapping of service short names to their full names as in docs. See https://developers.google.com/apis-explorer,
# and https://cloud.google.com/service-usage/docs/reference/rest/v1/services#ServiceConfig
Services = namedtuple(
    "Services",
    "compute storage gke dns cloudfunction crm_v1 crm_v2 cloudkms cloudrun "
    "iam admin apigateway sql bigtable firestore apikey pubsub dataproc cloudmonitoring cloud_logging cloudcdn "
    "loadbalancer bigquery dataflow spanner pubsublite cloudtasks artifacts vertexai serviceusage policyanalyzer "
    "osconfig iap",
)
service_names = Services(
    compute="compute.googleapis.com",
    storage="storage.googleapis.com",
    gke="container.googleapis.com",
    dns="dns.googleapis.com",
    cloudfunction="cloudfunctions.googleapis.com",
    crm_v1="cloudresourcemanager.googleapis.com",
    crm_v2="cloudresourcemanager.googleapis.com",
    cloudkms="cloudkms.googleapis.com",
    cloudrun="run.googleapis.com",
    iam="iam.googleapis.com",
    admin="admin.googleapis.com",
    apigateway="apigateway.googleapis.com",
    sql="sqladmin.googleapis.com",
    bigtable="bigtableadmin.googleapis.com",
    firestore="firestore.googleapis.com",
    apikey="apikeys.googleapis.com",
    pubsub="pubsub.googleapis.com",
    dataproc="dataproc.googleapis.com",
    cloudmonitoring="cloudmonitoring.googleapis.com",
    cloud_logging="cloud_logging.googleapis.com",
    cloudcdn="cloudcdn.googleapis.com",
    loadbalancer="loadbalancer.googleapis.com",
    bigquery="bigquery.googleapis.com",
    dataflow="dataflow.googleapis.com",
    spanner="spanner.googleapis.com",
    pubsublite="pubsublite.googleapis.com",
    cloudtasks="cloudtasks.googleapis.com",
    artifacts="artifactregistry.googleapis.com",
    vertexai="aiplatform.googleapis.com",
    serviceusage="serviceusage.googleapis.com",
    policyanalyzer="policyanalyzer.googleapis.com",
    osconfig="osconfig.googleapis.com",
    iap="iap.googleapis.com",
)


def _get_iam_resource_v1(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google IAM v1 resource object to call the IAM API.
    See https://cloud.google.com/iam/docs/reference/rest.
    :param credentials: The GoogleCredentials object
    :return: A IAM v1 resource object
    """
    # cache_discovery=False to suppress extra warnings.
    return build_gcp_client("iam", "v1", credentials=credentials, cache_discovery=False)


def _get_crm_resource_v1(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Compute Resource Manager v1 resource object to call the Resource Manager API.
    See https://cloud.google.com/resource-manager/reference/rest/.
    :param credentials: The GoogleCredentials object
    :return: A CRM v1 resource object
    """
    # cache_discovery=False to suppress extra warnings.
    # See https://github.com/googleapis/google-api-python-client/issues/299#issuecomment-268915510 and related issues
    return build_gcp_client("cloudresourcemanager", "v1", credentials=credentials, cache_discovery=False)


def _get_policyanalyzer_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a policyanalyzer resource object.
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("policyanalyzer", "v1", credentials=credentials, cache_discovery=False)


def _get_policyanalyzer_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a policyanalyzer resource object.
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("policyanalyzer", "v1", credentials=credentials, cache_discovery=False)


def _get_crm_resource_v2(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Compute Resource Manager v2 resource object to call the Resource Manager API.
    We need a v2 resource object to query for GCP folders.
    :param credentials: The GoogleCredentials object
    :return: A CRM v2 resource object
    """
    return build_gcp_client("cloudresourcemanager", "v2", credentials=credentials, cache_discovery=False)


def _get_cloudfunction_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud function resource object.
    See: https://cloud.google.com/functions/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("cloudfunctions", "v1", credentials=credentials, cache_discovery=False)


def _get_pubsub_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud pubsub resource object.
    See: https://cloud.google.com/pubsub/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("pubsub", "v1", credentials=credentials, cache_discovery=False)


def _get_cloud_logging_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud logging resource object.
    See: https://cloud.google.com/logging/docs/reference/v2/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("logging", "v2", credentials=credentials, cache_discovery=False)


def _get_cloudmonitoring_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud monitoring resource object.
    See: https://cloud.google.com/monitoring/api/ref_v3/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("monitoring", "v3", credentials=credentials, cache_discovery=False)


def _get_dataproc_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud dataproc resource object.
    See: https://cloud.google.com/dataproc/docs/reference/rest/
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("dataproc", "v1", credentials=credentials, cache_discovery=False)


def _get_compute_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Compute resource object to call the Compute API. This is used to pull zone, instance, and
    networking data. See https://cloud.google.com/compute/docs/reference/rest/v1/.
    :param credentials: The GoogleCredentials object
    :return: A Compute resource object
    """
    return build_gcp_client("compute", "v1", credentials=credentials, cache_discovery=False)


def _get_storage_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Cloud Storage resource object to call the Storage API.
    This is used to pull bucket metadata and IAM Policies
    as well as list buckets in a specified project.
    See https://cloud.google.com/storage/docs/json_api/.
    :param credentials: The GoogleCredentials object
    :return: A Storage resource object
    """
    return build_gcp_client("storage", "v1", credentials=credentials, cache_discovery=False)


def _get_container_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Cloud Container resource object to call the
    Container API. See: https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/.
    :param credentials: The GoogleCredentials object
    :return: A Container resource object
    """
    return build_gcp_client("container", "v1", credentials=credentials, cache_discovery=False)


def _get_dns_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Google Cloud DNS resource object to call the
    Container API. See: https://cloud.google.com/dns/docs/reference/v1/.
    :param credentials: The GoogleCredentials object
    :return: A DNS resource object
    """
    return build_gcp_client("dns", "v1", credentials=credentials, cache_discovery=False)


def _get_serviceusage_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a serviceusage resource object.
    See: https://cloud.google.com/service-usage/docs/reference/rest/v1/operations/list.
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("serviceusage", "v1", credentials=credentials, cache_discovery=False)


def _get_cloudkms_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud kms resource object.
    See: https://cloud.google.com/kms/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("cloudkms", "v1", credentials=credentials, cache_discovery=False)


def _get_cloudsql_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud sql resource object.
    See: https://cloud.google.com/sql/docs/mysql/admin-api/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("sqladmin", "v1", credentials=credentials, cache_discovery=False)


def _get_cloudrun_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud run resource object.
    See: https://cloud.google.com/run/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("run", "v1", credentials=credentials, cache_discovery=None)


def _get_iam_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a IAM resource object
    See: https://cloud.google.com/iam/docs/reference/rest
    :param credentails: The GoogleCredentails object
    :return: A IAM resource object
    """
    return build_gcp_client("iam", "v1", credentials=credentials, cache_discovery=False)


def _get_admin_resource(credentials: GoogleCredentials, config: Config) -> Resource:
    """
    Instantiates a Admin resource object
    See: https://developers.google.com/admin-sdk/directory/reference/rest
    :param credentails: The GoogleCredentails object
    :return: A admin resource object
    """
    if not config.credentials.get("account_email") or not config.credentials.get("google_workspace_user_email"):
        return build_gcp_client("admin", "directory_v1", credentials=credentials, cache_discovery=False)

    now = int(time.time())
    payload = {
        "iss": config.credentials.get("account_email"),
        "sub": config.credentials.get("google_workspace_user_email", ""),
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now,
        "exp": now + 3600,
        "scope": "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly https://www.googleapis.com/auth/admin.directory.group.member.readonly",
    }

    body = {
        "payload": json.dumps(payload),
    }

    try:
        iamcredentials = build_gcp_client("iamcredentials", "v1", credentials=credentials)
        signed_jwt = (
            iamcredentials.projects()
            .serviceAccounts()
            .signJwt(name=f"projects/-/serviceAccounts/{config.credentials.get('account_email')}", body=body)
            .execute()
        )
    except Exception as e:
        logger.debug(f"couldn't get signed jwt for {config.credentials.get('account_email')} - {e}")
        return build_gcp_client("admin", "directory_v1", credentials=credentials, cache_discovery=False)

    token_url = "https://oauth2.googleapis.com/token"
    token_data = {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": signed_jwt.get("signedJwt"),
    }

    response = requests.post(token_url, data=token_data)

    if response.status_code == 200:
        delegated_access_token = response.json()["access_token"]
    else:
        logger.debug(
            f"couldn't get delegated access token for {config.credentials.get('account_email')} - {response.json()}",
        )
        return build_gcp_client("admin", "directory_v1", credentials=credentials, cache_discovery=False)

    delegated_credentials = creds.Credentials(delegated_access_token)

    return build_gcp_client(
        "admin",
        "directory_v1",
        credentials=delegated_credentials,
        cache_discovery=False,
    )


def _get_apigateway_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a apigateway resource object.
    See: https://cloud.google.com/api-gateway/docs/reference/rest.
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("apigateway", "v1", credentials=credentials, cache_discovery=False)


def _get_cloudbigtable_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud bigtable resource object.
    See: https://cloud.google.com/bigtable/docs/reference/admin/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("bigtableadmin", "v2", credentials=credentials, cache_discovery=False)


def _get_firestore_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud firestore resource object.
    See: https://cloud.google.com/firestore/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("firestore", "v1", credentials=credentials, cache_discovery=False)


def _get_apikey_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloud api key resource object.
    See: https://cloud.google.com/firestore/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("apikeys", "v2", credentials=credentials, cache_discovery=False)


def _get_bigquery_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a bigquery resource object.
    See: https://cloud.google.com/bigquery/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("bigquery", "v2", credentials=credentials, cache_discovery=False)


def _get_dataflow_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a dataflow resource object.
    See: https://cloud.google.com/dataflow/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("dataflow", "v1b3", credentials=credentials, cache_discovery=False)


def _get_cloudtasks_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a cloudtasks resource object.
    See: https://cloud.google.com/tasks/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("cloudtasks", "v2", credentials=credentials, cache_discovery=False)


def _get_artifactregistry_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates an Artifact Registry resource object. Also serves gcr.io: Container Registry is shut down and its
    hosts are now Artifact Registry repositories.
    See: https://cloud.google.com/artifact-registry/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: An artifactregistry resource object
    """
    return build_gcp_client("artifactregistry", "v1", credentials=credentials, cache_discovery=False)


def _get_spanner_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a spanner resource object.
    See: https://cloud.google.com/spanner/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("spanner", "v1", credentials=credentials, cache_discovery=False)


def _get_pubsublite_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a pubsublite resource object.
    See: https://cloud.google.com/pubsub/lite/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: A serviceusage resource object
    """
    return build_gcp_client("pubsublite", "v1", credentials=credentials, cache_discovery=False)


def _get_vertexai_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates a Vertex AI (aiplatform) resource object.
    See: https://cloud.google.com/vertex-ai/docs/reference/rest
    Bound to the global host; vertexai.sync builds one locational client per region from its http, since
    regional resources are only served from {region}-aiplatform.googleapis.com.
    :param credentials: The GoogleCredentials object
    :return: An aiplatform v1 resource object
    """
    return build_gcp_client("aiplatform", "v1", credentials=credentials, cache_discovery=False)


def _get_osconfig_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates an OS Config (VM Manager) resource object. Read by vm_precheck for OS inventory.
    See: https://cloud.google.com/compute/vm-manager/docs/os-inventory/view-os-details
    :param credentials: The GoogleCredentials object
    :return: An OS Config resource object
    """
    return build_gcp_client("osconfig", "v1", credentials=credentials, cache_discovery=False)


def _get_iap_resource(credentials: GoogleCredentials) -> Resource:
    """
    Instantiates an Identity-Aware Proxy resource object. Read by vm_precheck for IAP tunnel permissions.
    See: https://cloud.google.com/iap/docs/reference/rest
    :param credentials: The GoogleCredentials object
    :return: An IAP resource object
    """
    return build_gcp_client("iap", "v1", credentials=credentials, cache_discovery=False)


def _initialize_resources(credentials: GoogleCredentials, config: Config) -> Resource:
    """
    Create namedtuple of all resource objects necessary for GCP data gathering.
    :param credentials: The GoogleCredentials object
    :return: namedtuple of all resource objects
    """
    return Resources(
        crm_v1=_get_crm_resource_v1(credentials),
        crm_v2=_get_crm_resource_v2(credentials),
        compute=_get_compute_resource(credentials),
        storage=_get_storage_resource(credentials),
        gke=_get_container_resource(credentials),
        serviceusage=_get_serviceusage_resource(credentials),
        dns=_get_dns_resource(credentials),
        sql=_get_cloudsql_resource(credentials),
        bigtable=_get_cloudbigtable_resource(credentials),
        firestore=_get_firestore_resource(credentials),
        cloudkms=_get_cloudkms_resource(credentials),
        cloudrun=_get_cloudrun_resource(credentials),
        iam=_get_iam_resource(credentials),
        admin=_get_admin_resource(credentials, config),
        apigateway=_get_apigateway_resource(credentials),
        cloudfunction=_get_cloudfunction_resource(credentials),
        pubsub=_get_pubsub_resource(credentials),
        cloud_logging=_get_cloud_logging_resource(credentials),
        cloudmonitoring=_get_cloudmonitoring_resource(credentials),
        dataproc=_get_dataproc_resource(credentials),
        cloudcdn=_get_compute_resource(credentials),
        loadbalancer=_get_compute_resource(credentials),
        apikey=_get_apikey_resource(credentials),
        bigquery=_get_bigquery_resource(credentials),
        dataflow=_get_dataflow_resource(credentials),
        cloudtasks=_get_cloudtasks_resource(credentials),
        artifacts=_get_artifactregistry_resource(credentials),
        spanner=_get_spanner_resource(credentials),
        pubsublite=_get_pubsublite_resource(credentials),
        vertexai=_get_vertexai_resource(credentials),
        policyanalyzer=_get_policyanalyzer_resource(credentials),
        osconfig=_get_osconfig_resource(credentials),
        iap=_get_iap_resource(credentials),
    )


def _services_enabled_on_project(serviceusage: Resource, project_id: str) -> Set:
    """
    Return a list of all Google API services that are enabled on the given project ID.
    See https://cloud.google.com/service-usage/docs/reference/rest/v1/services/list for data shape.
    :param serviceusage: the serviceusage resource provider. See https://cloud.google.com/service-usage/docs/overview.
    :param project_id: The project ID number to sync.  See  the `projectId` field in
    https://cloud.google.com/resource-manager/reference/rest/v1/projects
    :return: A set of services that are enabled on the project
    """
    try:
        req = serviceusage.services().list(parent=f"projects/{project_id}", filter="state:ENABLED")
        services = set()
        while req is not None:
            res = req.execute()
            if "services" in res:
                services.update({svc["config"]["name"] for svc in res["services"]})
            req = serviceusage.services().list_next(previous_request=req, previous_response=res)
        return services
    except googleapiclient.discovery.HttpError as http_error:
        http_error = json.loads(http_error.content.decode("utf-8"))
        # This is set to log-level `info` because Google creates many projects under the hood that cartography cannot
        # audit (e.g. adding a script to a Google spreadsheet causes a project to get created) and we don't need to emit
        # a warning for these projects.
        logger.info(
            f"HttpError when trying to get enabled services on project {project_id}. "
            f"Code: {http_error['error']['code']}, Message: {http_error['error']['message']}. "
            f"Skipping.",
        )
        return set()


def concurrent_execution(
    service: str,
    service_func: Any,
    config: Config,
    resource: Resource,
    common_job_parameters: Dict,
    gcp_update_tag: int,
    project_id: str,
    policyanalyzer: Resource,
    crm_v1: Resource,
    crm_v2: Resource,
    apikey: Resource,
    compute: Resource,
    regions: list,
    shared_neo4j_driver=None,
):
    tic = time.perf_counter()
    _gw0 = write_timer.total()
    _status = "success"
    _err: Dict = {}
    _result = None
    set_sync_step(f"{service}:{project_id}")

    if shared_neo4j_driver is not None:
        neo4j_driver = shared_neo4j_driver
    else:
        neo4j_auth = (config.neo4j_user, config.neo4j_password)
        neo4j_driver = GraphDatabase.driver(
            config.neo4j_uri,
            auth=neo4j_auth,
            max_connection_lifetime=config.neo4j_max_connection_lifetime,
        )
    try:
        if service == "iam":
            service_func(
                Session(neo4j_driver),
                resource,
                policyanalyzer,
                crm_v1,
                crm_v2,
                apikey,
                project_id,
                gcp_update_tag,
                common_job_parameters,
            )

        else:
            service_func(
                Session(neo4j_driver),
                resource,
                project_id,
                gcp_update_tag,
                common_job_parameters,
                regions,
            )
        _result = round(time.perf_counter() - tic, 4)
    except SyncDeadlineExceeded as e:
        # Out of time: the service stopped before its cleanup, so its graph data is partial. Report it so the
        # inventory withholds it instead of publishing it as complete.
        _status = "withheld"
        record_withheld_service(service)
        logger.warning(f"gcp project={project_id}: sync budget spent in {service} ({e}); service withheld")
    except Exception as e:
        if isinstance(e, googleapiclient.discovery.HttpError) and _is_service_not_enabled_error(e):
            # API not enabled on this (often external) project - nothing to sync. Log at info so it is not reported to
            # Sentry as an error. Covers every service routed through here (BigQuery, etc.), not just compute.
            _status = "skipped"
            logger.info(
                f"Service {service} not enabled on project {project_id}; skipping. Details: {e}",
            )
        else:
            _status = "error"
            _err = {"error_type": type(e).__name__, "error_message": str(e)}
            logger.error(
                f"error to process service {service} project={project_id} - {e}",
                exc_info=True,
                stack_info=True,
            )
    finally:
        _elapsed = _result if _result is not None else round(time.perf_counter() - tic, 4)
        _ev: Dict = {
            "event": "gcp_service_timing",
            "project_id": project_id,
            "service": service,
            "run_mode": "parallel",
            "duration_seconds": _elapsed,
            "graph_write_seconds": round(write_timer.total() - _gw0, 4),
            "status": _status,
        }
        if _err:
            _ev.update(_err)
        logger.info(json.dumps(_ev))
    return _result if _result is not None else _elapsed


def _sync_single_project(
    neo4j_session: neo4j.Session,
    resources: Resource,
    requested_syncs: List[str],
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
    config: Config,
) -> None:
    """
    Handles graph sync for a single GCP project.
    :param neo4j_session: The Neo4j session
    :param resources: namedtuple of the GCP resource objects
    :param project_id: The project ID number to sync.  See  the `projectId` field in
    https://cloud.google.com/resource-manager/reference/rest/v1/projects
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: Other parameters sent to Neo4j
    :return: Nothing
    """

    _project_tic = time.perf_counter()
    _service_timings: Dict = {}
    _failed_services: Dict = {}
    logger.info(f"gcp project={project_id}: starting full sync")
    all_regions = get_all_regions(resources.compute, project_id)
    regions = _resolve_sync_regions(all_regions, config.params.get("regions", []))

    if os.environ.get("LOCAL_RUN", "0") == "1":
        # BEGIN - Sequential Run

        for func_name in requested_syncs:
            if func_name in RESOURCE_FUNCTIONS:
                logger.info(f"Processing {func_name}")
                _svc_tic = time.perf_counter()
                _svc_gw0 = write_timer.total()
                _svc_status = "success"
                _svc_err: Dict = {}
                try:
                    if func_name == "iam":
                        RESOURCE_FUNCTIONS[func_name](
                            neo4j_session,
                            resources.iam,
                            resources.policyanalyzer,
                            resources.crm_v1,
                            resources.crm_v2,
                            resources.apikey,
                            project_id,
                            gcp_update_tag,
                            common_job_parameters,
                        )

                    else:
                        RESOURCE_FUNCTIONS[func_name](
                            neo4j_session,
                            getattr(resources, func_name),
                            project_id,
                            gcp_update_tag,
                            common_job_parameters,
                            regions,
                        )
                except SyncDeadlineExceeded as e:
                    _svc_status = "withheld"
                    record_withheld_service(func_name)
                    logger.warning(f"sync budget spent in {func_name} ({e}); service withheld")
                except Exception as e:
                    if isinstance(e, googleapiclient.discovery.HttpError) and _is_service_not_enabled_error(e):
                        # API not enabled on this project - nothing to sync. Mirror the parallel path so the
                        # serial/LOCAL_RUN path also skips quietly instead of recording an error.
                        _svc_status = "skipped"
                        logger.info(
                            f"Service {func_name} not enabled on project {project_id}; skipping. Details: {e}",
                        )
                    else:
                        _svc_status = "error"
                        _svc_err = {"error_type": type(e).__name__, "error_message": str(e)}
                        logger.warning(f"error to process service {func_name} - {e}")
                finally:
                    _svc_elapsed = round(time.perf_counter() - _svc_tic, 4)
                    _service_timings[func_name] = _svc_elapsed
                    if _svc_status == "error":
                        _failed_services[func_name] = _svc_err.get("error_type", "error")
                    _sev: Dict = {
                        "event": "gcp_service_timing",
                        "project_id": project_id,
                        "service": func_name,
                        "run_mode": "sequential",
                        "duration_seconds": _svc_elapsed,
                        "graph_write_seconds": round(write_timer.total() - _svc_gw0, 4),
                        "status": _svc_status,
                    }
                    if _svc_err:
                        _sev.update(_svc_err)
                    logger.info(json.dumps(_sev))
            else:
                logger.warning(
                    f'GCP sync function "{func_name}" was specified but does not exist. Did you misspell it?',
                )

        # END - Sequential Run

    else:
        # BEGIN - Parallel Run

        # Determine the resources available on the project.
        enabled_services = _services_enabled_on_project(resources.serviceusage, project_id)
        # Proactively skip services whose API is known-disabled (saves the wasted call). Defensive: an empty/failed
        # enabled_services set or an unmapped service is never gated - those still run and rely on the reactive catch.
        gated_out = _gated_out_services(requested_syncs, enabled_services)
        for _svc in gated_out:
            logger.info(
                f"gcp project={project_id}: skipping {_svc}; API {_GATEABLE_SERVICE_APIS[_svc]} not enabled",
            )
        parallel_requests = [r for r in requested_syncs if r in RESOURCE_FUNCTIONS and r not in gated_out]

        for request in requested_syncs:
            if request not in RESOURCE_FUNCTIONS and request != post_sync.ANALYSIS_SYNC:
                logger.warning(
                    f'GCP sync function "{request}" was specified but does not exist. Did you misspell it?',
                )

        # Nothing left to run (all requested syncs gated out / unknown) - skip the pool. ThreadPoolExecutor raises
        # ValueError when max_workers is 0, so an empty parallel_requests must never reach it.
        if parallel_requests:
            neo4j_auth = (config.neo4j_user, config.neo4j_password)
            shared_driver = GraphDatabase.driver(
                config.neo4j_uri,
                auth=neo4j_auth,
                max_connection_lifetime=config.neo4j_max_connection_lifetime,
            )
            try:
                with ThreadPoolExecutor(max_workers=min(8, len(parallel_requests))) as executor:
                    futures_map: Dict = {}
                    for request in parallel_requests:
                        try:
                            # Run in a copy of this context so the worker sees the sync deadline and the withheld
                            # services list (cartography.util); a bare submit runs with an empty context.
                            run_in_context: Callable[..., Any] = contextvars.copy_context().run
                            _f = executor.submit(
                                run_in_context,
                                concurrent_execution,
                                request,
                                RESOURCE_FUNCTIONS[request],
                                config,
                                getattr(resources, request),
                                common_job_parameters,
                                gcp_update_tag,
                                project_id,
                                resources.policyanalyzer,
                                resources.crm_v1,
                                resources.crm_v2,
                                resources.apikey,
                                resources.compute,
                                regions,
                                shared_driver,
                            )
                            futures_map[_f] = request
                        except Exception as e:
                            logger.warning(f"error to append service {request} in futures - {e}")

                    for future in as_completed(futures_map):
                        _fn = futures_map.get(future)
                        _elapsed = future.result()
                        if _fn:
                            if _elapsed is not None:
                                _service_timings[_fn] = _elapsed
                            else:
                                _failed_services[_fn] = "error"
            finally:
                shared_driver.close()
        else:
            logger.info(f"gcp project={project_id}: no enabled services to sync in parallel; skipping")

        # END - Parallel Run

    # GKE node links need both GCP instances and GKE clusters loaded; those syncs run in parallel.
    if "compute" in requested_syncs or "gke" in requested_syncs:
        try:
            compute.sync_gke_node_links(neo4j_session, common_job_parameters)
        except Exception as e:
            logger.warning(f"error to link GKE nodes for project {project_id} - {e}")
    # VM auto-install dry-run fields need the project's instances and firewalls loaded (compute sync).
    # Per-VM testIamPermissions used to run unbounded here and push the worker past its 540s timeout
    # (cloudanix-web #5688). vm_precheck stops at the sync budget; VMs it did not reach keep their stored values.
    if "compute" in requested_syncs:
        _precheck_tic = time.perf_counter()
        try:
            vm_precheck.sync(neo4j_session, resources, project_id, common_job_parameters)
        except Exception as e:
            logger.warning(f"error to set vm precheck fields for project {project_id} - {e}")
        logger.info(
            json.dumps({
                "event": "gcp_post_sync_timing",
                "project_id": project_id,
                "step": "vm_precheck",
                "duration_seconds": round(time.perf_counter() - _precheck_tic, 4),
            }),
        )

    # Load balancer backend members need backend services (cloudcdn), instance groups and NEGs (loadbalancer),
    # instances (compute) and functions (cloudfunction) loaded; those syncs run in parallel.
    if "cloudcdn" in requested_syncs or "loadbalancer" in requested_syncs:
        try:
            loadbalancer.sync_external_backend_members(
                neo4j_session, resources.compute, project_id, common_job_parameters,
            )
        except Exception as e:
            logger.warning(f"error to resolve load balancer backend members for project {project_id} - {e}")
    elif "cloudfunction" in requested_syncs:
        # cloudanix-web syncs functions in a different subrun from the load balancers. Re-link serverless NEGs to the
        # functions this subrun loaded (graph only); the member resolution above and its API calls stay with the load
        # balancer subrun.
        try:
            loadbalancer.link_backend_services_to_negs(neo4j_session, project_id, common_job_parameters["UPDATE_TAG"])
        except Exception as e:
            logger.warning(f"error to link serverless NEGs to functions for project {project_id} - {e}")

    _withheld = withheld_services()
    # dict.fromkeys dedupes in order: sync_labels registers a label per call, and BigQuery calls it once per dataset
    # (1,500 GCPBigqueryTable entries on emeritus-data-science, each a full cleanup job run).
    for service_name in dict.fromkeys(common_job_parameters["service_labels"]):
        common_job_parameters["service_label"] = service_name

        label.cleanup_labels(neo4j_session, common_job_parameters, service_name)

        del common_job_parameters["service_label"]

    logger.info(
        json.dumps({
            "event": "gcp_project_timing_summary",
            "project_id": project_id,
            "total_duration_seconds": round(time.perf_counter() - _project_tic, 4),
            "service_timings": _service_timings,
            "slowest_service": max(_service_timings, key=_service_timings.get) if _service_timings else None,
            "failed_services": _failed_services,
            "withheld_services": _withheld,
        }),
    )


# Map a sync func name (key in RESOURCE_FUNCTIONS) to the single ServiceUsage API it needs, so we can proactively
# skip a service whose API is known-disabled instead of making a call we know will 403/400. Derived from the
# build_gcp_client(...) call each _get_<svc>_resource uses: build's first arg + ".googleapis.com" is
# the ServiceUsage config.name.
#
# Deliberately EXCLUDED (left to always run + the reactive _is_service_not_enabled_error catch):
#   - "admin" (workspace): Admin SDK is org/directory-scoped, not a per-project ServiceUsage API.
#   - "iam": needs several APIs (iam + cloudresourcemanager + policyanalyzer + apikeys); a single-key gate could
#     wrongly skip it. It is core and almost always enabled.
_GATEABLE_SERVICE_APIS: Dict[str, str] = {
    "compute": "compute.googleapis.com",
    "cloudcdn": "compute.googleapis.com",
    "loadbalancer": "compute.googleapis.com",
    "storage": "storage.googleapis.com",
    "gke": "container.googleapis.com",
    "dns": "dns.googleapis.com",
    "sql": "sqladmin.googleapis.com",
    "bigtable": "bigtableadmin.googleapis.com",
    "firestore": "firestore.googleapis.com",
    "cloudkms": "cloudkms.googleapis.com",
    "cloudrun": "run.googleapis.com",
    "apigateway": "apigateway.googleapis.com",
    "cloudfunction": "cloudfunctions.googleapis.com",
    "pubsub": "pubsub.googleapis.com",
    "cloud_logging": "logging.googleapis.com",
    "cloudmonitoring": "monitoring.googleapis.com",
    "dataproc": "dataproc.googleapis.com",
    "bigquery": "bigquery.googleapis.com",
    "spanner": "spanner.googleapis.com",
    "dataflow": "dataflow.googleapis.com",
    "pubsublite": "pubsublite.googleapis.com",
    "cloudtasks": "cloudtasks.googleapis.com",
    "artifacts": "artifactregistry.googleapis.com",
    "vertexai": "aiplatform.googleapis.com",
}


def _gated_out_services(requested_syncs: List[str], enabled_services: Set[str]) -> Set[str]:
    """
    Return the subset of requested sync func names to proactively skip because their API is known-disabled.

    Defensive by construction - skips a service ONLY when ALL hold:
      - `enabled_services` is non-empty. An empty set means the ServiceUsage lookup returned nothing or failed
        (it swallows HttpError and returns set()); treating that as "skip everything" would silently drop an entire
        project, so an empty set disables the gate entirely.
      - the func is in `_GATEABLE_SERVICE_APIS`. Unmapped funcs (iam, workspace) are never gated.
      - its mapped API is absent from `enabled_services`.

    Anything not skipped here still runs and is protected by the reactive `_is_service_not_enabled_error` catch, so a
    stale/wrong entry can at worst cost one extra API call - it cannot silently hide a service that is actually enabled
    unless that entry is wrong AND the API is enabled, which the canonical names avoid.
    """
    if not enabled_services:
        return set()
    return {
        r for r in requested_syncs
        if (api := _GATEABLE_SERVICE_APIS.get(r)) is not None and api not in enabled_services
    }


def get_all_regions(compute: Resource, project_id: str):
    regions = []

    try:
        req = compute.regions().list(project=project_id)
        while req is not None:
            res = req.execute()
            for rg in res.get("items", []):
                regions.append(rg["name"])

            req = compute.regions().list_next(previous_request=req, previous_response=res)
    except googleapiclient.discovery.HttpError as http_error:
        # A missing API/permission is a project configuration issue and is safely downgraded. Transient 403s like
        # quota/rate-limit responses are not permission denials and must keep surfacing so the sync does not silently
        # skip an entire project's regions.
        try:
            err = json.loads(http_error.content.decode("utf-8")).get("error", {})
        except (AttributeError, UnicodeDecodeError, ValueError, TypeError):
            err = {}

        if _is_service_not_enabled_error(http_error) or is_permission_error(http_error, err):
            logger.info(
                f"Could not list regions on project {project_id}; skipping region lookup. Details: {http_error}",
            )
            return regions

        raise

    return regions


def _resolve_sync_regions(all_regions: List[str], input_regions: List[str]) -> List[str]:
    """
    Regions to sync: the provided ones that exist, else all. When the region lookup came back empty (denied or
    disabled) the provided regions are kept as-is, since empty means "could not determine", not "no regions".
    """
    if not input_regions:
        return all_regions
    if not all_regions:
        return list(input_regions)
    return [region for region in input_regions if region in all_regions]


def _sync_multiple_projects(
    neo4j_session: neo4j.Session,
    resources: Resource,
    requested_syncs: List[str],
    projects: List[Dict],
    gcp_update_tag: int,
    common_job_parameters: Dict,
    config: Config,
) -> None:
    """
    Handles graph sync for multiple GCP projects.
    :param neo4j_session: The Neo4j session
    :param resources: namedtuple of the GCP resource objects
    :param: projects: A list of projects. At minimum, this list should contain a list of dicts with the key "projectId"
    defined; so it would look like this: [{"projectId": "my-project-id-12345"}].
    This is the returned data from `crm.get_gcp_projects()`.
    See https://cloud.google.com/resource-manager/reference/rest/v1/projects.
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: Other parameters sent to Neo4j
    :return: Nothing
    """
    logger.info("Syncing %d GCP projects.", len(projects))
    crm.sync_gcp_projects(neo4j_session, projects, gcp_update_tag, common_job_parameters, resources.crm_v2)

    for project in projects:
        if common_job_parameters["GCP_PROJECT_ID"] != project["projectId"]:
            continue

        logger.info("Syncing GCP project %s.", common_job_parameters["GCP_PROJECT_ID"])
        _sync_single_project(
            neo4j_session,
            resources,
            requested_syncs,
            common_job_parameters["GCP_PROJECT_ID"],
            gcp_update_tag,
            common_job_parameters,
            config,
        )
        if config.refresh_entitlements:
            run_cleanup_job("gcp_unused_cleanup.json", neo4j_session, common_job_parameters)
        # Analysis jobs run once, in start_gcp_ingestion, for this same project.
    del common_job_parameters["GCP_PROJECT_ID"]


def _run_analysis_only(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    The analysis subrun: read the organization the resource subruns wrote and run the post-sync phases. No API call,
    CRM sync or cleanup: those carry this subrun's newer update tag, so a failed (empty) project or folder list would
    delete what the resource subruns wrote, and get_all_regions can raise before the analysis.
    """
    organization_id = crm.read_project_organization_id(
        neo4j_session, common_job_parameters["WORKSPACE_ID"], common_job_parameters["GCP_PROJECT_ID"],
    )
    if not organization_id:
        logger.warning(
            "GCP project %s has no organization in the graph yet; skipping the analysis.",
            common_job_parameters["GCP_PROJECT_ID"],
        )
        return
    common_job_parameters["GCP_ORGANIZATION_ID"] = organization_id
    post_sync.run(
        GCP_PHASES, exposure_layers.run, neo4j_session, common_job_parameters, [post_sync.ANALYSIS_SYNC],
        RESOURCE_FUNCTIONS.keys(),
    )


@timeit
def start_gcp_ingestion(neo4j_session: neo4j.Session, config: Config) -> Optional[Dict]:
    """
    Starts the GCP ingestion process by initializing Google Application Default Credentials, creating the necessary
    resource objects, listing all GCP organizations and projects available to the GCP identity, and supplying that
    context to all intel modules.
    :param neo4j_session: The Neo4j session
    :param config: A `cartography.config` object
    :return: Nothing
    """
    common_job_parameters: Dict = {
        "UPDATE_TAG": config.update_tag,
        "WORKSPACE_ID": config.params["workspace"]["id_string"],
        "GCP_PROJECT_ID": config.params["workspace"]["account_id"],
        "GOOGLE_WORKSPACE_USER_EMAIL": config.credentials.get("google_workspace_user_email", ""),
        "EXTERNAL_IDP": config.params.get("externalIdp", None),
        "GROUPS": config.params.get("groups", []),
        "service_labels": [],
        "pagination": {},
    }

    try:
        # Explicitly use Application Default Credentials.
        # See https://oauth2client.readthedocs.io/en/latest/source/
        #             oauth2client.client.html#oauth2client.client.OAuth2Credentials
        # credentials = GoogleCredentials.get_application_default()

        auth_helper = AuthHelper()
        credentials = auth_helper.get_credentials(config.credentials["token_uri"], config.credentials["account_email"])
        # credentials = GoogleCredentials.get_application_default()

    except ApplicationDefaultCredentialsError as e:
        logger.debug("Error occurred calling GoogleCredentials.get_application_default().", exc_info=True)
        logger.error(
            (
                "Unable to initialize Google Compute Platform creds. If you don't have GCP data or don't want to load "
                "GCP data then you can ignore this message. Otherwise, the error code is: %s "
                "Make sure your GCP credentials are configured correctly, your credentials file (if any) is valid, and "
                "that the identity you are authenticating to has the securityReviewer role attached."
            ),
            e,
        )
        return None

    requested_syncs: List[str] = list(RESOURCE_FUNCTIONS.keys())
    if config.gcp_requested_syncs:
        gcp_requested_syncs_string = ""
        for service in config.gcp_requested_syncs:
            gcp_requested_syncs_string += f"{service.get('name', ' ')},"
            if service.get("pagination", None):
                pagination = service.get("pagination", {})
                pagination["hasNextPage"] = False
                common_job_parameters["pagination"][service.get("name", None)] = pagination
        requested_syncs = parse_and_validate_gcp_requested_syncs(gcp_requested_syncs_string[:-1])

    if post_sync.analysis_only(requested_syncs):
        _run_analysis_only(neo4j_session, common_job_parameters)
        del common_job_parameters["service_labels"]
        return common_job_parameters

    resources = _initialize_resources(credentials, config)

    # If we don't have perms to pull Orgs or Folders from GCP, we will skip safely
    crm.sync_gcp_organizations(neo4j_session, resources.crm_v1, config.update_tag, common_job_parameters)
    crm.sync_gcp_folders(neo4j_session, resources.crm_v2, config.update_tag, common_job_parameters)

    projects = crm.get_gcp_projects(resources.crm_v1)

    _sync_multiple_projects(
        neo4j_session,
        resources,
        requested_syncs,
        projects,
        config.update_tag,
        common_job_parameters,
        config,
    )

    common_job_parameters["GCP_PROJECT_ID"] = config.params["workspace"]["account_id"]

    post_sync.run(
        GCP_PHASES, exposure_layers.run, neo4j_session, common_job_parameters, requested_syncs,
        RESOURCE_FUNCTIONS.keys(),
    )

    del common_job_parameters["service_labels"]
    return common_job_parameters
