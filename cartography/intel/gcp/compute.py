# Google Compute Engine API-centric functions
# https://cloud.google.com/compute/docs/concepts
import ipaddress
import json
import logging
import re
import time
from collections import namedtuple
from ipaddress import AddressValueError
from ipaddress import NetmaskValueError
from string import Template
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Set
from typing import Tuple

import neo4j
from botocore.exceptions import ClientError
from cloudconsolelink.clouds.gcp import GCPLinker
from googleapiclient.discovery import HttpError
from googleapiclient.discovery import Resource

from . import iam
from . import images
from . import instance_groups
from . import label
from cartography.client.core.tx import load_graph_data
from cartography.client.core.tx import run_write_query
from cartography.data.operating_systems import OPERATING_SYSTEMS
from cartography.intel.gcp.util.errors import is_permission_error
from cartography.intel.gcp.util.principals import ORG_PRINCIPAL_MATCH
from cartography.util import batch
from cartography.util import run_cleanup_job
from cartography.util import timeit

logger = logging.getLogger(__name__)
gcp_console_link = GCPLinker()
InstanceUriPrefix = namedtuple("InstanceUriPrefix", "zone_name project_id")


def _gcp_disk_id(project_id: str, zone: str, name: str) -> str:
    """The GCPComputeDisk node id: the disk's partial URI, the same key the audit scanner reports."""
    return f"projects/{project_id}/zones/{zone}/disks/{name}"


def _build_instance_disk_rows(instances_list: List[Dict], project_id: str) -> List[Dict]:
    """
    One row per zonal disk of project_id attached to an instance. instances.list names the disk in `source`
    (initializeParams is input-only). Regional and scratch disks have no GCPComputeDisk from the disk sync,
    so they get no row.
    """
    rows = []
    for instance in instances_list:
        for disk in instance.get("disks", []):
            parts = _parse_compute_full_uri_to_partial_uri(disk.get("source") or "").split("/")
            if len(parts) == 6 and parts[:3] == ["projects", project_id, "zones"] and parts[4] == "disks":
                rows.append({
                    "id": _gcp_disk_id(project_id, parts[3], parts[5]),
                    "instance_id": instance["partial_uri"],
                })
    return rows


@timeit
def get_compute_disks(compute: Resource, project_id: str, zones: list, common_job_parameters) -> List[Dict]:
    if not zones:
        return []
    disks = []
    try:
        for zone in zones:
            req = compute.disks().list(project=project_id, zone=zone["name"])
            while req is not None:
                res = req.execute()
                if res.get("items"):
                    for disk in res["items"]:
                        disk["consolelink"] = gcp_console_link.get_console_link(
                            project_id=project_id,
                            zone=zone["name"],
                            disk_name=disk["name"],
                            resource_name="compute_instance_disk",
                        )
                        disk["project_id"] = project_id
                        disk["id"] = _gcp_disk_id(project_id, zone["name"], disk["name"])
                        x = zone["name"].split("-")
                        disk["region"] = f"{x[0]}-{x[1]}"

                        os_feature_types = [feature["type"] for feature in disk.get("guestOsFeatures", [])]
                        disk["osFeatures"] = "WINDOWS" if "WINDOWS" in os_feature_types else "LINUX"
                        disk["image_partial_uri"] = images._image_partial_uri(disk.get("sourceImage"), project_id)

                        disks.append(disk)
                req = compute.disks().list_next(previous_request=req, previous_response=res)

        return disks
    except HttpError as e:
        err = json.loads(e.content.decode("utf-8"))["error"]
        if is_permission_error(e, err):
            logger.warning(
                ("Could not retrieve compute disks on project %s due to permissions issues. Code: %s, Message: %s"),
                project_id,
                err["code"],
                err["message"],
            )
            return []
        else:
            raise


@timeit
def load_compute_disks(session: neo4j.Session, data_list: List[Dict], project_id: str, update_tag: int) -> None:
    session.execute_write(load_compute_disks_tx, data_list, project_id, update_tag)


@timeit
def load_compute_disks_tx(
    tx: neo4j.Transaction,
    data: List[Dict],
    project_id: str,
    gcp_update_tag: int,
) -> None:
    query = """
    UNWIND $Records as record
    MERGE (disk:GCPComputeDisk{id:record.id})
    ON CREATE SET
        disk.firstseen = timestamp()
    SET
        disk.lastupdated = $gcp_update_tag,
        disk.region = record.region,
        disk.name = record.name,
        disk.creation_timestamp = record.creationTimestamp,
        disk.description = record.description,
        disk.zone = record.zone,
        disk.status = record.status,
        disk.source_snapshot = record.sourceSnapshot,
        disk.source_snapshot_id = record.sourceSnapshotId,
        disk.source_storage_object = record.sourceStorageObject,
        disk.options = record.options,
        disk.self_link = record.selfLink,
        disk.source_image = record.sourceImage,
        disk.architecture = record.architecture,
        disk.os_features = record.osFeatures,
        disk.last_attach_timestamp = record.lastAttachTimestamp,
        disk.last_detach_timestamp = record.lastDetachTimestamp,
        disk.physical_block_size_bytes = record.physicalBlockSizeBytes,
        disk.source_disk = record.sourceDisk,
        disk.source_disk_id = record.sourceDiskId,
        disk.consolelink = record.consolelink,
        disk.source_image_id = record.sourceImageId,
        disk.image_partial_uri = record.image_partial_uri
    WITH disk
    MATCH (owner:GCPProject{id: $ProjectId})
    MERGE (owner)-[r:RESOURCE]->(disk)
    ON CREATE SET
        r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    tx.run(
        query,
        Records=data,
        ProjectId=project_id,
        gcp_update_tag=gcp_update_tag,
    )


@timeit
def cleanup_compute_disks(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job("gcp_compute_disks_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def sync_compute_disks(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    zones: Optional[List[Dict]],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    disks = get_compute_disks(compute, project_id, zones, common_job_parameters)

    load_compute_disks(neo4j_session, disks, project_id, gcp_update_tag)
    cleanup_compute_disks(neo4j_session, common_job_parameters)
    label.sync_labels(
        neo4j_session, disks, gcp_update_tag, common_job_parameters, 'compute disks', 'GCPComputeDisk',
    )


@timeit
def get_https_proxies(compute: Resource, project_id: str, common_job_parameters) -> List[Dict]:
    https_proxies = []
    try:
        req = compute.targetHttpsProxies().list(project=project_id)
        while req is not None:
            res = req.execute()
            if "items" in res:
                https_proxies.extend(res["items"])
            req = compute.targetHttpsProxies().list_next(previous_request=req, previous_response=res)

        return https_proxies

    except HttpError as e:
        err = json.loads(e.content.decode("utf-8"))["error"]
        if is_permission_error(e, err):
            logger.warning(
                ("Could not retrieve https proxies on project %s due to permissions issues. Code: %s, Message: %s"),
                project_id,
                err["code"],
                err["message"],
            )
            return []
        else:
            raise


@timeit
def transform_https_proxies(proxies: List, project_id: str) -> List[Resource]:
    list_proxies = []
    for proxy in proxies:
        proxy["consolelink"] = gcp_console_link.get_console_link(
            project_id=project_id,
            resource_name="target_https_proxy",
            instance_name=proxy["name"],
        )
        proxy["id"] = f"projects/{project_id}/global/targetHttpsProxies/{proxy['name']}"
        proxy["type"] = "https"
        list_proxies.append(proxy)

    return list_proxies


@timeit
def get_ssl_proxies(compute: Resource, project_id: str, common_job_parameters) -> List[Dict]:
    ssl_proxies = []
    try:
        req = compute.targetSslProxies().list(project=project_id)
        while req is not None:
            res = req.execute()
            if "items" in res:
                ssl_proxies.extend(res["items"])
            req = compute.targetSslProxies().list_next(previous_request=req, previous_response=res)

        return ssl_proxies

    except HttpError as e:
        err = json.loads(e.content.decode("utf-8"))["error"]
        if is_permission_error(e, err):
            logger.warning(
                ("Could not retrieve ssl proxies on project %s due to permissions issues. Code: %s, Message: %s"),
                project_id,
                err["code"],
                err["message"],
            )
            return []
        else:
            raise


@timeit
def transform_ssl_proxies(proxies: List, project_id: str) -> List[Resource]:
    list_proxies = []
    for proxy in proxies:
        proxy["consolelink"] = gcp_console_link.get_console_link(
            project_id=project_id,
            resource_name="target_ssl_proxy",
            instance_name=proxy["name"],
        )
        proxy["id"] = f"projects/{project_id}/global/targetSslProxies/{proxy['name']}"
        proxy["type"] = "ssl"
        list_proxies.append(proxy)

    return list_proxies


@timeit
def load_proxies(session: neo4j.Session, proxies: List[Dict], project_id: str, update_tag: int) -> None:
    session.execute_write(load_proxies_tx, proxies, project_id, update_tag)


@timeit
def load_proxies_tx(
    tx: neo4j.Transaction,
    proxies: List[Dict],
    project_id: str,
    gcp_update_tag: int,
) -> None:
    query = """
    UNWIND $Proxies as p
    MERGE (proxy:GCPProxy{id:p.id})
    ON CREATE SET
        proxy.firstseen = timestamp()
    SET
        proxy.lastupdated = $gcp_update_tag,
        proxy.uniqueId = p.id,
        proxy.consolelink = p.consolelink,
        proxy.type = p.type,
        proxy.name = p.name,
        proxy.certificateMap = p.certificateMap,
        proxy.sslPolicy = p.sslPolicy
    WITH proxy
    MATCH (owner:GCPProject{id: $ProjectId})
    MERGE (owner)-[r:RESOURCE]->(proxy)
    ON CREATE SET
        r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """

    tx.run(
        query,
        Proxies=proxies,
        ProjectId=project_id,
        gcp_update_tag=gcp_update_tag,
    )


@timeit
def attach_compute_disks_to_instances(
    session: neo4j.Session,
    disk_rows: List[Dict],
    update_tag: int,
    project_id: str,
) -> None:
    """
    Attach disks to their instances in one batched write. Each row needs 'id' (the disk
    id) and 'instance_id'; only instances of project_id (the syncing project) are linked.
    """
    query = """
    UNWIND $DictList as record
    MERGE (disk:GCPComputeDisk{id:record.id})
    ON CREATE SET
        disk.firstseen = timestamp()
    SET
        disk.lastupdated = $gcp_update_tag
    WITH disk, record
    MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(i:GCPInstance{id: record.instance_id})
    MERGE (i)-[r:USES]->(disk)
    ON CREATE SET
        r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(session, query, disk_rows, gcp_update_tag=update_tag, ProjectId=project_id)


def _get_error_reason(http_error: HttpError) -> str:
    """
    Helper function to get an error reason out of the googleapiclient's HttpError object
    The body shape follows googleapiclient.http.HttpError.
    Additionally, see https://github.com/googleapis/google-api-python-client/issues/662.
    :param http_error: The googleapi HttpError object
    :return: The error reason as a string
    """
    try:
        data = json.loads(http_error.content.decode("utf-8"))
        if isinstance(data, dict):
            reason = data["error"]["errors"][0]["reason"]
        else:
            reason = data[0]["error"]["errors"]["reason"]
    except (UnicodeDecodeError, ValueError, KeyError):
        logger.warning(f"HttpError: {data}")
        return ""
    return reason


@timeit
def get_zones_in_project(project_id: str, compute: Resource, max_results: Optional[int] = None) -> Optional[List[Dict]]:
    """
    Return the zones where the Compute Engine API is enabled for the given project_id.
    See https://cloud.google.com/compute/docs/reference/rest/v1/zones and
    https://cloud.google.com/compute/docs/reference/rest/v1/zones/list.
    If the API is not enabled or if the project returns a 404-not-found, return None.
    :param project_id: The project ID number to sync.  See  the `projectId` field in
    https://cloud.google.com/resource-manager/reference/rest/v1/projects
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :param max_results: Optional cap on number of results returned by this function. Default = None, which means no cap.
    :return: List of a project's zone objects if Compute API is turned on, else None.
    """
    try:
        req = compute.zones().list(project=project_id, maxResults=max_results)
        res = req.execute()
        return res["items"]
    except HttpError as e:
        reason = _get_error_reason(e)
        if reason == "accessNotConfigured":
            logger.info(
                ("Google Compute Engine API access is not configured for project %s; skipping. " "Full details: %s"),
                project_id,
                e,
            )
            return None
        elif reason == "notFound":
            logger.info(
                ("Project %s returned a 404 not found error. " "Full details: %s"),
                project_id,
                e,
            )
            return None
        elif reason == "forbidden":
            logger.info(
                (
                    "Your GCP identity does not have the compute.zones.list permission for project %s; skipping "
                    "compute sync for this project. Full details: %s"
                ),
                project_id,
                e,
            )
            return None
        else:
            raise


@timeit
def get_gcp_instances(project_id: str, zones: Optional[List[Dict]], compute: Resource) -> List[Resource]:
    """
    Return list of GCP instance response objects for a given project and list of zones
    :param project_id: The project ID
    :param zones: The list of zones to query for instances
    :param compute: The compute resource object
    :return: A list of response objects of the form {id: str, items: []} where each item in `items` is a GCP instance
    """
    if not zones:
        # If the Compute Engine API is not enabled for a project, there are no zones and therefore no instances.
        return []
    response_objects: List[Resource] = []
    for zone in zones:
        logger.info("Instance zone %s.", zone["name"])
        req = compute.instances().list(project=project_id, zone=zone["name"])
        res = req.execute()
        response_objects.extend(res.get("items", []))
    return response_objects


@timeit
def get_gcp_instance_policy_entities(item: Dict, compute: Resource) -> List[Resource]:
    """
    Return list of GCP instance policy users response objects for a given project and zones
    :param project_id: The project ID
    :param zones: The list of zones to query for instances
    :param compute: The compute resource object
    :return: A list of iam_policy users
    """
    try:
        project_id = item["project_id"]
        iam_policy = (
            compute.instances()
            .getIamPolicy(
                project=project_id,
                zone=item["zone_name"],
                resource=item.get("id"),
            )
            .execute()
        )
        bindings = iam_policy.get("bindings", [])
        entity_list, public_access = iam.transform_bindings(bindings, project_id)
        return entity_list, public_access
    except HttpError as e:
        err = json.loads(e.content.decode("utf-8"))["error"]
        if is_permission_error(e, err):
            logger.warning(
                (
                    "Could not GCP instance policy on project %s due to permissions issues.\
                         Code: %s, Message: %s"
                ),
                project_id,
                err["code"],
                err["message"],
            )
            return [], False

        elif err.get("status", "") == "NOT_FOUND" or err.get("code", "") == 404:
            logger.warning(
                (
                    "Could not retrieve GCP instance policy for Project %s \
                         Code: %s, Message: %s"
                ),
                project_id,
                err["code"],
                err["message"],
            )
            return [], False
        else:
            raise


@timeit
def get_gcp_subnets(projectid: str, region: str, compute: Resource) -> Resource:
    """
    Return list of all subnets in the given projectid and region
    :param projectid: THe projectid
    :param region: The region to pull subnets from
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: Response object containing data on all GCP subnets for a given project
    """
    req = compute.subnetworks().list(project=projectid, region=region)
    return req.execute()


@timeit
def get_gcp_vpcs(projectid: str, compute: Resource) -> Resource:
    """
    Get VPC data for given project
    :param projectid: The project ID
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: VPC response object
    """
    req = compute.networks().list(project=projectid)
    return req.execute()


@timeit
def get_gcp_regional_forwarding_rules(project_id: str, region: str, compute: Resource) -> Resource:
    """
    Return list of all regional forwarding rules in the given project_id and region
    :param project_id: The project ID
    :param region: The region to pull forwarding rules from
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: Response object containing data on all GCP forwarding rules for a given project
    """
    req = compute.forwardingRules().list(project=project_id, region=region)
    return req.execute()


@timeit
def get_gcp_global_forwarding_rules(project_id: str, compute: Resource) -> Resource:
    """
    Return list of all global forwarding rules in the given project_id and region
    :param project_id: The project ID
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: Response object containing data on all GCP forwarding rules for a given project
    """
    req = compute.globalForwardingRules().list(project=project_id)
    return req.execute()


@timeit
def get_gcp_firewall_ingress_rules(project_id: str, compute: Resource) -> Resource:
    """
    Get ingress Firewall data for a given project
    :param project_id: The project ID to get firewalls for
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: Firewall response object
    """
    req = compute.firewalls().list(project=project_id, filter='(direction="INGRESS")')
    return req.execute()


_OS_LOGIN_KEY = "enable-oslogin"


def _metadata_items(metadata: Optional[Dict]) -> Dict[str, str]:
    """GCE metadata {"items": [{"key", "value"}]} as {key: value}."""
    return {item["key"]: item.get("value") for item in (metadata or {}).get("items", []) if item.get("key")}


def get_gcp_project_metadata(compute: Resource, project_id: str) -> Optional[Dict[str, str]]:
    """
    Project-wide instance metadata (commonInstanceMetadata) as {key: value}; None when it cannot be read.
    https://cloud.google.com/compute/docs/reference/rest/v1/projects/get
    """
    try:
        project = compute.projects().get(project=project_id).execute()
    except HttpError as e:
        logger.warning(f"Could not get project metadata of {project_id}; os_login_enabled is unknown - {e}")
        return None
    return _metadata_items(project.get("commonInstanceMetadata"))


def os_login_enabled(instance_metadata: Dict[str, str], project_metadata: Optional[Dict[str, str]]) -> Optional[bool]:
    """
    Effective OS Login setting (auto-install dry-run platform.access / os_login): the instance's
    enable-oslogin overrides the project's; absent on both means off. None when the instance does not
    set it and the project metadata could not be read.
    ponytail: the org policy constraints/compute.requireOsLogin, which forces OS Login on, is not read.
    """
    value = instance_metadata.get(_OS_LOGIN_KEY)
    if value is None:
        if project_metadata is None:
            return None
        value = project_metadata.get(_OS_LOGIN_KEY)
    return str(value or "").strip().lower() == "true"


# Names GCP uses that are not a substring of an OPERATING_SYSTEMS token.
# "redhat" does not occur in "rhel"; "suse" does not occur in "sles".
# "cos" is Container-Optimized OS. It is matched on a token boundary so "coreos" stays coreos.
# VM Manager's longName is "Container-Optimized OS from Google", which has no "cos" token.
_OS_NAME_ALIASES = (
    ("red hat", "redhat"),
    ("rhel", "redhat"),
    ("sles", "suse"),
    ("container-optimized", "cos"),
    ("cos", "cos"),
)


def _match_operating_system(text: str) -> Optional[str]:
    """First known distro in an image or license name. Same rules as the EC2 AMI match."""
    if not text:
        return None
    lowered = text.lower()
    for op_system in OPERATING_SYSTEMS:
        # "arch" is a substring of "aarch64".
        if op_system == "arch" and "aarch64" in lowered:
            if "arch linux" not in lowered and "archlinux" not in lowered:
                continue
        if op_system in lowered:
            return op_system
    for needle, os_name in _OS_NAME_ALIASES:
        if needle == "cos":
            if re.search(r"(^|[^a-z])cos([^a-z]|$)", lowered):
                return os_name
            continue
        if needle in lowered:
            return os_name
    return None


def _plausible_version(token: str) -> bool:
    parts = token.split(".")
    # Longer tokens are image dates (20240101) or build stamps, not a release.
    return len(parts) <= 3 and all(part.isdigit() and len(part) <= 5 for part in parts)


def _extract_os_version(vm_os: Optional[str], text: str) -> Optional[str]:
    """
    Numeric release from a GCP image or license name.

    Public images encode Ubuntu as 2204 rather than 22.04, and append a vYYYYMMDD stamp
    that must not win over the release.
    """
    lowered = text.lower()
    if vm_os == "ubuntu":
        match = re.search(r"(?<!\d)((?:1[4-9]|2\d)\.\d{2})(?!\d)", lowered)
        if match:
            return match.group(1)
        # ubuntu-2204-lts / ubuntu-2404-noble. Minor is .04 or .10, so v20240101 does not match.
        match = re.search(r"(?<!\d)((?:1[4-9]|2\d))(04|10)(?!\d)", lowered)
        return f"{match.group(1)}.{match.group(2)}" if match else None
    if vm_os == "windows":
        match = re.search(r"server[-_ ](20\d{2})\b", lowered) or re.search(
            r"windows[-_ ](20\d{2}|\d{2})\b", lowered,
        )
        return match.group(1) if match else None
    if vm_os == "debian":
        match = re.search(r"debian[-_ ](\d+(?:\.\d+)*)\b", lowered)
        if match and _plausible_version(match.group(1)):
            return match.group(1)
    for match in re.finditer(r"(?<!\d)(\d+(?:\.\d+)+)(?!\d)", lowered):
        token = match.group(1)
        if _plausible_version(token):
            return token
    # A digit run glued to a letter is an arch or build tag (the 64 in cos-arm64-109), not a release.
    match = re.search(r"(?<![a-z\d])(\d{1,4})(?!\d)", lowered)
    return match.group(1) if match else None


def _numeric_os_version(vm_os: Optional[str], *texts: str) -> str:
    """Version made of digits and dots only: 22.04, 12, 2022, 9. Unknown when the OS itself is unknown."""
    if not vm_os or vm_os == "Unknown":
        return "Unknown"
    for text in texts:
        if not text:
            continue
        stripped = str(text).strip()
        if re.fullmatch(r"\d+(?:\.\d+)*", stripped):
            return stripped
        found = _extract_os_version(vm_os, stripped)
        if found:
            return found
    return "Unknown"


def _boot_os_names(disk: Optional[Dict]) -> List[str]:
    """
    Image and license names on the boot disk.

    instances.list does not return initializeParams (it is input-only), so a running VM's
    OS is on the disk licenses: .../licenses/ubuntu-2204-lts. The source image is used when
    a create response still carries it.
    """
    if not disk:
        return []
    names: List[str] = []
    source_image = ((disk.get("initializeParams") or {}).get("sourceImage") or "").rstrip("/")
    if source_image:
        names.append(source_image.rsplit("/", 1)[-1])
    for lic in disk.get("licenses") or []:
        name = str(lic).rstrip("/").rsplit("/", 1)[-1]
        if name and name not in names:
            names.append(name)
    return names


def _derive_vm_os(disk: Optional[Dict]) -> Tuple[str, str, str]:
    """
    VmOs, VmOsVersion, and Platform, shaped like the EC2 instance fields.

    Platform is Linux or Windows from the boot disk's WINDOWS guest OS feature.
    """
    names = _boot_os_names(disk)
    windows = any(
        feature.get("type") == "WINDOWS" for feature in (disk or {}).get("guestOsFeatures") or []
    )
    vm_os = None
    for name in names:
        vm_os = _match_operating_system(name)
        if vm_os:
            break
    if not vm_os and windows:
        vm_os = "windows"
    vm_os = vm_os or "Unknown"
    if windows or vm_os == "windows":
        platform = "Windows"
    elif disk:
        platform = "Linux"
    else:
        platform = "Unknown"
    return vm_os, _numeric_os_version(vm_os, *names), platform


def _instance_architecture(disk: Optional[Dict], cpu_platform: Optional[str]) -> Optional[str]:
    """
    x86_64 or arm64, like EC2 Architecture.

    The attached disk reports X86_64 / ARM64 when the API includes it. Otherwise the
    instance cpuPlatform (Intel/AMD vs Ampere/Axion) decides. None when neither is present.
    """
    raw = ((disk or {}).get("architecture") or "").lower()
    if raw in ("x86_64", "amd64", "x86"):
        return "x86_64"
    if raw in ("arm64", "aarch64"):
        return "arm64"
    lowered = (cpu_platform or "").lower()
    if "ampere" in lowered or "axion" in lowered or "arm" in lowered:
        return "arm64"
    if "intel" in lowered or "amd" in lowered:
        return "x86_64"
    return None


@timeit
def transform_gcp_instances(
    response_objects: List[Dict], compute: Resource, project_metadata: Optional[Dict[str, str]] = None,
) -> List[Dict]:
    """
    Process the GCP instance response objects and return a flattened list of GCP instances with all the necessary fields
    we need to load it into Neo4j
    :param response_objects: The return data from get_gcp_instance_responses()
    :param project_metadata: get_gcp_project_metadata() of the instances' project; None when unknown
    :return: A list of GCP instances
    """
    instance_list = []
    for res in response_objects:
        # prefix is of the form-
        # https://www.googleapis.com/compute/v1/projects/<project_id>/zones/<zone_name>/<resource_name>
        prefix = res["zone"]

        prefix_fields = _parse_instance_uri_prefix(prefix)

        res["instance_id"] = res["id"]
        res["id"] = f"projects/{prefix_fields.project_id}/zones/{prefix_fields.zone_name}/instances/{res['name']}"
        res["partial_uri"] = res["id"]

        res["project_id"] = prefix_fields.project_id
        res["zone_name"] = prefix_fields.zone_name
        res["accessConfig"] = res.get("accessConfig", None)
        res["public_access"] = res.get("public_access", [])
        res["consolelink"] = gcp_console_link.get_console_link(
            resource_name="compute_instance",
            instance_name=res["name"],
            project_id=res["project_id"],
            zone=res["zone_name"],
        )
        x = res["zone_name"].split("-")
        res["region"] = f"{x[0]}-{x[1]}"

        # Extract GKE metadata labels if this instance is a Kubernetes node.
        # GKE attaches goog-k8s-cluster-name / goog-k8s-node-pool-name to every node VM;
        # the goog-gke-* keys are kept as a fallback for anything already relying on them.
        labels = res.get("labels", {})
        res["gke_cluster_name"] = labels.get("goog-k8s-cluster-name") or labels.get("goog-gke-cluster-name")
        res["gke_node_pool_name"] = labels.get("goog-k8s-node-pool-name") or labels.get("goog-gke-nodepool")

        scheduling = res.get("scheduling", {})
        res["is_spot_instance"] = scheduling.get("provisioningModel") == "SPOT" or scheduling.get("preemptible") is True

        res["os_login_enabled"] = os_login_enabled(_metadata_items(res.get("metadata")), project_metadata)
        boot = next((disk for disk in res.get("disks", []) if disk.get("boot")), None)
        if boot:
            res["diskName"] = (boot.get("initializeParams") or {}).get("diskName")
            os_feature_types = [feature["type"] for feature in boot.get("guestOsFeatures", [])]
            res["osFeatures"] = "WINDOWS" if "WINDOWS" in os_feature_types else "LINUX"
        # Same fields EC2 stores: Platform, Architecture, VmOs, VmOsVersion.
        # instances.list omits initializeParams, so the OS comes from the boot-disk license.
        vm_os, vm_os_version, platform = _derive_vm_os(boot)
        res["vmOs"] = vm_os
        res["vmOsVersion"] = vm_os_version
        res["platform"] = platform
        res["architecture"] = _instance_architecture(boot, res.get("cpuPlatform"))

        for nic in res.get("networkInterfaces", []):
            res["networkIP"] = nic.get("networkIP", None)
            nic["subnet_partial_uri"] = _gcp_subnet_id(nic["subnetwork"])
            nic["vpc_partial_uri"] = _parse_compute_full_uri_to_partial_uri(nic["network"])
            # nic["network"] is a full self-link; the console wants only the network name.
            network_name = nic["network"].split("/")[-1]
            nic["consolelink"] = gcp_console_link.get_console_link(
                project_id=prefix_fields.project_id,
                network_name=network_name,
                resource_name="compute_instance_vpc_network",
            )
            for accessconfig in nic.get("accessConfigs", []):
                accessconfig["consolelink"] = gcp_console_link.get_console_link(
                    project_id=prefix_fields.project_id,
                    network_name=network_name,
                    resource_name="compute_instance_vpc_network",
                )
                if not res.get("natIP", None):
                    res["natIP"] = accessconfig.get("natIP", None)
                else:
                    break
            for ipv6AccessConfig in nic.get("ipv6AccessConfigs", []):
                if not res.get("ipv6natIP", None):
                    res["ipv6natIP"] = ipv6AccessConfig.get("natIP", None)
                else:
                    break
        for disk in res.get("disks", []):
            if disk.get("boot"):
                res["sourceImage"] = disk.get("initializeParams", {}).get("sourceImage")
                break
        res["image_partial_uri"] = images._image_partial_uri(res.get("sourceImage"), prefix_fields.project_id)
        res["source_image_consolelink"] = _image_consolelink(res.get("sourceImage"), prefix_fields.project_id)
        instance_list.append(res)
    return instance_list


def _image_consolelink(source_image: Optional[str], project_id: str) -> Optional[str]:
    """
    Console link for a boot image self-link such as
    https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm-v20240101.
    Family references (.../images/family/debian-12) name no single image, so they get no link.
    """
    parts = (source_image or "").split("/")
    if "projects" not in parts or "images" not in parts or "family" in parts:
        return None
    name_index = parts.index("images") + 1
    if name_index >= len(parts) or not parts[name_index]:
        return None
    return gcp_console_link.get_console_link(
        resource_name="compute_image",
        project_id=project_id,
        image_name=parts[name_index],
        image_project=parts[parts.index("projects") + 1],
    )


def _parse_instance_uri_prefix(prefix: str) -> InstanceUriPrefix:
    """
    Helper function to parse a GCP prefix string of the form `projects/{project}/zones/{zone}/instances`
    :param prefix: String of the form `projects/{project}/zones/{zone}/instances`
    :return: namedtuple with fields project_id and zone_name
    """
    split_list = prefix.split("/")
    return InstanceUriPrefix(
        project_id=split_list[6],
        zone_name=split_list[8],
    )


def _parse_compute_full_uri_to_partial_uri(full_uri: str, version: str = "v1") -> str:
    """
    Take a GCP Compute object's self_link of the form
    `https://www.googleapis.com/compute/{version}/projects/{project}/{location specifier}/{subtype}/{resource name}`
    and converts it to its partial URI `{project}/{location specifier}/{subtype}/{resource name}`.
    This is designed for GCP compute_objects that have compute/{version specifier}/ in their `self_link`s.
    :param network_full_uri: The full URI
    :param version: The version number; default to v1 since at the time of this writing v1 is the only Compute API.
    :return: Partial URI `{project}/{location specifier}/{subtype}/{resource name}`
    """
    items = full_uri.split(f"compute/{version}/")
    if len(items) > 1:
        return full_uri.split(f"compute/{version}/")[1]
    else:
        return full_uri


def _gcp_subnet_id(subnetwork_uri: str) -> str:
    """
    The GCPSubnet node id for a subnetwork reference, keyed exactly as the subnet loader keys it
    (transform_gcp_subnets): the partial URI `projects/{project}/regions/{region}/subnetworks/{name}`.
    The project stays the subnet's own (a Shared VPC host project), so the key is the same globally unique one the
    host project's subnet sync writes.
    :param subnetwork_uri: The subnetwork self-link or partial URI
    :return: The GCPSubnet id
    """
    return _parse_compute_full_uri_to_partial_uri(subnetwork_uri)


def _create_gcp_network_tag_id(vpc_partial_uri: str, tag: str) -> str:
    """
    Generate an ID for a GCP network tag
    :param vpc_partial_uri: The VPC that this tag applies to
    :return: An ID for the GCP network tag
    """
    return f"{vpc_partial_uri}/tags/{tag}"


@timeit
def transform_gcp_vpcs(vpc_res: Dict) -> List[Dict]:
    """
    Transform the VPC response object for Neo4j ingestion
    :param vpc_res: The return data
    :return: List of VPCs ready for ingestion to Neo4j
    """
    vpc_list = []

    # prefix has the form `projects/{project ID}/global/networks`
    prefix = vpc_res["id"]

    projectid = prefix.split("/")[1]
    for v in vpc_res.get("items", []):
        vpc = {}
        vpc["consolelink"] = gcp_console_link.get_console_link(
            resource_name="compute_instance_vpc_network",
            project_id=projectid,
            network_name=v["name"],
        )
        vpc["id"] = f"projects/{projectid}/global/networks/{v['name']}"
        vpc["partial_uri"] = vpc["id"]
        vpc["name"] = v["name"]
        vpc["self_link"] = v["selfLink"]
        vpc["project_id"] = projectid
        vpc["auto_create_subnetworks"] = v.get("autoCreateSubnetworks", None)
        vpc["description"] = v.get("description", None)
        vpc["routing_config_routing_mode"] = v.get("routingConfig", {}).get("routingMode", None)
        # Whether network firewall policies run before or after the VPC firewall rules (exposure layers).
        vpc["network_firewall_policy_enforcement_order"] = v.get("networkFirewallPolicyEnforcementOrder")

        if v.get("name") == "default" and v.get("autoCreateSubnetworks"):
            vpc["isDefault"] = True
        else:
            vpc["isDefault"] = False

        vpc_list.append(vpc)
    return vpc_list


def get_default_vpc(projectId: str, compute: Resource):
    vpc_response = get_gcp_vpcs(projectid=projectId, compute=compute)

    if not vpc_response or 'items' not in vpc_response:
        return None

    default_vpc = next(
        (
            network for network in vpc_response['items']
            if network['name'] == 'default' and
            network.get('autoCreateSubnetworks', False)
        ),
        None,
    )

    return default_vpc


@timeit
def transform_gcp_subnets(subnet_res: Dict, projectId: str, compute: Resource) -> List[Dict]:
    """
    Add additional fields to the subnet object to make it easier to process in `load_gcp_subnets()`.
    :param subnet_res: The response object returned from compute.subnetworks.list()
    :return: A transformed subnet_res
    """
    # The `id` in the response object has the form `projects/{project}/regions/{region}/subnetworks`.
    # We can include this in each subnet object in the list to form the partial_uri later on.
    prefix = subnet_res["id"]

    projectid = prefix.split("/")[1]
    subnet_list: List[Dict] = []
    for s in subnet_res.get("items", []):
        subnet = {}

        # Has the form `projects/{project}/regions/{region}/subnetworks/{subnet_name}`, as GCP and the audit
        # scanner name it. Nodes keyed by the old `.../locations/...` id are removed by the subnet cleanup.
        subnet["id"] = f"projects/{projectid}/regions/{s['region'].split('/')[-1]}/subnetworks/{s['name']}"
        subnet["partial_uri"] = subnet["id"]

        # Let's maintain an on-node reference to the VPC that this subnet belongs to.
        subnet["vpc_self_link"] = s["network"]
        subnet["vpc_partial_uri"] = _parse_compute_full_uri_to_partial_uri(s["network"])

        subnet["name"] = s["name"]
        subnet["project_id"] = projectid
        # Region looks like "https://www.googleapis.com/compute/v1/projects/{project}/regions/{region name}"
        subnet["region"] = s["region"].split("/")[-1]
        subnet["gateway_address"] = s.get("gatewayAddress", None)
        subnet["ip_cidr_range"] = s.get("ipCidrRange", None)
        subnet["self_link"] = s["selfLink"]
        subnet["consolelink"] = gcp_console_link.get_console_link(
            resource_name="compute_instance_vpc_network_subnet",
            project_id=projectid,
            region=subnet["region"],
            subnet_name=subnet["name"],
        )
        subnet["private_ip_google_access"] = s.get("privateIpGoogleAccess", None)

        default_vpc = get_default_vpc(projectId=projectId, compute=compute)
        if default_vpc and default_vpc.get("selfLink") == s.get("network") and default_vpc.get("autoCreateSubnetworks"):
            subnet["isDefault"] = True
        else:
            subnet["isDefault"] = False

        subnet_list.append(subnet)
    return subnet_list


@timeit
def transform_gcp_forwarding_rules(fwd_response: Resource) -> List[Dict]:
    """
    Add additional fields to the forwarding rule object to make it easier to process in `load_gcp_forwarding_rules()`.
    :param fwd_response: The response object returned from compute.forwardRules.list()
    :return: A transformed fwd_response
    """
    fwd_list: List[Dict] = []
    prefix = fwd_response["id"]

    project_id = prefix.split("/")[1]
    for fwd in fwd_response.get("items", []):
        forwarding_rule: Dict[str, Any] = {}

        forwarding_rule["project_id"] = project_id
        # Region looks like "https://www.googleapis.com/compute/v1/projects/{project}/regions/{region name}"
        region = fwd.get("region", None)
        forwarding_rule["region"] = region.split("/")[-1] if region else "global"

        forwarding_rule["id"] = (
            f"projects/{project_id}/locations/{forwarding_rule['region']}/forwardingRules/{fwd['name']}"
        )
        forwarding_rule["partial_uri"] = forwarding_rule["id"]

        forwarding_rule["ip_address"] = fwd.get("IPAddress", None)
        forwarding_rule["ip_protocol"] = fwd.get("IPProtocol", None)
        forwarding_rule["allow_global_access"] = fwd.get("allowGlobalAccess", None)

        forwarding_rule["load_balancing_scheme"] = fwd.get("loadBalancingScheme", None)
        forwarding_rule["name"] = fwd["name"]
        forwarding_rule["port_range"] = fwd.get("portRange", None)
        forwarding_rule["ports"] = fwd.get("ports", None)
        forwarding_rule["self_link"] = fwd["selfLink"]
        forwarding_rule["consolelink"] = gcp_console_link.get_console_link(
            resource_name="compute_forwarding_rule",
            project_id=project_id,
            rule_name=forwarding_rule["name"],
            region=forwarding_rule["region"],
        )
        target = fwd.get("target", None)
        if target:
            forwarding_rule["target"] = _parse_compute_full_uri_to_partial_uri(target)
        else:
            forwarding_rule["target"] = None

        network = fwd.get("network", None)
        if network:
            forwarding_rule["network"] = network
            forwarding_rule["network_partial_uri"] = _parse_compute_full_uri_to_partial_uri(network)

        subnetwork = fwd.get("subnetwork", None)
        if subnetwork:
            forwarding_rule["subnetwork"] = subnetwork
            # The GCPSubnet id (also stored as fwd.subnetwork), like fwd.network holds the GCPVpc id.
            forwarding_rule["subnetwork_partial_uri"] = _gcp_subnet_id(subnetwork)

        # Backend-service based passthrough network load balancers have no target, only a backend service.
        backend_service = fwd.get("backendService", None)
        forwarding_rule["backend_service"] = (
            _parse_compute_full_uri_to_partial_uri(backend_service) if backend_service else None
        )

        fwd_list.append(forwarding_rule)
    return fwd_list


# Forwarding rules with these schemes take traffic from the internet.
EXTERNAL_LB_SCHEMES = ("EXTERNAL", "EXTERNAL_MANAGED")

# Target kind (as it appears in a forwarding rule's target URI) -> (global API, regional or zonal API, get()
# parameter). targetGrpcProxies (internal only) are not resolved.
_LB_TARGET_APIS: Dict[str, Tuple[Optional[str], Optional[str], str]] = {
    "targetHttpProxies": ("targetHttpProxies", "regionTargetHttpProxies", "targetHttpProxy"),
    "targetHttpsProxies": ("targetHttpsProxies", "regionTargetHttpsProxies", "targetHttpsProxy"),
    "targetSslProxies": ("targetSslProxies", None, "targetSslProxy"),
    "targetTcpProxies": ("targetTcpProxies", "regionTargetTcpProxies", "targetTcpProxy"),
    "targetPools": (None, "targetPools", "targetPool"),
    # Protocol forwarding to a single VM (zonal).
    "targetInstances": (None, "targetInstances", "targetInstance"),
}
# Location segment of a regional / zonal target URI -> the get() parameter that names it.
_LB_TARGET_LOCATIONS = {"regions": "region", "zones": "zone"}


def _partial_uris(uris: List[Optional[str]]) -> List[str]:
    """Partial URIs of the non-empty self-links, first occurrence order, no duplicates."""
    return list(dict.fromkeys(_parse_compute_full_uri_to_partial_uri(u) for u in uris if u))


def url_map_backend_refs(url_map: Dict) -> List[str]:
    """Partial URIs of every backend service / backend bucket a URL map routes to (default, path and route rules)."""
    refs = [url_map.get("defaultService")]
    for matcher in url_map.get("pathMatchers", []):
        refs.append(matcher.get("defaultService"))
        refs.extend(rule.get("service") for rule in matcher.get("pathRules", []))
        refs.extend(rule.get("service") for rule in matcher.get("routeRules", []))
    return _partial_uris(refs)


def backend_group_refs(backend_service: Dict) -> List[str]:
    """Partial URIs of a backend service's backends (instance groups or network endpoint groups)."""
    return _partial_uris([backend.get("group") for backend in backend_service.get("backends", [])])


def _get_lb_target(compute: Resource, target_partial_uri: str) -> Dict:
    """
    Read the target proxy, target pool or target instance an external forwarding rule points at.
    Returns {} for a target kind we don't resolve, or when the read fails (e.g. missing compute.<kind>.get).
    """
    parts = target_partial_uri.split("/")
    if len(parts) == 5 and parts[2] == "global":
        project, location, kind, name = parts[1], None, parts[3], parts[4]
    elif len(parts) == 6 and parts[2] in _LB_TARGET_LOCATIONS:
        project, location, kind, name = parts[1], parts[3], parts[4], parts[5]
    else:
        return {}
    global_api, located_api, param = _LB_TARGET_APIS.get(kind, (None, None, ""))
    api = located_api if location else global_api
    if not api:
        return {}
    kwargs = {"project": project, param: name}
    if location:
        kwargs[_LB_TARGET_LOCATIONS[parts[2]]] = location
    try:
        return getattr(compute, api)().get(**kwargs).execute()
    except HttpError as e:
        logger.warning(f"Could not read load balancer target {target_partial_uri}; backends stay unresolved - {e}")
        return {}


def resolve_external_lb_backends(compute: Resource, fwd_list: List[Dict]) -> None:
    """
    For each external forwarding rule, record what it sends internet traffic to, so the analysis jobs can mark
    those resources public: url_map (HTTP(S) proxies), backend_services (SSL/TCP proxies and backend-service
    network LBs), target_instances (target pools and target instances) and ssl_policy. One get() per external rule
    with a target. Internal rules are left untouched. A rule whose target can't be read keeps empty references.
    """
    for fwd in fwd_list:
        if fwd.get("load_balancing_scheme") not in EXTERNAL_LB_SCHEMES:
            continue
        target = _get_lb_target(compute, fwd["target"]) if fwd.get("target") else {}
        url_map, ssl_policy = target.get("urlMap"), target.get("sslPolicy")
        fwd["url_map"] = _parse_compute_full_uri_to_partial_uri(url_map) if url_map else None
        fwd["ssl_policy"] = _parse_compute_full_uri_to_partial_uri(ssl_policy) if ssl_policy else None
        # backend_service is already a partial URI; parsing a partial URI returns it unchanged.
        fwd["backend_services"] = _partial_uris([fwd.get("backend_service"), target.get("service")])
        fwd["target_instances"] = _partial_uris(target.get("instances", []) + [target.get("instance")])


@timeit
def transform_gcp_firewall(fw_response: Resource) -> List[Dict]:
    """
    Adjust the firewall response objects into a format that is easy to write to Neo4j.
    Also see _transform_fw_entry and _parse_port_string_to_rule().
    :param fw_response: Firewall response object from the GCP API
    :return: List of transformed firewall rule objects.
    """
    fw_list: List[Dict] = []
    prefix = fw_response["id"]

    projectid = prefix.split("/")[1]
    for fw in fw_response.get("items", []):
        fw_partial_uri = f"{prefix}/{fw['name']}"
        fw["id"] = f"projects/{projectid}/global/firewalls/{fw['name']}"
        fw["vpc_partial_uri"] = _parse_compute_full_uri_to_partial_uri(fw["network"])
        fw["consolelink"] = gcp_console_link.get_console_link(
            resource_name="compute_firewall_rule",
            project_id=projectid,
            rule_name=fw["name"],
        )
        fw["transformed_allow_list"] = []
        fw["transformed_deny_list"] = []
        # Mark whether this FW is defined on a target service account.
        # In future we will need to ingest GCP IAM objects but for now we simply mark the presence of svc accounts here.
        fw["has_target_service_accounts"] = True if "targetServiceAccounts" in fw else False
        # Flat copies for the exposure layers: GCPIpRule nodes only exist for rules with sourceRanges,
        # so tag / service-account sourced rules and their ports are otherwise invisible.
        fw["allowed_entries"] = firewall_entry_strings(fw.get("allowed", []))
        fw["denied_entries"] = firewall_entry_strings(fw.get("denied", []))

        for allow_rule in fw.get("allowed", []):
            transformed_allow_rules = _transform_fw_entry(allow_rule, fw_partial_uri, is_allow_rule=True)
            fw["transformed_allow_list"].extend(transformed_allow_rules)

        for deny_rule in fw.get("denied", []):
            transformed_deny_rules = _transform_fw_entry(deny_rule, fw_partial_uri, is_allow_rule=False)
            fw["transformed_deny_list"].extend(transformed_deny_rules)

        fw_list.append(fw)
    return fw_list


def firewall_entry_strings(entries: List[Dict]) -> List[str]:
    """
    Firewall allowed / denied entries as "<protocol>[:<port or range>]" strings.

    :param entries: e.g. [{'IPProtocol': 'tcp', 'ports': ['22', '8000-9000']}, {'IPProtocol': 'all'}]
    :return: e.g. ['tcp:22', 'tcp:8000-9000', 'all']; a protocol without ports means every port.
    """
    out: List[str] = []
    for entry in entries:
        protocol = str(entry.get("IPProtocol", "")).lower()
        ports = entry.get("ports") or []
        if not ports:
            out.append(protocol)
            continue
        out.extend(f"{protocol}:{port}" for port in ports)
    return out


def _transform_fw_entry(rule: Dict, fw_partial_uri: str, is_allow_rule: bool) -> List[Dict]:
    """
    Takes a rule entry from a GCP firewall object's allow or deny list and converts it to a list of one or more
    dicts representing a firewall rule for each port and port range.  This format is easier to load into Neo4j.

    Example 1 - single port range:
    Input: `{'IPProtocol': 'tcp', 'ports': ['0-65535']}, fw_id, is_allow_rule=True`
    Output: `[ {fromport: 0, toport: 65535, protocol: tcp, ruleid: fw_id/allow/0to65535tcp} ]`

    Example 2 - multiple ports with a range
    Input: `{'IPProtocol': 'tcp', 'ports': ['80', '443', '12345-12349']}, fw_id, is_allow_rule=False`
    Output: `[ {fromport: 80, toport: 80, protocol: tcp, ruleid: fw_id/deny/80tcp,
               {fromport: 443, toport: 443, protocol: tcp, ruleid: fw_id/deny/443tcp,
               {fromport: 12345, toport: 12349, protocol: tcp, ruleid: fw_id/deny/12345to12349tcp ]`

    Example 3 - ICMP (no ports)
    Input: `{'IPProtocol': 'icmp'}, fw_id, is_allow_rule=True`
    Output: `[ {fromport: None, toport: None, protocol: icmp, ruleid: fw_id/allow/icmp} ]`

    :param rule: A rule entry object
    :param fw_partial_uri: The parent GCPFirewall's unique identifier
    :param is_allow_rule: Whether the rule is an `allow` rule.  If false it is a `deny` rule.
    :return: A list of one or more transformed rules
    """
    result: List[Dict] = []
    # rule['ruleid'] = f"{fw_partial_uri}/"
    protocol = rule["IPProtocol"]

    # If the protocol covered is TCP or UDP then we need to handle ports
    if protocol == "tcp" or protocol == "udp":
        # If ports are specified then create rules for each port and range
        if "ports" in rule:
            for port in rule["ports"]:
                rule = _parse_port_string_to_rule(port, protocol, fw_partial_uri, is_allow_rule)
                result.append(rule)
            return result

        # If ports are not specified then the rule applies to every port
        else:
            rule = _parse_port_string_to_rule("0-65535", protocol, fw_partial_uri, is_allow_rule)
            result.append(rule)
            return result

    # The protocol is  ICMP, ESP, AH, IPIP, SCTP, or proto numbers and ports don't apply
    else:
        rule = _parse_port_string_to_rule(None, protocol, fw_partial_uri, is_allow_rule)
        result.append(rule)
        return result


def _parse_port_string_to_rule(port: Optional[str], protocol: str, fw_partial_uri: str, is_allow_rule: bool) -> Dict:
    """
    Takes a string argument representing a GCP firewall rule port or port range and returns a dict that is easier to
    load into Neo4j.

    Example 1 - single port range:
    Input: `'0-65535', 'tcp', fw_id, is_allow_rule=True`
    Output: `{fromport: 0, toport: 65535, protocol: tcp, ruleid: fw_id/allow/0to65535tcp}`

    Example 2 - single port
    Input: `'80', fw_id, is_allow_rule=False`
    Output: `{fromport: 80, toport: 80, protocol: tcp, ruleid: fw_id/deny/80tcp}`

    Example 3 - ICMP (no ports)
    Input: `None, fw_id, is_allow_rule=True`
    Output: `{fromport: None, toport: None, protocol: icmp, ruleid: fw_id/allow/icmp}`

    :param port: A string representing a single port or a range of ports.  Example inputs include '22' or '12345-12349'
    :param protocol: The protocol
    :param fw_partial_uri: The partial URI of the firewall
    :param is_allow_rule: Whether the rule is an `allow` rule.  If false it is a `deny` rule.
    :return: A dict containing fromport, toport, a ruleid, and protocol
    """
    # `port` can be a range like '12345-12349' or a single port like '22'

    if port is None:
        # Keep the port range as the empty string
        port_range_str = ""
        fromport = None
        toport = None
    else:
        # Case 1 - port range: '12345-12349'.split('-') => ['12345','12349'].
        # Case 2 - single port: '22'.split('-') => ['22'].
        port_split = port.split("-")

        # Port range
        if len(port_split) == 2:
            port_range_str = f"{port_split[0]}to{port_split[1]}"
            fromport = int(port_split[0])
            toport = int(port_split[1])
        # Single port
        else:
            port_range_str = f"{port_split[0]}"
            fromport = int(port_split[0])
            toport = int(port_split[0])

    rule_type = "allow" if is_allow_rule else "deny"

    return {
        "ruleid": f"{fw_partial_uri}/{rule_type}/{port_range_str}{protocol}",
        "fromport": fromport,
        "toport": toport,
        "protocol": protocol,
    }


@timeit
def load_gcp_instances(
    session: neo4j.Session, instances_list: List[Dict], gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    Load the syncing project's instances and their tags, NICs, VPCs, service accounts and images.
    common_job_parameters supplies the tenant anchors (GCP_PROJECT_ID, WORKSPACE_ID, GCP_ORGANIZATION_ID).
    """
    logger.info(f"Loading instances  {len(instances_list)}")
    for paginated_instances in batch(instances_list, size=500):
        session.execute_write(load_gcp_instances_tx, paginated_instances, gcp_update_tag)

    _attach_instance_tags(session, instances_list, gcp_update_tag, common_job_parameters)
    _attach_gcp_nics(session, instances_list, gcp_update_tag, common_job_parameters)
    _attach_gcp_nic_access_configs(session, instances_list, gcp_update_tag, common_job_parameters)
    _attach_gcp_vpc(session, instances_list, gcp_update_tag, common_job_parameters)
    _attach_instance_service_account(session, instances_list, gcp_update_tag, common_job_parameters)
    # GKE -> instance HAS_NODE links are made by sync_gke_node_links after the parallel run.

    load_gcp_instance_image_relations(session, instances_list, gcp_update_tag, common_job_parameters['GCP_PROJECT_ID'])


@timeit
def link_gke_nodes(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Create (GKECluster|GKENodePool)-[:HAS_NODE]->(GCPInstance) from the gke_* labels stored on
    GCPInstance.

    The cluster id is rebuilt the way get_gke_clusters() builds it
    (projects/{project}/locations/{region}/clusters/{name}); it embeds the globally unique
    project id and the cluster must hang off the same project, so a node can never link to
    another tenant's cluster. MATCH, not MERGE: a missing cluster/pool skips the link instead
    of creating a stub.

    Reads only graph state, so it must run after both the `compute` and `gke` syncs have loaded
    (see sync_gke_node_links).
    """
    query = """
    MATCH (p:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance)
    WHERE i.gke_cluster_name IS NOT NULL
    MATCH (p)-[:RESOURCE]->(c:GKECluster{
        id: 'projects/' + p.id + '/locations/' + i.region + '/clusters/' + i.gke_cluster_name
    })
    MERGE (c)-[r:HAS_NODE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $UPDATE_TAG
    WITH c, i WHERE i.gke_node_pool_name IS NOT NULL
    MATCH (c)-[:HAS_NODE_POOL]->(pool:GKENodePool{id: c.id + '/nodePools/' + i.gke_node_pool_name})
    MERGE (pool)-[r2:HAS_NODE]->(i)
    ON CREATE SET r2.firstseen = timestamp()
    SET r2.lastupdated = $UPDATE_TAG
    """
    run_write_query(
        neo4j_session,
        query,
        GCP_PROJECT_ID=common_job_parameters['GCP_PROJECT_ID'],
        UPDATE_TAG=common_job_parameters['UPDATE_TAG'],
    )


def sync_gke_node_links(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Post-sync step: `compute` and `gke` run in parallel, so linking inside either sync misses
    nodes the other has not loaded yet. The project orchestrator calls this after both.
    """
    link_gke_nodes(neo4j_session, common_job_parameters)
    cleanup_gke_compute_links(neo4j_session, common_job_parameters)


@timeit
def load_gcp_instance_image_relations(
    session: neo4j.Session,
    instances_list: List[Dict],
    gcp_update_tag: int,
    project_id: str,
) -> None:
    session.execute_write(_load_gcp_instance_image_relations_tx, instances_list, gcp_update_tag, project_id)


def _load_gcp_instance_image_relations_tx(
    tx: neo4j.Transaction,
    instances: List[Dict],
    gcp_update_tag: int,
    project_id: str,
) -> None:
    ingest_image = """
    UNWIND $instances AS instance
    WITH instance
    WHERE instance.image_partial_uri IS NOT NULL
    MERGE (img:GCPImage {id: instance.image_partial_uri})
    ON CREATE SET
        img.firstseen = timestamp(),
        img.partial_uri = instance.image_partial_uri,
        img.self_link = instance.sourceImage,
        img.consolelink = instance.source_image_consolelink
    SET img.lastupdated = $gcp_update_tag
    WITH img, instance
    MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(i:GCPInstance {id: instance.partial_uri})
    MERGE (i)-[:HAS]->(img)
    MERGE (i)-[rel:HAS]->(img)
    ON CREATE SET rel.firstseen = timestamp()
    SET rel.lastupdated = $gcp_update_tag
    """
    tx.run(
        ingest_image,
        instances=instances,
        ProjectId=project_id,
        gcp_update_tag=gcp_update_tag,
    )


@timeit
def load_gcp_instances_tx(tx: neo4j.Transaction, instances: Dict, gcp_update_tag: int) -> None:
    """
    Ingest GCP instance objects to Neo4j
    :param neo4j_session: The Neo4j session object
    :param data: List of GCP instances to ingest. Basically the output of
    https://cloud.google.com/compute/docs/reference/rest/v1/instances/list
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :return: Nothing
    """
    ingest_instances = """
    UNWIND $instances as instance
    MERGE (p:GCPProject{id:instance.project_id})
    ON CREATE SET p.firstseen = timestamp()
    SET p.lastupdated = $gcp_update_tag

    MERGE (i:Instance:GCPInstance{id:instance.partial_uri})
    ON CREATE SET i.firstseen = timestamp(),
    i.partial_uri = instance.partial_uri
    SET i:GCPComputeInstance
    SET i.self_link = instance.selfLink,
    i.instancename = instance.name,
    i.instance_id = instance.instance_id,
    i.hostname = instance.hostname,
    i.region = instance.region,
    i.zone_name = instance.zone_name,
    i.project_id = instance.project_id,
    i.natIP = instance.natIP,
    i.networkIP = instance.networkIP,
    i.ipv6_nat_ip = instance.ipv6natIP,
    i.accessConfig = instance.accessConfig,
    i.status = instance.status,
    i.consolelink = instance.consolelink,
    i.lastupdated = $gcp_update_tag,
    i.machine_type = instance.machineType,
    i.source_image = instance.sourceImage,
    i.image_partial_uri = instance.image_partial_uri,
    i.disk_name = instance.diskName,
    i.os_features = instance.osFeatures,
    i.gke_cluster_name = instance.gke_cluster_name,
    i.gke_node_pool_name = instance.gke_node_pool_name,
    i.is_spot_instance = instance.is_spot_instance,
    i.vm_os = instance.vmOs,
    i.vm_os_version = instance.vmOsVersion,
    i.platform = instance.platform,
    i.architecture = instance.architecture,
    i.os_login_enabled = instance.os_login_enabled
    WITH i, p

    MERGE (p)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """

    tx.run(
        ingest_instances,
        instances=instances,
        gcp_update_tag=gcp_update_tag,
    )


@timeit
def load_compute_entity_relation(
    session: neo4j.Session, instance: Dict, update_tag: int, common_job_parameters: Dict,
) -> None:
    session.execute_write(load_compute_entity_relation_tx, instance, update_tag, common_job_parameters)


@timeit
def load_compute_entity_relation_tx(
    tx: neo4j.Transaction, instance: Dict, gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    :type neo4j_session: Neo4j session object
    :param neo4j session: The Neo4j session object

    :type instance: Dict
    :param instance: instance Dict object

    :type project_id: str
    :param project_id: Current Google Project Id

    :type gcp_update_tag: timestamp
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with

    :rtype: NoneType
    :return: Nothing
    """
    ingest_entities = """
    UNWIND $entities AS entity
    """ + ORG_PRINCIPAL_MATCH + """
    WITH DISTINCT principal
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: $instance_id})
    MERGE (principal)-[r:USES]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag    """
    tx.run(
        ingest_entities,
        instance_id=instance.get("name", None),
        entities=instance.get("entities", []),
        GCP_PROJECT_ID=common_job_parameters['GCP_PROJECT_ID'],
        WORKSPACE_ID=common_job_parameters['WORKSPACE_ID'],
        GCP_ORGANIZATION_ID=common_job_parameters['GCP_ORGANIZATION_ID'],
        gcp_update_tag=gcp_update_tag,
    )


@timeit
def load_gcp_vpcs(neo4j_session: neo4j.Session, vpcs: List[Dict], gcp_update_tag: int) -> None:
    """
    Ingest VPCs to Neo4j
    :param neo4j_session: The Neo4j session object
    :param vpcs: List of VPCs to ingest
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MERGE (p:GCPProject{id: item.project_id})
    ON CREATE SET p.firstseen = timestamp()
    SET p.lastupdated = $gcp_update_tag

    MERGE (vpc:GCPVpc{id: item.partial_uri})
    ON CREATE SET vpc.firstseen = timestamp(),
    vpc.partial_uri = item.partial_uri
    SET vpc.self_link = item.self_link,
    vpc.region = item.region,
    vpc.name = item.name,
    vpc.project_id = item.project_id,
    vpc.auto_create_subnetworks = item.auto_create_subnetworks,
    vpc.routing_config_routing_mode = item.routing_config_routing_mode,
    vpc.network_firewall_policy_enforcement_order = item.network_firewall_policy_enforcement_order,
    vpc.description = item.description,
    vpc.consolelink = item.consolelink,
    vpc.lastupdated = $gcp_update_tag,
    vpc.is_default = item.isDefault

    MERGE (p)-[r:RESOURCE]->(vpc)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, vpcs, gcp_update_tag=gcp_update_tag)


@timeit
def load_gcp_subnets(neo4j_session: neo4j.Session, subnets: List[Dict], gcp_update_tag: int) -> None:
    """
    Ingest GCP subnet data to Neo4j
    :param neo4j_session: The Neo4j session
    :param subnets: List of the subnets
    :param gcp_update_tag: The timestamp to set these Neo4j nodes with
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MERGE (vpc:GCPVpc{id: item.vpc_partial_uri})
    ON CREATE SET vpc.firstseen = timestamp(),
    vpc.partial_uri = item.vpc_partial_uri
    SET vpc.lastupdated = $gcp_update_tag

    MERGE (subnet:GCPSubnet{id: item.partial_uri})
    ON CREATE SET subnet.firstseen = timestamp(),
    subnet.partial_uri = item.partial_uri
    SET subnet.self_link = item.self_link,
    subnet.project_id = item.project_id,
    subnet.name = item.name,
    subnet.region = item.region,
    subnet.gateway_address = item.gateway_address,
    subnet.ip_cidr_range = item.ip_cidr_range,
    subnet.private_ip_google_access = item.private_ip_google_access,
    subnet.vpc_partial_uri = item.vpc_partial_uri,
    subnet.consolelink = item.consolelink,
    subnet.lastupdated = $gcp_update_tag,
    subnet.is_default = item.isDefault

    MERGE (vpc)-[r:RESOURCE]->(subnet)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, subnets, gcp_update_tag=gcp_update_tag)


@timeit
def load_gcp_forwarding_rules(
    neo4j_session: neo4j.Session, fwd_rules: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    """
    Ingest GCP forwarding rules data to Neo4j
    :param neo4j_session: The Neo4j session
    :param fwd_rules: List of forwarding rules
    :param gcp_update_tag: The timestamp to set these Neo4j nodes with
    :param project_id: The syncing project, which owns the rules
    :return: Nothing
    """

    query = """
        UNWIND $DictList AS item
        MERGE (fwd:GCPForwardingRule{id: item.partial_uri})
        ON CREATE SET fwd.firstseen = timestamp(),
        fwd.partial_uri = item.partial_uri
        SET fwd.ip_address = item.ip_address,
        fwd.ip_protocol = item.ip_protocol,
        fwd.load_balancing_scheme = item.load_balancing_scheme,
        fwd.name = item.name,
        fwd.network = item.network_partial_uri,
        fwd.port_range = item.port_range,
        fwd.ports = item.ports,
        fwd.project_id = item.project_id,
        fwd.region = coalesce(item.region, 'global'),
        fwd.self_link = item.self_link,
        fwd.subnetwork = item.subnetwork_partial_uri,
        fwd.target = item.target,
        fwd.backend_service = item.backend_service,
        fwd.url_map = item.url_map,
        fwd.ssl_policy = item.ssl_policy,
        fwd.backend_services = item.backend_services,
        fwd.target_instances = item.target_instances,
        fwd.consolelink = item.consolelink,
        fwd.lastupdated = $gcp_update_tag
        // Global external rules have no network, so without this edge they hung off nothing.
        WITH fwd, item
        MATCH (p:GCPProject{id: $ProjectId})
        MERGE (p)-[r:RESOURCE]->(fwd)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, fwd_rules, gcp_update_tag=gcp_update_tag, ProjectId=project_id)

    _attach_fwd_rules_to_subnets(
        neo4j_session,
        [fwd for fwd in fwd_rules if fwd.get("subnetwork")],
        gcp_update_tag,
        project_id,
    )
    _attach_fwd_rules_to_vpcs(
        neo4j_session,
        [fwd for fwd in fwd_rules if not fwd.get("subnetwork") and fwd.get("network")],
        gcp_update_tag,
        project_id,
    )


@timeit
def _attach_fwd_rules_to_subnets(
    neo4j_session: neo4j.Session, fwd_rules: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    query = """
        UNWIND $DictList AS item
        MERGE (subnet:GCPSubnet{id: item.subnetwork_partial_uri})
        ON CREATE SET subnet.firstseen = timestamp(),
        subnet.partial_uri = item.subnetwork_partial_uri
        SET subnet.lastupdated = $gcp_update_tag

        WITH subnet, item
        MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(fwd:GCPForwardingRule{id: item.partial_uri})

        MERGE (subnet)-[p:RESOURCE]->(fwd)
        ON CREATE SET p.firstseen = timestamp()
        SET p.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, fwd_rules, gcp_update_tag=gcp_update_tag, ProjectId=project_id)


@timeit
def _attach_fwd_rules_to_vpcs(
    neo4j_session: neo4j.Session, fwd_rules: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    query = """
        UNWIND $DictList AS item
        MERGE (vpc:GCPVpc{id: item.network_partial_uri})
        ON CREATE SET vpc.firstseen = timestamp(),
        vpc.partial_uri = item.network_partial_uri
        SET vpc.lastupdated = $gcp_update_tag

        WITH vpc, item
        MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(fwd:GCPForwardingRule{id: item.partial_uri})

        MERGE (vpc)-[r:RESOURCE]->(fwd)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, fwd_rules, gcp_update_tag=gcp_update_tag, ProjectId=project_id)


TENANT_ANCHOR_KEYS = ('GCP_PROJECT_ID', 'WORKSPACE_ID', 'GCP_ORGANIZATION_ID')


def _tenant_anchors(common_job_parameters: Dict) -> Dict:
    """The sync's own tenant keys, for a query anchored on the project and on the workspace + organization."""
    return {key: common_job_parameters[key] for key in TENANT_ANCHOR_KEYS}


def _build_instance_tag_rows(instances_list: List[Dict]) -> List[Dict]:
    """One row per instance x tag x network-interface (this was a nested per-item loop)."""
    rows = []
    for instance in instances_list:
        for tag in instance.get("tags", {}).get("items", []):
            for nic in instance.get("networkInterfaces", []):
                rows.append({
                    "instance_id": instance["partial_uri"],
                    "tag_id": _create_gcp_network_tag_id(nic["vpc_partial_uri"], tag),
                    "tag_value": tag,
                    "vpc_partial_uri": nic["vpc_partial_uri"],
                })
    return rows


@timeit
def _attach_instance_tags(
    neo4j_session: neo4j.Session, instances_list: List[Dict], gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    Attach tags to GCP instances and to the VPCs that they are defined in.
    :param neo4j_session: The session
    :param instances_list: The transformed instance dicts
    :param gcp_update_tag: The timestamp
    :param common_job_parameters: The sync's GCP_PROJECT_ID, WORKSPACE_ID and GCP_ORGANIZATION_ID
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: item.instance_id})

    MERGE (t:GCPNetworkTag{id: item.tag_id})
    ON CREATE SET t.tag_id = item.tag_id,
    t.value = item.tag_value,
    t.firstseen = timestamp()
    SET t.lastupdated = $gcp_update_tag

    MERGE (i)-[h:TAGGED]->(t)
    ON CREATE SET h.firstseen = timestamp()
    SET h.lastupdated = $gcp_update_tag

    WITH t, item
    // A Shared VPC network belongs to the host project: any project of the syncing workspace and organization.
    MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(:GCPOrganization{id: $GCP_ORGANIZATION_ID})
        -[:OWNER]->(:GCPProject)-[:RESOURCE]->(vpc:GCPVpc{id: item.vpc_partial_uri})

    MERGE (vpc)<-[d:DEFINED_IN]-(t)
    ON CREATE SET d.firstseen = timestamp()
    SET d.lastupdated = $gcp_update_tag
    """
    load_graph_data(
        neo4j_session, query, _build_instance_tag_rows(instances_list), gcp_update_tag=gcp_update_tag,
        **_tenant_anchors(common_job_parameters),
    )


def _nic_id(instance: Dict, nic: Dict) -> str:
    """GCP doesn't define an ID for network interfaces, so make one to uniquely identify them."""
    return f"{instance['partial_uri']}/networkinterfaces/{nic['name']}"


def _build_nic_rows(instances_list: List[Dict]) -> List[Dict]:
    return [
        {
            "instance_id": instance["partial_uri"],
            "nic_id": _nic_id(instance, nic),
            "network": nic.get("network"),
            "name": nic["name"],
            "consolelink": nic.get("consolelink"),
            "subnet_partial_uri": nic["subnet_partial_uri"],
            # Per-NIC network and address: CIDR-sourced firewall rules match on them (exposure L5).
            "vpc_partial_uri": nic.get("vpc_partial_uri"),
            "network_ip": nic.get("networkIP"),
        }
        for instance in instances_list
        for nic in instance.get("networkInterfaces", [])
    ]


def _build_access_config_rows(instances_list: List[Dict]) -> List[Dict]:
    rows = []
    for instance in instances_list:
        for nic in instance.get("networkInterfaces", []):
            nic_id = _nic_id(instance, nic)
            for ac in nic.get("accessConfigs", []):
                # GCP doesn't define an ID for access configs either.
                rows.append({
                    "nic_id": nic_id,
                    "access_config_id": f"{nic_id}/accessconfigs/{ac['type']}",
                    "type": ac["type"],
                    "name": ac["name"],
                    "consolelink": ac.get("consolelink"),
                    "nat_ip": ac.get("natIP"),
                    "set_public_ptr": ac.get("setPublicPtr"),
                    "public_ptr_domain_name": ac.get("publicPtrDomainName"),
                    "network_tier": ac.get("networkTier"),
                })
    return rows


def _build_service_account_rows(instances_list: List[Dict]) -> List[Dict]:
    return [
        {"instance_id": instance["partial_uri"], "email": account.get("email", "")}
        for instance in instances_list
        for account in instance.get("serviceAccounts", [])
    ]


@timeit
def _attach_gcp_nics(
    neo4j_session: neo4j.Session, instances_list: List[Dict], gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    Attach GCP Network Interfaces to GCP Instances and GCP Subnets.
    :param neo4j_session: The Neo4j session
    :param instances_list: The transformed GCP instance dicts
    :param gcp_update_tag: Timestamp to set the nodes
    :param common_job_parameters: The sync's GCP_PROJECT_ID (instances are matched under it)
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: item.instance_id})
    MERGE (nic:GCPNetworkInterface{id: item.nic_id})
    ON CREATE SET nic.firstseen = timestamp(),
    nic.nic_id = item.nic_id
    SET nic.network = item.network,
    nic.consolelink = item.consolelink,
    nic.name = item.name,
    nic.vpc_partial_uri = item.vpc_partial_uri,
    nic.network_ip = item.network_ip,
    nic.lastupdated = $gcp_update_tag
    MERGE (i)-[r:NETWORK_INTERFACE]->(nic)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag

    MERGE (subnet:GCPSubnet{id: item.subnet_partial_uri})
    ON CREATE SET subnet.firstseen = timestamp(),
    subnet.partial_uri = item.subnet_partial_uri
    SET subnet.lastupdated = $gcp_update_tag

    MERGE (nic)-[p:PART_OF_SUBNET]->(subnet)
    ON CREATE SET p.firstseen = timestamp()
    SET p.lastupdated = $gcp_update_tag
    """
    load_graph_data(
        neo4j_session, query, _build_nic_rows(instances_list), gcp_update_tag=gcp_update_tag,
        GCP_PROJECT_ID=common_job_parameters['GCP_PROJECT_ID'],
    )


@timeit
def _attach_gcp_nic_access_configs(
    neo4j_session: neo4j.Session,
    instances_list: List[Dict],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Attach access configurations to the GCP NICs.
    :param neo4j_session: The Neo4j session
    :param instances_list: The transformed GCP instance dicts
    :param gcp_update_tag: The timestamp to set updated nodes to
    :param common_job_parameters: The sync's GCP_PROJECT_ID (NICs are matched under its instances)
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(:GCPInstance)
        -[:NETWORK_INTERFACE]->(nic:GCPNetworkInterface{id: item.nic_id})
    MERGE (ac:GCPNicAccessConfig{id: item.access_config_id})
    ON CREATE SET ac.firstseen = timestamp(),
    ac.access_config_id = item.access_config_id
    SET ac.type = item.type,
    ac.name = item.name,
    ac.consolelink = item.consolelink,
    ac.public_ip = item.nat_ip,
    ac.set_public_ptr = item.set_public_ptr,
    ac.public_ptr_domain_name = item.public_ptr_domain_name,
    ac.network_tier = item.network_tier,
    ac.lastupdated = $gcp_update_tag

    MERGE (nic)-[r:RESOURCE]->(ac)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(
        neo4j_session, query, _build_access_config_rows(instances_list), gcp_update_tag=gcp_update_tag,
        GCP_PROJECT_ID=common_job_parameters['GCP_PROJECT_ID'],
    )


@timeit
def _attach_gcp_vpc(
    neo4j_session: neo4j.Session, instances_list: List[Dict], gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    Attach GCP instances directly to the VPC of each NIC's network.
    Uses the NIC's network, not its subnet. On a Shared VPC the network belongs to the host
    project; the VPC node is merged by id so the host project's firewalls, synced separately, hang off it.
    :param neo4j_session: neo4j_session
    :param instances_list: The transformed GCP instance dicts
    :param gcp_update_tag:
    :param common_job_parameters: The sync's GCP_PROJECT_ID (instances are matched under it)
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: item.instance_id})
    MERGE (vpc:GCPVpc{id: item.vpc_partial_uri})
    ON CREATE SET vpc.firstseen = timestamp(),
    vpc.partial_uri = item.vpc_partial_uri
    SET vpc.lastupdated = $gcp_update_tag
    MERGE (i)-[m:MEMBER_OF_GCP_VPC]->(vpc)
    ON CREATE SET m.firstseen = timestamp()
    SET m.lastupdated = $gcp_update_tag
    """
    rows = [
        {"instance_id": instance["partial_uri"], "vpc_partial_uri": nic["vpc_partial_uri"]}
        for instance in instances_list
        for nic in instance.get("networkInterfaces", [])
        if nic.get("vpc_partial_uri")
    ]
    load_graph_data(
        neo4j_session, query, rows, gcp_update_tag=gcp_update_tag,
        GCP_PROJECT_ID=common_job_parameters['GCP_PROJECT_ID'],
    )


@timeit
def _attach_instance_service_account(
    neo4j_session: neo4j.Session, instances_list: List[Dict], gcp_update_tag: int, common_job_parameters: Dict,
) -> None:
    """
    Attach service accounts to GCP instances.
    An account of the instance's own project is merged (a stub when the iam sync has not loaded it); any other
    account is only matched inside the syncing workspace and organization.
    :param neo4j_session: The session
    :param instances_list: The transformed GCP instance dicts
    :param gcp_update_tag: The timestamp
    :param common_job_parameters: The sync's GCP_PROJECT_ID, WORKSPACE_ID and GCP_ORGANIZATION_ID
    :return: Nothing
    """
    own_project_query = """
    UNWIND $DictList AS item
    MATCH (p:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: item.instance_id})
    WITH p, i, item
    WHERE item.email ENDS WITH '@' + p.id + '.iam.gserviceaccount.com'
        OR item.email = toString(p.projectnumber) + '-compute@developer.gserviceaccount.com'
    // The email names this project, so it is a globally unique key this tenant owns. Keyed like iam.py
    // (id = email) and hung off the project the same way, so the iam sync updates this node, not a twin.
    MERGE (sa:GCPServiceAccount{id: item.email})
    ON CREATE SET sa:GCPPrincipal, sa.firstseen = timestamp()
    SET sa.email = item.email, sa.lastupdated = $gcp_update_tag
    MERGE (p)-[o:RESOURCE]->(sa)
    ON CREATE SET o.firstseen = timestamp()
    SET o.lastupdated = $gcp_update_tag
    MERGE (i)-[r:USES]->(sa)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $GCP_PROJECT_ID})-[:RESOURCE]->(i:GCPInstance{id: item.instance_id})
    // The account may live in another project of this workspace and organization; one of another customer
    // gets no edge, and no stub is made (the iam sync loads the workspace's own accounts).
    MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(:GCPOrganization{id: $GCP_ORGANIZATION_ID})
        -[:OWNER]->(:GCPProject)-[:RESOURCE]->(sa:GCPServiceAccount{email: item.email})
    WITH DISTINCT i, sa
    MERGE (i)-[r:USES]->(sa)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    rows = _build_service_account_rows(instances_list)
    for statement in (own_project_query, query):
        load_graph_data(
            neo4j_session, statement, rows, gcp_update_tag=gcp_update_tag, **_tenant_anchors(common_job_parameters),
        )


@timeit
def load_gcp_ingress_firewalls(
    neo4j_session: neo4j.Session, fw_list: List[Resource], gcp_update_tag: int, project_id: str,
) -> None:
    """
    Load the firewall list to Neo4j
    :param fw_list: The transformed list of firewalls
    :param project_id: The syncing project; rules, tags and addresses attach only to its firewalls
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MERGE (fw:GCPFirewall{id: item.id})
    ON CREATE SET fw.firstseen = timestamp(),
    fw.partial_uri = item.id
    SET fw.direction = item.direction,
    fw.disabled = item.disabled,
    fw.name = item.name,
    fw.region = 'global',
    fw.priority = item.priority,
    fw.self_link = item.selfLink,
    fw.has_target_service_accounts = item.has_target_service_accounts,
    fw.consolelink = item.consolelink,
    fw.network = item.network,
    fw.source_ranges = coalesce(item.sourceRanges, []),
    fw.source_tags = coalesce(item.sourceTags, []),
    fw.source_service_accounts = coalesce(item.sourceServiceAccounts, []),
    fw.target_tags = coalesce(item.targetTags, []),
    fw.target_service_accounts = coalesce(item.targetServiceAccounts, []),
    fw.allowed_entries = coalesce(item.allowed_entries, []),
    fw.denied_entries = coalesce(item.denied_entries, []),
    fw.lastupdated = $gcp_update_tag

    MERGE (vpc:GCPVpc{id: item.vpc_partial_uri})
    ON CREATE SET vpc.firstseen = timestamp(),
    vpc.partial_uri = item.vpc_partial_uri
    SET vpc.lastupdated = $gcp_update_tag

    MERGE (vpc)-[r:RESOURCE]->(fw)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, fw_list, gcp_update_tag=gcp_update_tag)
    _attach_firewall_rules(neo4j_session, fw_list, gcp_update_tag, project_id)
    _attach_target_tags(neo4j_session, fw_list, gcp_update_tag, project_id)
    _attach_firewall_public_ip_address(neo4j_session, fw_list, gcp_update_tag, project_id)


def _build_firewall_public_ip_rows(fw_list: List[Dict]) -> List[Dict]:
    """One row per firewall x public source range."""
    rows = []
    for fw in fw_list:
        for ip in fw.get("sourceRanges", []):
            try:
                if not ipaddress.IPv4Network(str(ip).split("/")[0]).is_private:
                    rows.append({"fw_id": fw["id"], "ip": ip})
            except AddressValueError as e:
                logger.warning(f"failed to check public ip, error related to the address - {e}")
            except NetmaskValueError as e:
                logger.warning(f" failed to check public ip, error related to the net mask - {e}")
            except Exception as e:
                logger.warning(f"failed to check public ip - {e}")
    return rows


@timeit
def _attach_firewall_public_ip_address(
    neo4j_session: neo4j.Session, fw_list: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    ingest_public_ip_address = """
    UNWIND $DictList AS item
        MERGE (i:GCPPublicIpAddress{ipAddress:item.ip})
            ON CREATE SET i.firstseen = timestamp()
            SET i.lastupdated = $gcp_update_tag,
                i.IpAddress=item.ip,
                i.id=item.ip,
                i.type='Internal',
                i.source='GCP',
                i.resource='FirewallRule',
                i.lastupdated = $gcp_update_tag
        with i, item
            MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(:GCPVpc)-[:RESOURCE]->(p:GCPFirewall{id: item.fw_id})
        with i,p
         MERGE (p)-[r:MEMBER_OF_PUBLIC_IP_ADDRESS]->(i)
         ON CREATE SET r.firstseen = timestamp()
         SET
         r.lastupdated = $gcp_update_tag
    """
    load_graph_data(
        neo4j_session, ingest_public_ip_address, _build_firewall_public_ip_rows(fw_list),
        gcp_update_tag=gcp_update_tag, ProjectId=project_id,
    )


def determine_ip_type(ip_range: str) -> str:
    """
    Helper function to determine if an IP range is IPv4 or IPv6.
    :param ip_range: The IP range as a string
    :return: 'IPv4' if it's an IPv4 range, 'IPv6' if it's an IPv6 range, or 'Invalid' if neither.
    """
    try:
        ip = ipaddress.ip_network(ip_range.split("/")[0], strict=False)
        if isinstance(ip, ipaddress.IPv4Network):
            return "IPv4"
        elif isinstance(ip, ipaddress.IPv6Network):
            return "IPv6"
    except ValueError:
        return "IPv4"


def _build_firewall_rule_rows(fw_list: List[Dict]) -> Dict[tuple, List[Dict]]:
    """
    Flatten firewall x rule x source-range (this was a 3-deep per-item loop) into rows,
    partitioned by (relationship label, ip type) since each combination needs its own
    query shape.
    """
    partitions: Dict[tuple, List[Dict]] = {
        ("ALLOWED_BY", "IPv4"): [],
        ("ALLOWED_BY", "IPv6"): [],
        ("DENIED_BY", "IPv4"): [],
        ("DENIED_BY", "IPv6"): [],
    }
    for fw in fw_list:
        for list_type, rel_label in (("transformed_allow_list", "ALLOWED_BY"), ("transformed_deny_list", "DENIED_BY")):
            for rule in fw.get(list_type, []):
                for ip_range in fw.get("sourceRanges", []):
                    ip_type = determine_ip_type(ip_range)
                    if ip_type not in ("IPv4", "IPv6"):
                        continue
                    partitions[(rel_label, ip_type)].append({
                        "fw_id": fw["id"],
                        "ruleid": rule["ruleid"],
                        "protocol": rule["protocol"],
                        "fromport": rule.get("fromport"),
                        "toport": rule.get("toport"),
                        "range": ip_range,
                    })
    return partitions


@timeit
def _attach_firewall_rules(
    neo4j_session: neo4j.Session, fw_list: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    """
    Attach the allow_rules and deny_rules to the Firewall objects, forming IpRule nodes.
    This function also creates separate IpRange (for IPv4) and Ipv6Range nodes.

    :param neo4j_session: The Neo4j session
    :param fw_list: The transformed firewall dicts
    :param gcp_update_tag: The timestamp for updates
    :return: None
    """
    query_template = Template("""
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(:GCPVpc)-[:RESOURCE]->(fw:GCPFirewall{id: item.fw_id})

    MERGE (rule:IpRule:IpPermissionInbound:GCPIpRule{id: item.ruleid})
    ON CREATE SET rule.firstseen = timestamp(),
    rule.ruleid = item.ruleid
    SET rule.protocol = item.protocol,
    rule.fromport = item.fromport,
    rule.toport = item.toport,
    rule.lastupdated = $gcp_update_tag

    MERGE (rng:$range_label{id: item.range})
    ON CREATE SET rng.firstseen = timestamp(),
    rng.range = item.range
    SET rng.lastupdated = $gcp_update_tag

    MERGE (rng)-[m:MEMBER_OF_IP_RULE]->(rule)
    ON CREATE SET m.firstseen = timestamp()
    SET m.lastupdated = $gcp_update_tag

    MERGE (fw)<-[r:$fw_rule_relationship_label]-(rule)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """)

    range_labels = {"IPv4": "IpRange", "IPv6": "Ipv6Range"}
    for (rel_label, ip_type), rows in _build_firewall_rule_rows(fw_list).items():
        query = query_template.safe_substitute(
            fw_rule_relationship_label=rel_label,
            range_label=range_labels[ip_type],
        )
        load_graph_data(neo4j_session, query, rows, gcp_update_tag=gcp_update_tag, ProjectId=project_id)


def _build_target_tag_rows(fw_list: List[Dict]) -> List[Dict]:
    return [
        {
            "fw_id": fw["id"],
            "tag_id": _create_gcp_network_tag_id(fw["vpc_partial_uri"], tag),
            "tag_value": tag,
        }
        for fw in fw_list
        for tag in fw.get("targetTags", [])
    ]


@timeit
def _attach_target_tags(
    neo4j_session: neo4j.Session, fw_list: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    """
    Attach target tags to the firewall objects
    :param neo4j_session: The neo4j session
    :param fw_list: The transformed firewall dicts
    :param gcp_update_tag: The timestamp
    :return: Nothing
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(:GCPVpc)-[:RESOURCE]->(fw:GCPFirewall{id: item.fw_id})

    MERGE (t:GCPNetworkTag{id: item.tag_id})
    ON CREATE SET t.firstseen = timestamp(),
    t.tag_id = item.tag_id,
    t.value = item.tag_value
    SET t.lastupdated = $gcp_update_tag

    MERGE (fw)-[h:TARGET_TAG]->(t)
    ON CREATE SET h.firstseen = timestamp()
    SET h.lastupdated = $gcp_update_tag
    """
    load_graph_data(
        neo4j_session, query, _build_target_tag_rows(fw_list), gcp_update_tag=gcp_update_tag, ProjectId=project_id,
    )


@timeit
def cleanup_gcp_instances(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out-of-date GCP instance nodes and relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    run_cleanup_job("gcp_compute_instance_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def cleanup_gke_compute_links(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """Removes stale HAS_NODE relationships between GKE resources and Compute instances."""
    run_cleanup_job("gcp_gke_compute_links_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def cleanup_gcp_vpcs(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out-of-date GCP VPC nodes and relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    run_cleanup_job("gcp_compute_vpc_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def cleanup_gcp_subnets(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out-of-date GCP VPC subnet nodes and relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    run_cleanup_job("gcp_compute_vpc_subnet_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def cleanup_gcp_forwarding_rules(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out-of-date GCP forwarding rules and relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    run_cleanup_job("gcp_compute_forwarding_rules_cleanup.json", neo4j_session, common_job_parameters)


@timeit
def cleanup_gcp_firewall_rules(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out of date GCP firewalls and their relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    try:
        run_cleanup_job("gcp_compute_firewall_cleanup.json", neo4j_session, common_job_parameters)

    except ClientError as ex:
        logger.error("error while syncing gcp firewall rules: %s", ex)


@timeit
def cleanup_gcp_proxies(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    """
    Delete out of date GCP Proxies and their relationships
    :param neo4j_session: The Neo4j session
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    try:
        run_cleanup_job("gcp_compute_proxies_cleanup.json", neo4j_session, common_job_parameters)

    except ClientError as ex:
        logger.error("error while syncing gcp proxies: %s", ex)


@timeit
def sync_gcp_https_proxies(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Get GCP Https Proxies, ingest to Neo4j, and clean up old data.
    :param neo4j_session: The Neo4j session
    :param compute: The GCP Compute resource object
    :param project_id: The project ID to sync
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    h_proxies = get_https_proxies(compute, project_id, common_job_parameters)
    https_proxies = transform_https_proxies(h_proxies, project_id)
    load_proxies(neo4j_session, https_proxies, project_id, gcp_update_tag)

    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_proxies(neo4j_session, common_job_parameters)
    label.sync_labels(neo4j_session, https_proxies, gcp_update_tag, common_job_parameters, "proxies", "GCPProxy")


@timeit
def sync_gcp_ssl_proxies(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Get GCP SSL Proxies, ingest to Neo4j, and clean up old data.
    :param neo4j_session: The Neo4j session
    :param compute: The GCP Compute resource object
    :param project_id: The project ID to sync
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    s_proxies = get_ssl_proxies(compute, project_id, common_job_parameters)
    ssl_proxies = transform_ssl_proxies(s_proxies, project_id)
    load_proxies(neo4j_session, ssl_proxies, project_id, gcp_update_tag)

    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_proxies(neo4j_session, common_job_parameters)
    label.sync_labels(neo4j_session, ssl_proxies, gcp_update_tag, common_job_parameters, "proxies", "GCPProxy")


@timeit
def sync_gcp_instances(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    zones: Optional[List[Dict]],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Get GCP instances using the Compute resource object, ingest to Neo4j, and clean up old data.
    :param neo4j_session: The Neo4j session object
    :param compute: The GCP Compute resource object
    :param project_id: The project ID number to sync.  See  the `projectId` field in
    https://cloud.google.com/resource-manager/reference/rest/v1/projects
    :param zones: The list of all zone names that are enabled for this project; this is the output of
    `get_zones_in_project()`
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """

    instance_responses = get_gcp_instances(project_id, zones, compute)

    project_metadata = get_gcp_project_metadata(compute, project_id) if instance_responses else None
    instance_list = transform_gcp_instances(instance_responses, compute, project_metadata)

    load_gcp_instances(neo4j_session, instance_list, gcp_update_tag, common_job_parameters)

    # attach compute instances to disks - one batched write across all instances
    disk_rows = _build_instance_disk_rows(instance_list, project_id)
    attach_compute_disks_to_instances(neo4j_session, disk_rows, gcp_update_tag, project_id)

    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_instances(neo4j_session, common_job_parameters)
    label.sync_labels(neo4j_session, instance_list, gcp_update_tag, common_job_parameters, "instances", "GCPInstance")


@timeit
def sync_gcp_vpcs(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> List[Dict]:
    """
    Get GCP VPCs, ingest to Neo4j, and clean up old data.
    :param neo4j_session: The Neo4j session
    :param compute: The GCP Compute resource object
    :param project_id: The project ID to sync
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: the transformed VPCs of the project
    """
    vpc_res = get_gcp_vpcs(project_id, compute)
    vpcs = transform_gcp_vpcs(vpc_res)

    load_gcp_vpcs(neo4j_session, vpcs, gcp_update_tag)
    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_vpcs(neo4j_session, common_job_parameters)
    label.sync_labels(neo4j_session, vpcs, gcp_update_tag, common_job_parameters, "vpcs", "GCPVpc")
    return vpcs


@timeit
def sync_gcp_subnets(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    regions: List[str],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    for r in regions:
        logger.info("Subnet Region %s.", r)
        subnet_res = get_gcp_subnets(project_id, r, compute)
        subnets = transform_gcp_subnets(subnet_res, project_id, compute)

        load_gcp_subnets(neo4j_session, subnets, gcp_update_tag)
        # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
        cleanup_gcp_subnets(neo4j_session, common_job_parameters)


@timeit
def sync_gcp_forwarding_rules(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    regions: List[str],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Sync GCP Both Global and Regional Forwarding Rules, ingest to Neo4j, and clean up old data.
    :param neo4j_session: The Neo4j session
    :param compute: The GCP Compute resource object
    :param project_id: The project ID to sync
    :param regions: List of regions.
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    logger.info("Syncing Compute forwarding rule for project %s.", project_id)
    global_fwd_response = get_gcp_global_forwarding_rules(project_id, compute)
    forwarding_rules = transform_gcp_forwarding_rules(global_fwd_response)
    resolve_external_lb_backends(compute, forwarding_rules)

    load_gcp_forwarding_rules(neo4j_session, forwarding_rules, gcp_update_tag, project_id)
    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_forwarding_rules(neo4j_session, common_job_parameters)

    for r in regions:
        logger.info("Forwarding Rule Region %s.", r)
        fwd_response = get_gcp_regional_forwarding_rules(project_id, r, compute)
        forwarding_rules = transform_gcp_forwarding_rules(fwd_response)
        resolve_external_lb_backends(compute, forwarding_rules)
        load_gcp_forwarding_rules(neo4j_session, forwarding_rules, gcp_update_tag, project_id)
        # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
        cleanup_gcp_forwarding_rules(neo4j_session, common_job_parameters)


@timeit
def sync_gcp_firewall_rules(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Sync GCP firewalls
    :param neo4j_session: The Neo4j session
    :param compute: The Compute resource object
    :param project_id: The project ID that the firewalls are in
    :param common_job_parameters: dict of other job params to pass to Neo4j
    :return: Nothing
    """
    fw_response = get_gcp_firewall_ingress_rules(project_id, compute)
    fw_list = transform_gcp_firewall(fw_response)

    load_gcp_ingress_firewalls(neo4j_session, fw_list, gcp_update_tag, project_id)
    # TODO scope the cleanup to the current project - https://github.com/lyft/cartography/issues/381
    cleanup_gcp_firewall_rules(neo4j_session, common_job_parameters)


@timeit
def get_gcp_routes(project_id: str, compute: Resource) -> List[Dict]:
    """
    All VPC routes of a project (static, subnet and dynamic), every page.
    Needs compute.routes.list. A permission error returns [] so the rest of the sync goes on.

    :param project_id: The project ID
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: raw Route objects, see https://cloud.google.com/compute/docs/reference/rest/v1/routes
    """
    routes: List[Dict] = []
    try:
        req = compute.routes().list(project=project_id)
        while req is not None:
            res = req.execute()
            routes.extend(res.get("items", []))
            req = compute.routes().list_next(previous_request=req, previous_response=res)
    except HttpError as e:
        if not is_permission_error(e, json.loads(e.content.decode("utf-8")).get("error", {})):
            raise
        logger.warning(f"Could not list routes for project {project_id}; internet routing stays unknown - {e}")
        return []
    return routes


def transform_gcp_routes(routes: List[Dict], project_id: str) -> List[Dict]:
    """
    Flatten routes for loading. Next hops keep partial URIs, so the default internet gateway shows as
    `projects/<p>/global/gateways/default-internet-gateway`.

    :param routes: output of get_gcp_routes()
    :param project_id: The project ID that owns the routes
    :return: list of route dicts
    """
    def partial(uri: Optional[str]) -> Optional[str]:
        return _parse_compute_full_uri_to_partial_uri(uri) if uri else None

    return [
        {
            "id": f"projects/{project_id}/global/routes/{r['name']}",
            "name": r["name"],
            "project_id": project_id,
            "dest_range": r.get("destRange"),
            "priority": r.get("priority"),
            "tags": r.get("tags", []),
            "route_type": r.get("routeType"),
            "vpc_partial_uri": partial(r.get("network")),
            "next_hop_gateway": partial(r.get("nextHopGateway")),
            "next_hop_instance": partial(r.get("nextHopInstance")),
            "next_hop_ip": r.get("nextHopIp"),
            "next_hop_ilb": partial(r.get("nextHopIlb")),
            "next_hop_network": partial(r.get("nextHopNetwork")),
            "next_hop_peering": r.get("nextHopPeering"),
            "next_hop_vpn_tunnel": partial(r.get("nextHopVpnTunnel")),
        }
        for r in routes
        if r.get("name") and r.get("network")
    ]


@timeit
def load_gcp_routes(neo4j_session: neo4j.Session, routes: List[Dict], gcp_update_tag: int) -> None:
    """
    Ingest routes as (:GCPVpc)-[:RESOURCE]->(:GCPRoute).

    :param routes: output of transform_gcp_routes()
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    """
    query = """
    UNWIND $DictList AS item
    MERGE (vpc:GCPVpc{id: item.vpc_partial_uri})
    ON CREATE SET vpc.firstseen = timestamp(),
    vpc.partial_uri = item.vpc_partial_uri
    SET vpc.lastupdated = $gcp_update_tag

    MERGE (route:GCPRoute{id: item.id})
    ON CREATE SET route.firstseen = timestamp()
    SET route.name = item.name,
    route.project_id = item.project_id,
    route.dest_range = item.dest_range,
    route.priority = item.priority,
    route.tags = item.tags,
    route.route_type = item.route_type,
    route.network = item.vpc_partial_uri,
    route.next_hop_gateway = item.next_hop_gateway,
    route.next_hop_instance = item.next_hop_instance,
    route.next_hop_ip = item.next_hop_ip,
    route.next_hop_ilb = item.next_hop_ilb,
    route.next_hop_network = item.next_hop_network,
    route.next_hop_peering = item.next_hop_peering,
    route.next_hop_vpn_tunnel = item.next_hop_vpn_tunnel,
    route.region = 'global',
    route.lastupdated = $gcp_update_tag

    MERGE (vpc)-[r:RESOURCE]->(route)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, routes, gcp_update_tag=gcp_update_tag)


@timeit
def sync_gcp_routes(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """Sync VPC routes of a project; the exposure layers read the default internet gateway route."""
    routes = transform_gcp_routes(get_gcp_routes(project_id, compute), project_id)
    load_gcp_routes(neo4j_session, routes, gcp_update_tag)
    run_cleanup_job("gcp_compute_routes_cleanup.json", neo4j_session, common_job_parameters)


# Firewall policy rule fields naming sources the exposure layers do not resolve to address ranges.
_UNRESOLVED_POLICY_SOURCES = (
    "srcFqdns", "srcRegionCodes", "srcThreatIntelligences", "srcAddressGroups", "srcSecureTags", "srcNetworks",
)
_POLICY_TARGET_INSTANCES = "INSTANCES"
_INGRESS = "INGRESS"
_SECURE_TAG_INEFFECTIVE = "INEFFECTIVE"


@timeit
def get_gcp_effective_firewalls(project_id: str, network: str, compute: Resource) -> Optional[Dict]:
    """
    Firewall policies in force on one VPC network: hierarchical (org, then folders) and the global
    network firewall policy. Needs compute.networks.getEffectiveFirewalls (roles/viewer, roles/compute.viewer,
    roles/compute.networkViewer). Any API error returns None: the exposure layers then use VPC rules only.

    :param project_id: The project ID that owns the network
    :param network: The network name
    :param compute: The compute resource object created by googleapiclient.discovery.build()
    :return: https://cloud.google.com/compute/docs/reference/rest/v1/networks/getEffectiveFirewalls response
    """
    try:
        return compute.networks().getEffectiveFirewalls(project=project_id, network=network).execute()
    except HttpError as e:
        logger.warning(
            f"Could not get effective firewalls of network {network} in project {project_id}; "
            f"firewall policies are not evaluated for it - {e}",
        )
        return None


def _policy_rule_applies(rule: Dict, vpc_partial_uri: str) -> bool:
    """Enabled ingress rule aimed at VM instances of this network (secure tags, if any, still effective)."""
    if rule.get("direction") != _INGRESS or rule.get("disabled"):
        return False
    if (rule.get("targetType") or _POLICY_TARGET_INSTANCES) != _POLICY_TARGET_INSTANCES:
        return False
    networks = _partial_uris(rule.get("targetResources", []))
    if networks and vpc_partial_uri not in networks:
        return False
    tags = rule.get("targetSecureTags", [])
    return not tags or any(t.get("state") != _SECURE_TAG_INEFFECTIVE for t in tags)


def _policy_rule_row(policy: Dict, order: int, rule: Dict, vpc_partial_uri: str) -> Dict:
    match = rule.get("match", {})
    l4 = [{"IPProtocol": c.get("ipProtocol"), "ports": c.get("ports")} for c in match.get("layer4Configs", [])]
    return {
        "id": f"{vpc_partial_uri}/firewallPolicies/{policy.get('name')}/rules/{rule.get('priority')}",
        "vpc_partial_uri": vpc_partial_uri,
        "policy_name": policy.get("name"),
        "policy_short_name": policy.get("shortName") or policy.get("displayName"),
        "policy_type": policy.get("type"),
        "policy_order": order,
        "policy_priority": policy.get("priority"),
        "priority": rule.get("priority"),
        "action": rule.get("action"),
        "rule_name": rule.get("ruleName"),
        "entries": firewall_entry_strings(l4),
        "source_ranges": match.get("srcIpRanges", []),
        "network_context": match.get("srcNetworkContext") or match.get("srcNetworkType"),
        "other_sources": any(match.get(k) for k in _UNRESOLVED_POLICY_SOURCES),
        "target_service_accounts": rule.get("targetServiceAccounts", []),
        "target_secure_tags": [t.get("name") for t in rule.get("targetSecureTags", [])],
    }


def transform_gcp_firewall_policy_rules(response: Dict, vpc_partial_uri: str) -> List[Dict]:
    """
    Ingress rules of every firewall policy in force on a network, one row per (policy, rule).
    `policy_order` keeps the response order, the only record of which hierarchical policy is the org's
    and which are folders' (the API returns no level field).

    :param response: output of get_gcp_effective_firewalls(); VPC rules in it are ignored (synced separately)
    :param vpc_partial_uri: e.g. projects/p/global/networks/default
    :return: list of rule dicts for load_gcp_firewall_policy_rules()
    """
    return [
        _policy_rule_row(policy, order, rule, vpc_partial_uri)
        for order, policy in enumerate(response.get("firewallPolicys", []))
        for rule in policy.get("rules", [])
        if _policy_rule_applies(rule, vpc_partial_uri)
    ]


@timeit
def load_gcp_firewall_policy_rules(
    neo4j_session: neo4j.Session, rules: List[Dict], gcp_update_tag: int, project_id: str,
) -> None:
    """
    Ingest policy rules as (:GCPVpc)-[:RESOURCE]->(:GCPFirewallPolicyRule), one node per network so a
    rule's evaluation position travels with the network it applies to.

    :param rules: output of transform_gcp_firewall_policy_rules()
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    """
    query = """
    UNWIND $DictList AS item
    MATCH (:GCPProject{id: $ProjectId})-[:RESOURCE]->(vpc:GCPVpc{id: item.vpc_partial_uri})
    MERGE (rule:GCPFirewallPolicyRule{id: item.id})
    ON CREATE SET rule.firstseen = timestamp()
    SET rule += item {
        .policy_name, .policy_short_name, .policy_type, .policy_order, .policy_priority, .priority, .action,
        .rule_name, .entries, .source_ranges, .network_context, .other_sources, .target_service_accounts,
        .target_secure_tags
    },
    rule.network = item.vpc_partial_uri,
    rule.lastupdated = $gcp_update_tag

    MERGE (vpc)-[r:RESOURCE]->(rule)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $gcp_update_tag
    """
    load_graph_data(neo4j_session, query, rules, gcp_update_tag=gcp_update_tag, ProjectId=project_id)


@timeit
def sync_gcp_firewall_policies(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    vpcs: List[Dict],
    gcp_update_tag: int,
    common_job_parameters: Dict,
) -> None:
    """
    Firewall policy rules in force on each VPC of the project, one getEffectiveFirewalls call per network.

    ponytail: regional network firewall policies are not in this response (they need
    regionNetworkFirewallPolicies.getEffectiveFirewalls per region and network); their rules are not evaluated.
    """
    rules: List[Dict] = []
    for vpc in vpcs:
        response = get_gcp_effective_firewalls(project_id, vpc["name"], compute) or {}
        rules.extend(transform_gcp_firewall_policy_rules(response, vpc["partial_uri"]))
    load_gcp_firewall_policy_rules(neo4j_session, rules, gcp_update_tag, project_id)
    run_cleanup_job("gcp_compute_firewall_policy_rules_cleanup.json", neo4j_session, common_job_parameters)


def _zones_to_regions(zones: List[str]) -> List[Set]:
    """
    Return list of regions from the input list of zones
    :param zones: List of zones. This is the output from `get_zones_in_project()`.
    :return: List of regions available to the project
    """
    regions = set()
    for zone in zones:
        # Chop off the last 2 chars to turn the zone to a region
        region = zone["name"][:-2]  # type: ignore
        regions.add(region)
    return list(regions)  # type: ignore


def sync(
    neo4j_session: neo4j.Session,
    compute: Resource,
    project_id: str,
    gcp_update_tag: int,
    common_job_parameters: dict,
    regions: list,
) -> None:
    """
    Sync all objects that we need the GCP Compute resource object for.
    :param neo4j_session: The Neo4j session object
    :param compute: The GCP Compute resource object
    :param project_id: The project ID number to sync.
    :param project_id: The project ID number to sync.  See  the `projectId` field in
    https://cloud.google.com/resource-manager/reference/rest/v1/projects
    :param gcp_update_tag: The timestamp value to set our new Neo4j nodes with
    :param common_job_parameters: dict of other job parameters to pass to Neo4j
    :return: Nothing
    """
    tic = time.perf_counter()

    logger.info(f"Syncing Compute for project {project_id}, at {tic}")

    zones = get_zones_in_project(project_id, compute)
    # Only pull additional assets for this project if the Compute API is enabled
    if zones is None:
        return
    else:
        if regions:
            zones_list = []
            for zone in zones:
                if zone["name"][:-2] in regions:
                    zones_list.append(zone)
            zones = zones_list

        regions = _zones_to_regions(zones)
        vpcs = sync_gcp_vpcs(neo4j_session, compute, project_id, gcp_update_tag, common_job_parameters)

        sync_gcp_firewall_rules(
            neo4j_session,
            compute,
            project_id,
            gcp_update_tag,
            common_job_parameters,
        )
        sync_gcp_routes(neo4j_session, compute, project_id, gcp_update_tag, common_job_parameters)
        sync_gcp_firewall_policies(neo4j_session, compute, project_id, vpcs, gcp_update_tag, common_job_parameters)

        sync_gcp_subnets(
            neo4j_session,
            compute,
            project_id,
            regions,
            gcp_update_tag,
            common_job_parameters,
        )
        image_ids = images.sync_compute_images(
            neo4j_session,
            compute,
            project_id,
            gcp_update_tag,
            common_job_parameters,
        )
        sync_gcp_instances(
            neo4j_session,
            compute,
            project_id,
            zones,
            gcp_update_tag,
            common_job_parameters,
        )
        instance_groups.sync_managed_instance_groups(
            neo4j_session,
            compute,
            project_id,
            zones,
            regions,
            gcp_update_tag,
            common_job_parameters,
        )
        sync_gcp_forwarding_rules(
            neo4j_session,
            compute,
            project_id,
            regions,
            gcp_update_tag,
            common_job_parameters,
        )
        sync_compute_disks(
            neo4j_session,
            compute,
            project_id,
            zones,
            gcp_update_tag,
            common_job_parameters,
        )
        images.sync_referenced_compute_images(
            neo4j_session,
            compute,
            project_id,
            gcp_update_tag,
            image_ids,
        )
        images.cleanup_gcp_images(neo4j_session, common_job_parameters)
        sync_gcp_https_proxies(
            neo4j_session,
            compute,
            project_id,
            gcp_update_tag,
            common_job_parameters,
        )
        sync_gcp_ssl_proxies(
            neo4j_session,
            compute,
            project_id,
            gcp_update_tag,
            common_job_parameters,
        )

    toc = time.perf_counter()
    logger.info(f"Time to process Compute: {toc - tic:0.4f} seconds")
