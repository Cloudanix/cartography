"""The node property inventory exports as uniqueId must hold the key the GCP audit scanner reports."""
from cartography.intel.gcp import cloud_logging
from cartography.intel.gcp import compute
from cartography.intel.gcp import crm
from cartography.intel.gcp import iam
from cartography.intel.gcp import loadbalancer
from tests.data.gcp.compute import VPC_SUBNET_RESPONSE

SA_NAME = "projects/p1/serviceAccounts/sa@p1.iam.gserviceaccount.com"


def test_project_unique_id_is_the_resource_name(mocker):
    write = mocker.patch.object(crm, "run_write_query")
    params = {"GCP_PROJECT_ID": "p1", "GCP_ORGANIZATION_ID": "organizations/1", "WORKSPACE_ID": "ws-1"}

    crm.load_gcp_projects(mocker.MagicMock(), [{"projectId": "p1", "projectNumber": "123"}], 1, params, None)

    assert "project.uniqueId = $UniqueId" in write.call_args.args[1]
    assert write.call_args.kwargs["UniqueId"] == "projects/p1"
    assert write.call_args.kwargs["ProjectId"] == "p1"


def test_service_account_key_keeps_the_api_resource_name(mocker):
    account = {"name": SA_NAME, "email": "sa@p1.iam.gserviceaccount.com", "uniqueId": "1"}
    client = mocker.MagicMock()
    keys = client.projects.return_value.serviceAccounts.return_value.keys.return_value
    keys.list.return_value.execute.return_value = {
        "keys": [{"name": f"{SA_NAME}/keys/abc", "keyType": "USER_MANAGED"}],
    }

    assert iam.get_service_account_keys(client, "p1", account, [])[0]["name"] == f"{SA_NAME}/keys/abc"


def test_subnet_id_uses_regions(mocker):
    mocker.patch.object(compute, "get_default_vpc", return_value=None)
    subnet = compute.transform_gcp_subnets(VPC_SUBNET_RESPONSE, "project-abc", None)[0]
    assert subnet["id"] == "projects/project-abc/regions/europe-west2/subnetworks/default"


def test_logging_metric_id_is_project_scoped(mocker):
    client = mocker.MagicMock()
    metrics = client.projects.return_value.metrics.return_value
    metrics.list.return_value.execute.return_value = {"metrics": [{"name": "audit/change-alert"}]}
    metrics.list_next.return_value = None

    assert cloud_logging.get_logging_metrics(client, "p1")[0]["id"] == "projects/p1/metrics/audit/change-alert"


def test_api_key_id_uses_the_project_id(mocker):
    load = mocker.patch.object(iam, "load_graph_data")
    keys = iam.transform_api_keys([{"uid": "uid-1", "name": "projects/123456789012/locations/global/keys/uid-1"}], "p1")
    iam.load_api_keys(mocker.MagicMock(), keys, "p1", 1)

    assert keys[0]["id"] == "projects/p1/locations/global/keys/uid-1"
    assert "apikey.uniqueId = key.id" in load.call_args.args[1]


def test_disk_id_uses_the_zone(mocker):
    client = mocker.MagicMock()
    disks = client.disks.return_value
    disks.list.return_value.execute.return_value = {"items": [{"name": "disk-1"}]}
    disks.list_next.return_value = None

    loaded = compute.get_compute_disks(client, "p1", [{"name": "us-central1-a"}], {})

    assert loaded[0]["id"] == "projects/p1/zones/us-central1-a/disks/disk-1"
    assert loaded[0]["region"] == "us-central1"


def test_instance_disks_link_to_the_loaded_disk_id():
    api = "https://www.googleapis.com/compute/v1/projects"
    instance = {
        "partial_uri": "projects/p1/zones/us-central1-a/instances/vm-1",
        "disks": [
            {"source": f"{api}/p1/zones/us-central1-a/disks/disk-1"},
            {"source": f"{api}/p1/regions/us-central1/disks/regional-1"},
            {"source": f"{api}/other/zones/us-central1-a/disks/disk-1"},
            {"type": "SCRATCH"},
        ],
    }

    assert compute._build_instance_disk_rows([instance], "p1") == [
        {"id": "projects/p1/zones/us-central1-a/disks/disk-1", "instance_id": instance["partial_uri"]},
    ]


def test_zonal_instance_group_id_uses_the_zone():
    groups = loadbalancer.transform_global_instance_groups([{"name": "ig-1"}], "p1", {"name": "us-central1-a"})
    assert groups[0]["id"] == "projects/p1/zones/us-central1-a/instanceGroups/ig-1"
