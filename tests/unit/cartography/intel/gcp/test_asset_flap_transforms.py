"""Transforms that used to drop every row, which made inventory send the type key with 0 records."""

from cartography.intel.gcp import apigateway
from cartography.intel.gcp import cloudmonitoring
from cartography.intel.gcp import cloudrun
from cartography.intel.gcp import dns
from cartography.intel.gcp import pubsub


def test_pubsub_transforms_keep_every_row(mocker):
    mocker.patch.object(pubsub.gcp_console_link, "get_console_link", return_value="link")
    topics = pubsub.transform_topics([{"id": "projects/p1/topics/t1"}], "p1")
    subs = pubsub.transform_subscriptions([{"id": "projects/p1/subscriptions/s1"}], "p1")
    assert [t["topic_name"] for t in topics] == ["t1"]
    assert [s["subscription_name"] for s in subs] == ["s1"]


def test_dns_list_reads_managed_zones(mocker):
    client = mocker.MagicMock()
    client.managedZones.return_value.list.return_value.execute.return_value = {
        "managedZones": [{"name": "zone-1"}],
    }
    client.managedZones.return_value.list_next.return_value = None
    zones = dns.get_dns_zones(client, "p1", {})
    assert zones == [{"name": "zone-1"}]


def test_cloudrun_and_gateway_transforms_keep_every_row(mocker):
    mocker.patch.object(cloudrun.gcp_console_link, "get_console_link", return_value="link")
    mocker.patch.object(apigateway.gcp_console_link, "get_console_link", return_value="link")
    mocker.patch.object(cloudmonitoring.gcp_console_link, "get_console_link", return_value="link")

    configs = cloudrun.transform_configurations([{"metadata": {"name": "cfg"}}], "p1")
    mappings = cloudrun.transform_mappings([{"metadata": {"name": "map"}}], "p1")
    revisions = cloudrun.transform_revisions(
        [{"metadata": {"name": "rev", "labels": {"cloud.googleapis.com/location": "us-central1", "serving.knative.dev/route": "svc"}}}],
        "p1",
    )
    locations = apigateway.transform_locations([{"locationId": "us-central1", "name": "projects/p1/locations/us-central1"}], "p1")
    descriptors = cloudmonitoring.transform_metric_descriptors([{"name": "compute.googleapis.com/instance/cpu/utilization"}], "p1")

    assert [c["id"] for c in configs] == ["projects/p1/configurations/cfg"]
    assert [m["id"] for m in mappings] == ["projects/p1/domainmappings/map"]
    assert [r["id"] for r in revisions] == ["projects/p1/revisions/rev"]
    assert [loc["id"] for loc in locations] == ["us-central1"]
    assert [d["id"] for d in descriptors] == ["projects/p1/metricDescriptors/compute.googleapis.com/instance/cpu/utilization"]
