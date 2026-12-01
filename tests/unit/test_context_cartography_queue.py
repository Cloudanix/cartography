import json

import pytest

from utils.context import AppContext

CONFIG = json.dumps({
    "common": {
        "cartography": {
            "aws": {"queueUrl": {"us": "aws-us-queue", "in": "aws-in-queue", "mc1": "aws-mc1-queue"}},
            "azure": {"queueUrl": {"us": "azure-us-queue"}},
        },
    },
})


def _queue_for(monkeypatch, dc, cloud_type=None):
    if dc is None:
        monkeypatch.delenv("CDX_DC", raising=False)
    else:
        monkeypatch.setenv("CDX_DC", dc)
    if cloud_type is None:
        monkeypatch.delenv("CDX_CLOUD_TYPE", raising=False)
    else:
        monkeypatch.setenv("CDX_CLOUD_TYPE", cloud_type)

    context = AppContext()
    context.parse(CONFIG)
    return context.aws_cartography_queue_url


def test_in_reads_the_in_queue(monkeypatch):
    assert _queue_for(monkeypatch, "IN") == "aws-in-queue"


# MC1 is retired: even with a leftover "mc1" config key it reads the default queue.
@pytest.mark.parametrize("dc", ["US", "EW1", "MC1", None])
def test_every_other_dc_reads_the_us_queue(monkeypatch, dc):
    assert _queue_for(monkeypatch, dc) == "aws-us-queue"


@pytest.mark.parametrize("dc", ["US", "IN"])
def test_azure_reads_the_azure_queue(monkeypatch, dc):
    assert _queue_for(monkeypatch, dc, cloud_type="AZURE") == "azure-us-queue"
