import pytest

from cartography.intel.create_indexes import get_index_statements

# Labels written by hand-written MERGE loaders (not CartographyNodeSchema), so the
# auto-indexer never sees them. Their loaders look nodes up by id; without these
# lines every lookup scanned the whole label.
HAND_WRITTEN_LOADER_LABELS = [
    'EC2NetworkAcl',
    'EC2NetworkAclRule',
    'GitHubBranch',
    'GCPRoute',
    'GCPNetworkEndpointGroup',
    'GCPImage',
    'AzureLoadBalancerRule',
]


@pytest.mark.parametrize('label', HAND_WRITTEN_LOADER_LABELS)
def test_indexes_cypher_indexes_id_of_hand_written_loader_labels(label):
    assert f'CREATE INDEX IF NOT EXISTS FOR (n:{label}) ON (n.id);' in get_index_statements()
