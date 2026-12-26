import pytest

from cartography.intel.gcp import iam
from tests.integration.cartography.intel.gcp.common import seed_tenants
from tests.integration.cartography.intel.gcp.common import targets
from tests.integration.cartography.intel.gcp.common import tenant_params

# Predefined and organization custom roles are one node per organization, stamped with the tag of whichever
# project sync loaded them last. Tags are epoch seconds.
ORG = tenant_params()['GCP_ORGANIZATION_ID']
PREDEFINED, CUSTOM = f'{ORG}/roles/viewer', f'{ORG}/roles/custom'
DAY = 86400
NOW = 1_700_000_000


@pytest.fixture(autouse=True)
def _tenants(neo4j_session):
    seed_tenants(neo4j_session)
    yield
    neo4j_session.run("MATCH (n) DETACH DELETE n")


def _load(neo4j_session, tag, *role_ids):
    iam.load_sso_roles(neo4j_session, [{'id': role_id, 'name': role_id} for role_id in role_ids], ORG, tag)


def _cleanup(neo4j_session, tag):
    iam.cleanup_roles(neo4j_session, {**tenant_params(), 'UPDATE_TAG': tag})


@pytest.mark.parametrize('sibling_tag', [NOW - 5, NOW + 5])
def test_roles_a_sibling_sync_stamped_before_the_cleanup_are_kept(neo4j_session, sibling_tag):
    _load(neo4j_session, NOW, PREDEFINED)
    _load(neo4j_session, sibling_tag, PREDEFINED)

    _cleanup(neo4j_session, NOW)

    assert targets(neo4j_session, ORG, 'RESOURCE') == {PREDEFINED}


def test_custom_role_only_a_sibling_can_load_is_kept(neo4j_session):
    # Organization custom roles are listed only by projects directly under the organization.
    _load(neo4j_session, NOW - DAY // 2, PREDEFINED, CUSTOM)
    _load(neo4j_session, NOW, PREDEFINED)

    _cleanup(neo4j_session, NOW)

    assert targets(neo4j_session, ORG, 'RESOURCE') == {PREDEFINED, CUSTOM}


def test_role_no_sync_loaded_for_a_day_is_deleted(neo4j_session):
    _load(neo4j_session, NOW - DAY - 1, CUSTOM)
    _load(neo4j_session, NOW, PREDEFINED)

    _cleanup(neo4j_session, NOW)

    assert targets(neo4j_session, ORG, 'RESOURCE') == {PREDEFINED}
    assert neo4j_session.run("MATCH (n:GCPRole{id: $id}) RETURN count(n) AS n", id=CUSTOM).single()['n'] == 0
