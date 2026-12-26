import pytest

from cartography.intel.gcp import crm
from tests.integration.cartography.intel.gcp.common import sources

# Every project sync stamps the organization with its own update tag. Runs of several projects overlap, and the
# run with the older tag can write last.
SEED_TAG, OLDER_TAG, NEWER_TAG = 100, 200, 300
ORG_A, ORG_B = 'organizations/sc-a', 'organizations/sc-b'
FOLDER_A, FOLDER_B = 'folders/sc-a', 'folders/sc-b'
FOLDERS = [{'name': FOLDER_A, 'parent': ORG_A}, {'name': FOLDER_B, 'parent': ORG_A}]
PROJECT, SIBLING = 'proj-sc-1', 'proj-sc-2'


@pytest.fixture(autouse=True)
def _empty_graph(neo4j_session):
    yield
    neo4j_session.run("MATCH (n) DETACH DELETE n")


def _params(project, org, tag, workspace='ws-sc-1'):
    return {
        'UPDATE_TAG': tag, 'WORKSPACE_ID': workspace, 'GCP_ORGANIZATION_ID': org, 'GCP_PROJECT_ID': project,
        'LIMIT_SIZE': 1000,
    }


def _sync(neo4j_session, project, org, tag, workspace='ws-sc-1', folder=None):
    """One project's CRM stage, in the order start_gcp_ingestion runs it. The project sits in folder, else in org."""
    params = _params(project, org, tag, workspace)
    crm.load_gcp_organizations(neo4j_session, [{'name': org}], tag, params)
    crm.cleanup_gcp_organizations(neo4j_session, params)
    if folder:
        crm.load_gcp_folders(neo4j_session, FOLDERS, tag, params)
        crm.cleanup_gcp_folders(neo4j_session, params)
    parent = {'type': 'folder' if folder else 'organization', 'id': (folder or org).split('/')[1]}
    data = [{'projectId': project, 'projectNumber': '1', 'parent': parent}]
    crm.load_gcp_projects(neo4j_session, data, tag, params, None)
    crm.cleanup_gcp_projects(neo4j_session, params)


def test_organization_survives_an_older_run_stamping_it_before_the_cleanup(neo4j_session):
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG)
    _sync(neo4j_session, SIBLING, ORG_A, SEED_TAG)

    newer, older = _params(PROJECT, ORG_A, NEWER_TAG), _params(SIBLING, ORG_A, OLDER_TAG)
    crm.load_gcp_organizations(neo4j_session, [{'name': ORG_A}], NEWER_TAG, newer)
    crm.load_gcp_organizations(neo4j_session, [{'name': ORG_A}], OLDER_TAG, older)
    crm.cleanup_gcp_organizations(neo4j_session, newer)

    assert sources(neo4j_session, 'OWNER', ORG_A) == {'ws-sc-1'}
    assert sources(neo4j_session, 'OWNER', PROJECT) == {ORG_A}
    assert sources(neo4j_session, 'OWNER', SIBLING) == {ORG_A}


def test_moved_project_loses_only_its_own_links_to_the_old_organization(neo4j_session):
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG)
    _sync(neo4j_session, SIBLING, ORG_A, SEED_TAG)

    # The cleanup runs before the project load, so the old links go on the sync after the one that sees the move.
    _sync(neo4j_session, PROJECT, ORG_B, OLDER_TAG)
    _sync(neo4j_session, PROJECT, ORG_B, NEWER_TAG)

    assert sources(neo4j_session, 'OWNER', PROJECT) == {ORG_B}
    assert sources(neo4j_session, 'RESOURCE', PROJECT) == {ORG_B}
    assert sources(neo4j_session, 'OWNER', SIBLING) == {ORG_A}
    assert sources(neo4j_session, 'RESOURCE', SIBLING) == {ORG_A}


def test_link_another_workspace_still_uses_is_kept(neo4j_session):
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG)
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG, workspace='ws-sc-2')

    _sync(neo4j_session, PROJECT, ORG_B, OLDER_TAG)
    _sync(neo4j_session, PROJECT, ORG_B, NEWER_TAG)

    assert crm.read_project_organization_id(neo4j_session, 'ws-sc-2', PROJECT) == ORG_A
    assert sources(neo4j_session, 'OWNER', PROJECT) == {ORG_A, ORG_B}


def test_folder_survives_another_run_stamping_it_before_the_cleanup(neo4j_session):
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG, folder=FOLDER_A)
    _sync(neo4j_session, SIBLING, ORG_A, SEED_TAG, folder=FOLDER_A)

    newer, older = _params(PROJECT, ORG_A, NEWER_TAG), _params(SIBLING, ORG_A, OLDER_TAG)
    crm.load_gcp_folders(neo4j_session, FOLDERS, NEWER_TAG, newer)
    crm.load_gcp_folders(neo4j_session, FOLDERS, OLDER_TAG, older)
    crm.cleanup_gcp_folders(neo4j_session, newer)

    assert sources(neo4j_session, 'RESOURCE', PROJECT) == {FOLDER_A}
    assert sources(neo4j_session, 'RESOURCE', SIBLING) == {FOLDER_A}


def test_moved_project_loses_only_its_own_link_to_the_old_folder(neo4j_session):
    _sync(neo4j_session, PROJECT, ORG_A, SEED_TAG, folder=FOLDER_A)
    _sync(neo4j_session, SIBLING, ORG_A, SEED_TAG, folder=FOLDER_A)

    _sync(neo4j_session, PROJECT, ORG_A, NEWER_TAG, folder=FOLDER_B)

    assert sources(neo4j_session, 'RESOURCE', PROJECT) == {FOLDER_B}
    assert sources(neo4j_session, 'RESOURCE', SIBLING) == {FOLDER_A}
