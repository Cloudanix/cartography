import pytest

from cartography.intel.gcp import apigateway
from cartography.intel.gcp import crm
from cartography.intel.gcp import iam
from cartography.util import run_cleanup_job

TEST_UPDATE_TAG = 123456789
# Two customers, each a workspace -> organization -> project chain.
TENANT, OTHER_TENANT = 'a', 'b'


def _params(tenant):
    return {
        'UPDATE_TAG': TEST_UPDATE_TAG, 'WORKSPACE_ID': f'ws-iamt-{tenant}', 'GCP_ORGANIZATION_ID': f'org-iamt-{tenant}',
        'GCP_PROJECT_ID': f'proj-iamt-{tenant}', 'LIMIT_SIZE': 1000,
    }


def _seed(neo4j_session):
    for tenant in (TENANT, OTHER_TENANT):
        params = _params(tenant)
        neo4j_session.run(
            """
            MERGE (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(org:GCPOrganization{id: $GCP_ORGANIZATION_ID})
                -[:OWNER]->(project:GCPProject{id: $GCP_PROJECT_ID})
            // The project's parent in the resource hierarchy, as crm writes it.
            MERGE (org)-[:RESOURCE]->(project)
            MERGE (org)-[:RESOURCE]->(:GCPRole{id: $GCP_ORGANIZATION_ID + '/roles/viewer', name: 'roles/viewer'})
            """,
            **params,
        )


def _rows(neo4j_session, query, **kwargs):
    return {tuple(r.values()) for r in neo4j_session.run(query, **kwargs)}


def _bind(neo4j_session, tenant, members, role='roles/viewer', update_tag=TEST_UPDATE_TAG):
    params = _params(tenant)
    parent_id = f"projects/{params['GCP_PROJECT_ID']}"
    bindings = [{'role': role, 'members': members, 'parent': 'project', 'parent_id': parent_id}]
    iam.load_bindings(
        neo4j_session, bindings, params['GCP_PROJECT_ID'], params['GCP_ORGANIZATION_ID'], update_tag, params,
    )


def _set_organization_domain(neo4j_session, tenant, domain, directory_user=None):
    # GCP names an organization after its primary domain; a Workspace directory user carries its customer id.
    params = _params(tenant)
    neo4j_session.run(
        "MATCH (org:GCPOrganization{id: $org}) SET org.displayname = $domain, org.directory_customer_id = $customer",
        org=params['GCP_ORGANIZATION_ID'], domain=domain, customer=f'C-{tenant}',
    )
    if directory_user:
        neo4j_session.run(
            "MATCH (org:GCPOrganization{id: $org}) "
            "MERGE (org)-[:RESOURCE]->(:GCPUser:GCPPrincipal{id: $email, email: $email, customerId: $customer})",
            org=params['GCP_ORGANIZATION_ID'], email=directory_user, customer=f'C-{tenant}',
        )


def test_organization_domains_are_the_syncing_orgs_only(neo4j_session):
    _seed(neo4j_session)
    _set_organization_domain(neo4j_session, TENANT, 'a-iamt.example', directory_user='carol@a-eu-iamt.example')
    _set_organization_domain(neo4j_session, OTHER_TENANT, 'b-iamt.example', directory_user='dan@b-eu-iamt.example')
    # The other customer granted its partner's domain a role.
    _bind(neo4j_session, OTHER_TENANT, ['domain:partner-iamt.example'])

    params = _params(TENANT)
    assert iam._get_organization_domains(neo4j_session, params['GCP_PROJECT_ID'], params) == frozenset(
        {'a-iamt.example', 'a-eu-iamt.example'},
    )

    # So a partner user in this customer's policy is third party, whatever other tenants granted.
    _bind(neo4j_session, TENANT, ['user:bob@partner-iamt.example', 'user:alice@a-iamt.example'])
    assert _rows(
        neo4j_session,
        "MATCH (:GCPRole{id: $role})-[:TRUSTS_GCP_PRINCIPAL]->(ep:GCPExternalPrincipal) RETURN ep.principal",
        role=f"{_params(TENANT)['GCP_ORGANIZATION_ID']}/roles/viewer",
    ) == {('user:bob@partner-iamt.example',)}


def test_a_granted_partner_domain_stays_third_party_on_the_next_sync(neo4j_session):
    # load_bindings writes a GCPDomain for every domain: member; that must not make the partner internal.
    _seed(neo4j_session)
    _set_organization_domain(neo4j_session, TENANT, 'a-iamt.example')
    params = _params(TENANT)
    partner = ['domain:partner-iamt.example', 'user:bob@partner-iamt.example']
    # Each pass is a full sync: its own tag, then cleanup. eve is revoked before the second pass.
    for update_tag, members in (
        (TEST_UPDATE_TAG + 1, partner + ['user:eve@other-iamt.example']),
        (TEST_UPDATE_TAG + 2, partner),
    ):
        _bind(neo4j_session, TENANT, members, update_tag=update_tag)
        iam.cleanup_policy_binding(neo4j_session, {**params, 'UPDATE_TAG': update_tag})

    # The module's graph is shared: an earlier test's directory user may add its domain, so check only the partner.
    domains = iam._get_organization_domains(neo4j_session, params['GCP_PROJECT_ID'], params)
    assert 'a-iamt.example' in domains
    assert 'partner-iamt.example' not in domains
    # Only the second pass's edges remain: refreshed with its tag, and the revoked member is gone.
    assert _rows(
        neo4j_session,
        "MATCH (:GCPRole{id: $role})-[t:TRUSTS_GCP_PRINCIPAL{account_id: $project}]->(ep:GCPExternalPrincipal) "
        "RETURN ep.principal, t.access_type, t.lastupdated",
        role=f"{params['GCP_ORGANIZATION_ID']}/roles/viewer", project=params['GCP_PROJECT_ID'],
    ) == {
        ('domain:partner-iamt.example', 'ThirdParty', TEST_UPDATE_TAG + 2),
        ('user:bob@partner-iamt.example', 'ThirdParty', TEST_UPDATE_TAG + 2),
    }


ORDER_WORKSPACE, ORDER_PROJECT = 'ws-iamt-order', 'proj-iamt-order'
CUSTOMER_ORG = {
    'name': 'organizations/iamt-customer', 'displayName': 'customer-iamt.example', 'lifecycleState': 'ACTIVE',
    'owner': {'directoryCustomerId': 'C-iamt-customer'},
}
PARTNER_ORG = {
    'name': 'organizations/iamt-partner', 'displayName': 'partner-iamt.example', 'lifecycleState': 'ACTIVE',
    'owner': {'directoryCustomerId': 'C-iamt-partner'},
}


def _delete_order_fixture(neo4j_session):
    neo4j_session.run(
        "MATCH (n) WHERE n.id IN [$ws, $project, 'folders/iamt-eng'] OR n.id STARTS WITH 'organizations/iamt-' "
        "DETACH DELETE n",
        ws=ORDER_WORKSPACE, project=ORDER_PROJECT,
    )


def _sync_crm(neo4j_session, organizations, project_parent):
    # Real crm loaders: GCP_ORGANIZATION_ID is the first visible organization, as in sync_gcp_organizations.
    params = {
        'UPDATE_TAG': TEST_UPDATE_TAG, 'WORKSPACE_ID': ORDER_WORKSPACE, 'LIMIT_SIZE': 1000,
        'GCP_ORGANIZATION_ID': organizations[0]['name'], 'GCP_PROJECT_ID': ORDER_PROJECT,
    }
    crm.load_gcp_organizations(neo4j_session, organizations, TEST_UPDATE_TAG, params)
    crm.load_gcp_folders(
        neo4j_session,
        [{
            'name': 'folders/iamt-eng', 'parent': CUSTOMER_ORG['name'], 'displayName': 'eng',
            'lifecycleState': 'ACTIVE',
        }],
        TEST_UPDATE_TAG, params,
    )
    project = {
        'projectId': ORDER_PROJECT, 'projectNumber': '1', 'name': ORDER_PROJECT, 'lifecycleState': 'ACTIVE',
        'parent': project_parent,
    }
    crm.load_gcp_projects(neo4j_session, [project], TEST_UPDATE_TAG, params, None)
    neo4j_session.run(
        "MATCH (org:GCPOrganization{id: $org}) MERGE (org)-[:RESOURCE]->(:GCPRole{id: $org + '/roles/viewer'})",
        org=params['GCP_ORGANIZATION_ID'],
    )
    return params


@pytest.mark.parametrize('organizations', [[PARTNER_ORG, CUSTOMER_ORG], [CUSTOMER_ORG, PARTNER_ORG]])
def test_organization_domains_follow_the_projects_own_organization_in_either_order(neo4j_session, organizations):
    # The project sits in a folder of the customer's organization; the partner's organization is also visible.
    try:
        params = _sync_crm(neo4j_session, organizations, {'type': 'folder', 'id': 'iamt-eng'})

        assert iam._get_organization_domains(neo4j_session, ORDER_PROJECT, params) == frozenset(
            {'customer-iamt.example'},
        )

        bindings = [{
            'role': 'roles/viewer', 'members': ['user:bob@partner-iamt.example', 'user:alice@customer-iamt.example'],
            'parent': 'project', 'parent_id': f'projects/{ORDER_PROJECT}',
        }]
        iam.load_bindings(
            neo4j_session, bindings, ORDER_PROJECT, params['GCP_ORGANIZATION_ID'], TEST_UPDATE_TAG, params,
        )
        assert _rows(
            neo4j_session,
            "MATCH (:GCPRole)-[:TRUSTS_GCP_PRINCIPAL{account_id: $project}]->(ep:GCPExternalPrincipal) "
            "RETURN ep.principal",
            project=ORDER_PROJECT,
        ) == {('user:bob@partner-iamt.example',)}
    finally:
        _delete_order_fixture(neo4j_session)


def test_organization_domains_are_unknown_when_the_projects_organization_is_not_this_workspaces(neo4j_session):
    # The project's parent is an organization the credentials cannot see: no domain is trusted.
    try:
        params = _sync_crm(neo4j_session, [PARTNER_ORG], {'type': 'organization', 'id': 'iamt-unseen'})

        assert iam._get_organization_domains(neo4j_session, ORDER_PROJECT, params) == frozenset()
    finally:
        _delete_order_fixture(neo4j_session)


def _service_account(tenant):
    return f"svc@{_params(tenant)['GCP_PROJECT_ID']}.iam.gserviceaccount.com"


def test_binding_to_another_tenants_service_account_writes_nothing_on_it(neo4j_session):
    _seed(neo4j_session)
    for tenant in (TENANT, OTHER_TENANT):
        email = _service_account(tenant)
        iam.load_service_accounts(
            neo4j_session, [{'id': email, 'email': email, 'name': email, 'displayName': 'svc'}],
            _params(tenant)['GCP_PROJECT_ID'], TEST_UPDATE_TAG,
        )
    project = _params(TENANT)['GCP_PROJECT_ID']
    custom_role = f'projects/{project}/roles/custom'
    neo4j_session.run(
        "MATCH (p:GCPProject{id: $p}) MERGE (p)-[:RESOURCE]->(:GCPRole{id: $r})", p=project, r=custom_role,
    )
    members = [f'serviceAccount:{_service_account(TENANT)}', f'serviceAccount:{_service_account(OTHER_TENANT)}']

    # This customer grants a predefined and a project custom role to its own and the other customer's SA.
    _bind(neo4j_session, TENANT, members)
    _bind(neo4j_session, TENANT, members, role=custom_role)

    assert _rows(
        neo4j_session,
        "MATCH (sa:GCPServiceAccount)-[:ASSUME_ROLE]->(r:GCPRole) WHERE sa.id IN $sas RETURN sa.id, r.id",
        sas=[_service_account(TENANT), _service_account(OTHER_TENANT)],
    ) == {
        (_service_account(TENANT), f"{_params(TENANT)['GCP_ORGANIZATION_ID']}/roles/viewer"),
        (_service_account(TENANT), custom_role),
    }
    assert _rows(
        neo4j_session, "MATCH (sa:GCPServiceAccount{id: $sa}) RETURN sa.isDeleted", sa=_service_account(OTHER_TENANT),
    ) == {(None,)}
    # The grant to the foreign SA is still visible to this customer, as an external principal.
    assert (f'serviceAccount:{_service_account(OTHER_TENANT)}',) in _rows(
        neo4j_session,
        "MATCH (:GCPRole{id: $r})-[:TRUSTS_GCP_PRINCIPAL]->(ep:GCPExternalPrincipal) RETURN ep.principal",
        r=custom_role,
    )


def _load_project(neo4j_session, workspace, organization, project):
    # The real crm loaders: they link the workspace to the organization and record which workspace syncs the project.
    params = {
        'UPDATE_TAG': TEST_UPDATE_TAG, 'WORKSPACE_ID': workspace, 'GCP_ORGANIZATION_ID': organization,
        'GCP_PROJECT_ID': project, 'LIMIT_SIZE': 1000,
    }
    crm.load_gcp_organizations(neo4j_session, [{'name': organization}], TEST_UPDATE_TAG, params)
    crm.load_gcp_projects(
        neo4j_session, [{'projectId': project, 'projectNumber': '1'}], TEST_UPDATE_TAG, params, None,
    )
    return params


def test_own_projects_in_another_organization_are_cross_account_and_a_partners_stay_third_party(neo4j_session):
    # The second project's credentials can't list organizations, so crm put it under a generated one.
    listed = _load_project(neo4j_session, 'ws-iamt-two', 'organizations/iamt-two-real', 'proj-iamt-two-listed')
    unlisted = _load_project(neo4j_session, 'ws-iamt-two', 'organizations/iamt-two-generated', 'proj-iamt-two-unlisted')
    # The credentials also see a partner's organization. The partner is another customer, syncing its own project.
    partner = _load_project(
        neo4j_session, 'ws-iamt-two-partner', 'organizations/iamt-two-partner', 'proj-iamt-two-partner',
    )
    crm.load_gcp_organizations(neo4j_session, [{'name': partner['GCP_ORGANIZATION_ID']}], TEST_UPDATE_TAG, listed)

    def service_account(params):
        return f"serviceAccount:svc@{params['GCP_PROJECT_ID']}.iam.gserviceaccount.com"

    for syncing, sibling in ((listed, unlisted), (unlisted, listed)):
        project = syncing['GCP_PROJECT_ID']
        role = f'projects/{project}/roles/custom'
        neo4j_session.run(
            "MATCH (p:GCPProject{id: $p}) MERGE (p)-[:RESOURCE]->(:GCPRole{id: $r})", p=project, r=role,
        )
        bindings = [{
            'role': role, 'members': [service_account(sibling), service_account(partner)],
            'parent': 'project', 'parent_id': f'projects/{project}',
        }]
        iam.load_bindings(
            neo4j_session, bindings, project, syncing['GCP_ORGANIZATION_ID'], TEST_UPDATE_TAG, syncing,
        )

        assert _rows(
            neo4j_session,
            "MATCH (:GCPRole{id: $r})-[t:TRUSTS_GCP_PRINCIPAL]->(ep:GCPExternalPrincipal) "
            "RETURN ep.principal, t.access_type",
            r=role,
        ) == {(service_account(sibling), 'CrossAccount'), (service_account(partner), 'ThirdParty')}


def test_shared_principals_keep_tenant_facts_on_the_tenants_edges(neo4j_session):
    _seed(neo4j_session)
    # A consultant both customers grant a role to: one GCPUser node for both tenants.
    for tenant in (TENANT, OTHER_TENANT):
        _bind(neo4j_session, tenant, ['user:consultant@shared-iamt.example'])

    # The console link names a project, so it is per tenant and lives on the tenant's edge.
    assert _rows(
        neo4j_session,
        """
        MATCH (org:GCPOrganization)-[r:RESOURCE]->(u:GCPUser{id: 'consultant@shared-iamt.example'})
        RETURN org.id, r.consolelink CONTAINS ('project=proj-iamt-' + right(org.id, 1)), u.consolelink
        """,
    ) == {
        (_params(TENANT)['GCP_ORGANIZATION_ID'], True, None),
        (_params(OTHER_TENANT)['GCP_ORGANIZATION_ID'], True, None),
    }


def test_shared_external_principal_keeps_the_granting_project_on_the_edge(neo4j_session):
    _seed(neo4j_session)
    for tenant in (TENANT, OTHER_TENANT):
        _bind(neo4j_session, tenant, ['user:bob@vendor-iamt.example'])

    # The granting project is on each tenant's trust edge, never on the shared external principal.
    assert _rows(
        neo4j_session,
        """
        MATCH (role:GCPRole)-[r:TRUSTS_GCP_PRINCIPAL]->(ep:GCPExternalPrincipal)
        WHERE ep.principal = 'user:bob@vendor-iamt.example'
        RETURN role.id, r.account_id, r.access_type, ep.account_id
        """,
    ) == {
        (f"{_params(t)['GCP_ORGANIZATION_ID']}/roles/viewer", _params(t)['GCP_PROJECT_ID'], 'ThirdParty', None)
        for t in (TENANT, OTHER_TENANT)
    }


def test_policy_members_link_only_the_orgs_own_principals(neo4j_session):
    _seed(neo4j_session)
    for tenant in (TENANT, OTHER_TENANT):
        email = _service_account(tenant)
        iam.load_service_accounts(
            neo4j_session, [{'id': email, 'email': email, 'name': email, 'displayName': 'svc'}],
            _params(tenant)['GCP_PROJECT_ID'], TEST_UPDATE_TAG,
        )
    api_id = 'projects/proj-iamt-a/locations/global/apis/api-iamt'
    neo4j_session.run(
        "MATCH (p:GCPProject{id: $p}) MERGE (p)-[:HAS_API_ENABLED]->(:GCPAPI{id: $id})",
        p=_params(TENANT)['GCP_PROJECT_ID'], id=api_id,
    )
    # This customer's API policy names its own service account and the other customer's.
    api = {'id': api_id, 'entities': [{'email': _service_account(TENANT)}, {'email': _service_account(OTHER_TENANT)}]}

    apigateway.load_apis_entity_relation(neo4j_session, api, TEST_UPDATE_TAG, _params(TENANT))

    assert _rows(
        neo4j_session, "MATCH (p:GCPPrincipal)-[:USES]->(:GCPAPI{id: $id}) RETURN p.id", id=api_id,
    ) == {(_service_account(TENANT),)}


def test_stale_trust_edges_are_cleaned_per_project_and_principals_swept(neo4j_session):
    _seed(neo4j_session)
    vendor = 'user:carol@vendor2-iamt.example'
    for tenant in (TENANT, OTHER_TENANT):
        _bind(neo4j_session, tenant, [vendor])

    def trusting_roles():
        return _rows(
            neo4j_session,
            "MATCH (role:GCPRole)-[:TRUSTS_GCP_PRINCIPAL]->(:GCPExternalPrincipal{principal: $p}) RETURN role.id",
            p=vendor,
        )

    def clean(tenant):
        # The next sync of the tenant no longer finds the grant.
        run_cleanup_job(
            'gcp_iam_policy_binding_cleanup.json', neo4j_session,
            {**_params(tenant), 'UPDATE_TAG': TEST_UPDATE_TAG + 1},
        )

    clean(TENANT)
    # Only this tenant's grant goes; the other tenant still trusts the shared principal.
    assert trusting_roles() == {(f"{_params(OTHER_TENANT)['GCP_ORGANIZATION_ID']}/roles/viewer",)}

    clean(OTHER_TENANT)
    assert trusting_roles() == set()
    assert _rows(
        neo4j_session, "MATCH (ep:GCPExternalPrincipal{principal: $p}) RETURN ep.principal", p=vendor,
    ) == set()
