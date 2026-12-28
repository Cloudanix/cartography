from unittest.mock import MagicMock
from unittest.mock import patch

from cartography.intel.gcp import iam


@patch.object(iam, 'run_write_query')
def test_load_bindings_deleted_members_have_consolelink(mock_run_write_query):
    # Deleted members (deleted:group:..., deleted:user:..., deleted:domain:...) used to omit
    # "consolelink", making the attach_* helpers raise KeyError.
    # The attach_* writes go through run_write_query (managed tx + retry), so the query
    # parameters are asserted there rather than on a raw session.run.
    neo4j_session = MagicMock()
    bindings = [{
        'role': 'projects/p1/roles/custom1',
        'parent': 'project',
        'parent_id': 'p1',
        'members': [
            'deleted:group:grp@example.org?uid=123',
            'deleted:user:usr@example.org?uid=456',
            'deleted:domain:example.org?uid=789',
        ],
    }]

    iam.load_bindings(neo4j_session, bindings, 'p1', 'organizations/1', 12345, {'WORKSPACE_ID': 'ws-1'})

    consolelinks = [call.kwargs['ConsoleLink'] for call in mock_run_write_query.call_args_list]
    assert len(consolelinks) == 3
    assert all(link for link in consolelinks)


def test_organization_custom_roles_are_listed_for_folder_nested_projects():
    iam_client = MagicMock()
    iam_client.organizations.return_value.roles.return_value.list.return_value.execute.return_value = {
        'roles': [{'name': 'organizations/1/roles/custom'}],
    }
    iam_client.organizations.return_value.roles.return_value.list_next.return_value = None

    roles = iam.get_organization_custom_roles(iam_client, 'organizations/1')

    iam_client.organizations.return_value.roles.return_value.list.assert_called_once_with(
        parent='organizations/1', view='FULL',
    )
    assert roles == [{'name': 'organizations/1/roles/custom'}]


def test_folder_role_id_is_kept():
    assert iam.get_role_id('folders/9/roles/custom', 'p1', {'GCP_ORGANIZATION_ID': 'organizations/1'}) == (
        'folders/9/roles/custom'
    )


def test_gcp_service_account_managed_type():
    # Google default service accounts and service agents are provider-managed.
    assert iam._gcp_service_account_managed_type("project@appspot.gserviceaccount.com") == "predefined"
    assert iam._gcp_service_account_managed_type("123-compute@developer.gserviceaccount.com") == "predefined"
    assert iam._gcp_service_account_managed_type("123@cloudservices.gserviceaccount.com") == "predefined"
    assert iam._gcp_service_account_managed_type(
        "service-123@gcp-sa-pubsub.iam.gserviceaccount.com",
    ) == "predefined"
    # Customer-created service accounts live under "<project>.iam.gserviceaccount.com".
    assert iam._gcp_service_account_managed_type("my-sa@my-project.iam.gserviceaccount.com") == "custom"
    assert iam._gcp_service_account_managed_type("") == "custom"
    assert iam._gcp_service_account_managed_type(None) == "custom"


def test_classify_external_member_public_access():
    for public in ("allUsers", "allAuthenticatedUsers"):
        result = iam.classify_external_member(public, "my-project", frozenset())
        assert result == {"principal": public, "member_type": "public", "access_type": "ThirdParty"}


def test_classify_external_member_service_accounts():
    domains = frozenset()
    # Foreign-project SA is external.
    foreign = "serviceAccount:svc@other-project.iam.gserviceaccount.com"
    assert iam.classify_external_member(foreign, "my-project", domains) == {
        "principal": foreign, "member_type": "serviceaccount", "access_type": "ThirdParty",
    }
    # Same-project SA is internal.
    assert iam.classify_external_member(
        "serviceAccount:svc@my-project.iam.gserviceaccount.com", "my-project", domains,
    ) is None
    # Google-managed service agent is not a third party.
    assert iam.classify_external_member(
        "serviceAccount:service-123@gcp-sa-pubsub.iam.gserviceaccount.com", "my-project", domains,
    ) is None


def test_classify_external_member_sibling_project_service_account_is_cross_account():
    org_projects = frozenset({"my-project", "shared-svc"})
    sibling = "serviceAccount:svc@shared-svc.iam.gserviceaccount.com"
    assert iam.classify_external_member(sibling, "my-project", frozenset(), org_projects) == {
        "principal": sibling, "member_type": "serviceaccount", "access_type": "CrossAccount",
    }
    # A project outside the customer's org stays third party.
    foreign = "serviceAccount:svc@vendor-project.iam.gserviceaccount.com"
    assert iam.classify_external_member(foreign, "my-project", frozenset(), org_projects)["access_type"] == \
        "ThirdParty"


def test_load_bindings_labels_a_sibling_project_service_account_cross_account():
    neo4j_session = MagicMock()
    bindings = [{
        'role': 'projects/p1/roles/custom1', 'parent': 'project', 'parent_id': 'p1',
        'members': ['serviceAccount:svc@p2.iam.gserviceaccount.com'],
    }]
    with patch.object(iam, '_get_organization_domains', return_value=frozenset()), \
            patch.object(iam, '_get_organization_project_ids', return_value=frozenset({'p1', 'p2'})) as projects, \
            patch.object(iam, 'load_gcp_external_principal') as load_principal, \
            patch.object(iam, 'attach_project_role_to_service_account'):
        iam.load_bindings(neo4j_session, bindings, 'p1', 'organizations/1', 12345, {'WORKSPACE_ID': 'ws-1'})

    projects.assert_called_once_with(neo4j_session, 'organizations/1', 'ws-1')
    assert load_principal.call_args.args[2]['access_type'] == 'CrossAccount'


def test_classify_external_member_users_groups_domains():
    domains = frozenset({"customer.com"})
    # In-org user/group/domain are internal.
    assert iam.classify_external_member("user:alice@customer.com", "my-project", domains) is None
    assert iam.classify_external_member("group:team@customer.com", "my-project", domains) is None
    assert iam.classify_external_member("domain:customer.com", "my-project", domains) is None
    # Out-of-org are external.
    assert iam.classify_external_member("user:bob@vendor.com", "my-project", domains)["access_type"] == "ThirdParty"
    assert iam.classify_external_member("domain:vendor.com", "my-project", domains)["member_type"] == "domain"


def test_classify_external_member_ignores_deleted_and_blank():
    assert iam.classify_external_member("deleted:user:x@vendor.com?uid=1", "my-project", frozenset()) is None
    assert iam.classify_external_member("", "my-project", frozenset()) is None
    assert iam.classify_external_member("weirdmember", "my-project", frozenset()) is None


@patch.object(iam, '_get_organization_domains', return_value=frozenset({"customer.com"}))
@patch.object(iam, 'load_gcp_external_principal')
@patch.object(iam, 'run_write_query')
def test_load_bindings_emits_external_principals(mock_run_write_query, mock_load_ep, _mock_domains):
    neo4j_session = MagicMock()
    bindings = [{
        'role': 'projects/p1/roles/custom1',
        'parent': 'project',
        'parent_id': 'p1',
        'members': [
            'user:alice@customer.com',                               # internal -> skipped
            'user:bob@vendor.com',                                   # external
            'serviceAccount:svc@other-project.iam.gserviceaccount.com',  # external
            'allUsers',                                              # external public
        ],
    }]

    iam.load_bindings(neo4j_session, bindings, 'p1', 'organizations/1', 12345, {'WORKSPACE_ID': 'ws-1'})

    emitted = [call.args[2]["principal"] for call in mock_load_ep.call_args_list]
    assert emitted == ['user:bob@vendor.com', 'serviceAccount:svc@other-project.iam.gserviceaccount.com', 'allUsers']


def test_gcp_key_managed_type():
    assert iam._gcp_key_managed_type("SYSTEM_MANAGED") == "predefined"
    assert iam._gcp_key_managed_type("USER_MANAGED") == "custom"
    assert iam._gcp_key_managed_type(None) == "custom"


def test_gcp_key_display_name():
    sa = {"displayName": "gemini-user", "email": "gemini-user@p.iam.gserviceaccount.com"}
    assert iam._gcp_key_display_name(sa) == "gemini-user"
    assert iam._gcp_key_display_name({"email": "gemini-user@p.iam.gserviceaccount.com"}) == "gemini-user"
    assert iam._gcp_key_display_name({"id": "fallback-sa@p.iam.gserviceaccount.com"}) == "fallback-sa"
    assert iam._gcp_key_display_name({}) == ""


def test_transform_roles_sets_managed_type():
    common_job_parameters = {"GCP_ORGANIZATION_ID": "organizations/123"}
    predefined = iam.transform_roles(
        [{"name": "roles/viewer", "title": "Viewer"}], "project123", "predefined", common_job_parameters,
    )
    assert predefined[0]["managed_type"] == "predefined"
    assert predefined[0]["type"] == "predefined"

    custom = iam.transform_roles(
        [{"name": "projects/project123/roles/myrole", "title": "My Role"}], "project123", "custom", common_job_parameters,
    )
    assert custom[0]["managed_type"] == "custom"


def test_transform_service_accounts_sets_managed_type():
    accounts = [
        {
            "name": "projects/p/serviceAccounts/p@appspot.gserviceaccount.com",
            "email": "p@appspot.gserviceaccount.com",
            "uniqueId": "1",
        },
        {
            "name": "projects/p/serviceAccounts/my-sa@p.iam.gserviceaccount.com",
            "email": "my-sa@p.iam.gserviceaccount.com",
            "uniqueId": "2",
        },
    ]
    result = iam.transform_service_accounts(accounts, "p")
    assert result[0]["managed_type"] == "predefined"
    assert result[1]["managed_type"] == "custom"


def test_transform_api_keys_sets_custom():
    keys = [{"uid": "abc", "name": "projects/p/locations/global/keys/abc"}]
    result = iam.transform_api_keys(keys, "p")
    assert result[0]["managed_type"] == "custom"


def _domains_from(rows):
    neo4j_session = MagicMock()
    neo4j_session.execute_read.return_value = rows
    return iam._get_organization_domains(neo4j_session, 'p1', {'WORKSPACE_ID': 'ws', 'GCP_ORGANIZATION_ID': 'org'})


def test_organization_domains_come_from_display_name_and_directory_users():
    rows = [{
        'display_name': 'Customer.com', 'generated': False,
        'directory_emails': ['alice@customer.com', 'bob@customer-eu.com'],
    }]

    assert _domains_from(rows) == frozenset({'customer.com', 'customer-eu.com'})


def test_generated_organization_display_name_is_not_a_domain():
    # Projects without an organization get a Cloudanix-generated one; its name is not the customer's domain.
    rows = [{'display_name': 'cdx-generated.org', 'generated': True, 'directory_emails': []}]

    assert _domains_from(rows) == frozenset()


def test_display_name_that_is_not_a_domain_is_ignored():
    rows = [{'display_name': 'Customer Inc', 'generated': False, 'directory_emails': []}]

    assert _domains_from(rows) == frozenset()


def test_organization_domains_read_failure_treats_members_as_external():
    neo4j_session = MagicMock()
    neo4j_session.execute_read.side_effect = Exception("ServiceUnavailable")

    assert iam._get_organization_domains(
        neo4j_session, 'p1', {'WORKSPACE_ID': 'ws', 'GCP_ORGANIZATION_ID': 'org'},
    ) == frozenset()


def test_partner_user_stays_third_party_when_the_customer_also_granted_the_partner_domain():
    # A customer that granted domain:partner.com used to read partner.com as its own domain from the next sync on.
    organization_domains = _domains_from([
        {'display_name': 'customer.com', 'generated': False, 'directory_emails': ['alice@customer.com']},
    ])

    assert iam.classify_external_member('user:bob@partner.com', 'p1', organization_domains)['access_type'] \
        == 'ThirdParty'
    assert iam.classify_external_member('domain:partner.com', 'p1', organization_domains)['access_type'] \
        == 'ThirdParty'
    assert iam.classify_external_member('user:alice@customer.com', 'p1', organization_domains) is None


def test_organization_domains_are_unknown_without_an_owning_organization():
    # No owned organization above the project: nobody is internal.
    assert _domains_from([]) == frozenset()


def test_organization_domains_are_unknown_when_two_organizations_claim_the_project():
    rows = [
        {'id': 'organizations/1', 'display_name': 'customer.example', 'generated': False, 'directory_emails': []},
        {'id': 'organizations/2', 'display_name': 'partner.example', 'generated': False, 'directory_emails': []},
    ]

    assert _domains_from(rows) == frozenset()


def test_organization_domains_query_starts_from_the_project_not_the_first_organization():
    neo4j_session = MagicMock()
    neo4j_session.execute_read.return_value = []

    iam._get_organization_domains(neo4j_session, 'p1', {'WORKSPACE_ID': 'ws', 'GCP_ORGANIZATION_ID': 'org'})

    kwargs = neo4j_session.execute_read.call_args.kwargs
    assert kwargs['GCP_PROJECT_ID'] == 'p1'
    assert 'GCP_ORGANIZATION_ID' not in kwargs
