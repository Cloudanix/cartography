import datetime
from importlib.resources import read_text

from cartography.graph.job import GraphJob
from cartography.intel.aws import iam
from tests.integration.cartography.intel.aws.common import create_test_org_account

TEST_UPDATE_TAG = 123456789
VENDOR = 'arn:aws:iam::999999999901:root'


def _role(account_id, access_type):
    return {
        'Arn': f'arn:aws:iam::{account_id}:role/vendor-access', 'RoleId': f'{account_id}-role',
        'CreateDate': datetime.datetime(2024, 1, 1), 'RoleName': 'vendor-access', 'Path': '/',
        'AssumeRolePolicyDocument': {'Statement': [{'Effect': 'Allow', 'Principal': {'AWS': VENDOR}}]},
        'ExternalAccountPrincipals': [
            {'principal': VENDOR, 'access_type': access_type, 'account_id': '999999999901', 'principal_type': 'AWS'},
        ],
    }


def test_external_principal_access_type_is_per_trusting_role(neo4j_session):
    # 999999999901 is inside the first tenant's organization and a third party to the second tenant.
    for workspace, account_id, access_type in (
        ('ep-ws1', 'ep-a1', 'CrossAccount'), ('ep-ws2', 'ep-b1', 'ThirdParty'),
    ):
        create_test_org_account(neo4j_session, workspace, f'{workspace}-org', account_id)
        iam.load_roles(neo4j_session, [_role(account_id, access_type)], account_id, TEST_UPDATE_TAG)

    trusts = {
        (r['role'], r['access_type'], r['principal_type']) for r in neo4j_session.run(
            """
            MATCH (role:AWSRole)-[t:TRUSTS_AWS_PRINCIPAL]->(:AWSExternalPrincipal{principal: $vendor})
            RETURN role.arn AS role, t.access_type AS access_type, t.principal_type AS principal_type
            """,
            vendor=VENDOR,
        )
    }
    assert trusts == {
        ('arn:aws:iam::ep-a1:role/vendor-access', 'CrossAccount', 'AWS'),
        ('arn:aws:iam::ep-b1:role/vendor-access', 'ThirdParty', 'AWS'),
    }
    # The shared node keeps only global facts, not the last tenant's verdict.
    node = neo4j_session.run(
        "MATCH (p:AWSExternalPrincipal{principal: $vendor}) "
        "RETURN p.access_type AS access_type, p.account_id AS account",
        vendor=VENDOR,
    ).single()
    assert (node['access_type'], node['account']) == (None, '999999999901')


def test_roles_cleanup_removes_a_removed_party_and_spares_other_tenants(neo4j_session):
    # Both tenants' roles trusted the same vendor on the previous sync. The first tenant then removed the vendor from
    # its role; the second tenant hasn't synced since.
    old_tag, new_tag = TEST_UPDATE_TAG, TEST_UPDATE_TAG + 1
    for workspace, account_id in (('ec-ws1', 'ec-a1'), ('ec-ws2', 'ec-b1')):
        create_test_org_account(neo4j_session, workspace, f'{workspace}-org', account_id)
        iam.load_roles(neo4j_session, [_role(account_id, 'ThirdParty')], account_id, old_tag)
    role = {**_role('ec-a1', 'ThirdParty'), 'ExternalAccountPrincipals': []}
    role['AssumeRolePolicyDocument'] = {
        'Statement': [{'Effect': 'Allow', 'Principal': {'Service': 'ec2.amazonaws.com'}}],
    }
    iam.load_roles(neo4j_session, [role], 'ec-a1', new_tag)

    # GraphJob directly, not run_cleanup_job: that one logs and swallows a failing statement.
    GraphJob.run_from_json(
        neo4j_session,
        read_text('cartography.data.jobs.cleanup', 'aws_import_roles_cleanup.json'),
        {
            'WORKSPACE_ID': 'ec-ws1', 'ORGANIZATION_ID': 'ec-ws1-org', 'AWS_ID': 'ec-a1',
            'UPDATE_TAG': new_tag, 'LIMIT_SIZE': 100,
        },
    )

    roles = {
        r['role'] for r in neo4j_session.run(
            """
            MATCH (a:AWSAccount)-[:RESOURCE]->(role:AWSRole)
                  -[:TRUSTS_AWS_PRINCIPAL]->(:AWSExternalPrincipal{principal: $vendor})
            WHERE a.id IN ['ec-a1', 'ec-b1']
            RETURN role.arn AS role
            """,
            vendor=VENDOR,
        )
    }
    assert roles == {'arn:aws:iam::ec-b1:role/vendor-access'}
    # The role itself and the shared vendor node stay.
    kept = neo4j_session.run(
        "MATCH (role:AWSRole{arn: $role}) MATCH (p:AWSExternalPrincipal{principal: $vendor}) RETURN count(*) AS n",
        role='arn:aws:iam::ec-a1:role/vendor-access', vendor=VENDOR,
    ).single()
    assert kept['n'] == 1
