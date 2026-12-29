import cartography.intel.aws.elasticsearch
from tests.data.aws.elasticsearch import DESCRIBE_INSTANCE_RESPONSE
TEST_UPDATE_TAG = 123456789


def test_load_es_reserved_instance_data(neo4j_session):
    _ensure_local_neo4j_has_test_es_reserved_instance_data(neo4j_session)
    expected_nodes = {
        "arn:aws:es:us-east-1:123456789:reserved-instances/my-reservation",
    }
    nodes = neo4j_session.run(
        """
        MATCH (n:AWSESReservedInstance) RETURN n.id;
        """,
    )
    actual_nodes = {n['n.id'] for n in nodes}
    assert actual_nodes == expected_nodes


def _ensure_local_neo4j_has_test_es_reserved_instance_data(neo4j_session):
    cartography.intel.aws.elasticsearch.load_elasticsearch_reserved_instances(
        neo4j_session,
        DESCRIBE_INSTANCE_RESPONSE,
        '123456789012',
        TEST_UPDATE_TAG,
    )


def test_load_es_domains_stores_the_policy_and_login_settings(neo4j_session):
    policy = '{"Statement": []}'
    neo4j_session.run("MERGE (:AWSAccount{id: '777777777773'})")

    cartography.intel.aws.elasticsearch._load_es_domains(
        neo4j_session,
        [
            {
                'DomainId': 'esx-login', 'ServiceSoftwareOptions': {}, 'AccessPolicies': policy,
                'AdvancedSecurityOptions': {'Enabled': True, 'AnonymousAuthEnabled': False},
            },
            {'DomainId': 'esx-unknown', 'ServiceSoftwareOptions': {}},
        ],
        '777777777773',
        TEST_UPDATE_TAG,
        'ws-esx',
    )

    rows = neo4j_session.run(
        "MATCH (es:ESDomain) WHERE es.id STARTS WITH 'esx' RETURN es.id AS id, es.access_policies AS policy, "
        "es.advanced_security_options_enabled AS login, "
        "es.advanced_security_options_anonymous_auth_enabled AS anonymous",
    )
    assert {(r['id'], r['policy'], r['login'], r['anonymous']) for r in rows} == {
        ('esx-login', policy, True, False), ('esx-unknown', None, None, None),
    }
