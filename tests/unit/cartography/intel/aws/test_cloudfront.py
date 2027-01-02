from unittest.mock import MagicMock

from cartography.intel.aws import cloudfront
from cartography.intel.aws.cloudfront import origin_tls_facts
from cartography.intel.aws.cloudfront import transform_distribution


def _custom_origin(origin_id, policy, protocols):
    return {
        'Id': origin_id, 'DomainName': f'{origin_id}.example.com',
        'CustomOriginConfig': {
            'HTTPPort': 80, 'HTTPSPort': 443, 'OriginProtocolPolicy': policy,
            'OriginSslProtocols': {'Quantity': len(protocols), 'Items': protocols},
        },
    }


S3_ORIGIN = {'Id': 'S3-assets', 'DomainName': 'assets.s3.amazonaws.com', 'S3OriginConfig': {'OriginAccessIdentity': ''}}


def test_origin_tls_facts_is_the_sorted_set_over_custom_origins():
    origins = [
        _custom_origin('api', 'https-only', ['TLSv1.2']),
        _custom_origin('legacy', 'match-viewer', ['TLSv1.2', 'TLSv1', 'SSLv3']),
        _custom_origin('api-2', 'https-only', ['TLSv1.2']),
        S3_ORIGIN,
    ]

    assert origin_tls_facts(origins) == {
        'originProtocolPolicies': ['https-only', 'match-viewer'],
        'originSslProtocols': ['SSLv3', 'TLSv1', 'TLSv1.2'],
    }


def test_origin_tls_facts_without_a_custom_origin_is_unknown():
    unknown = {'originProtocolPolicies': None, 'originSslProtocols': None}

    assert origin_tls_facts([]) == unknown
    assert origin_tls_facts([S3_ORIGIN]) == unknown


def test_origin_tls_facts_custom_origin_without_ssl_protocols():
    # OriginSslProtocols is optional in CustomOriginConfig.
    origin = {'Id': 'web', 'CustomOriginConfig': {'OriginProtocolPolicy': 'http-only'}}

    assert origin_tls_facts([origin]) == {'originProtocolPolicies': ['http-only'], 'originSslProtocols': None}


def test_transform_distribution_adds_origin_tls_facts():
    distribution = {
        'Id': 'E1', 'ARN': 'arn:aws:cloudfront::111111111111:distribution/E1',
        'Origins': {'Quantity': 2, 'Items': [_custom_origin('api', 'https-only', ['TLSv1.2']), S3_ORIGIN]},
    }

    (transformed,) = transform_distribution([distribution])

    assert transformed['originProtocolPolicies'] == ['https-only']
    assert transformed['originSslProtocols'] == ['TLSv1.2']
    assert transformed['s3BucketNames'] == ['assets']


def test_load_cloudfront_distributions_stores_the_tls_settings():
    tx = MagicMock()

    cloudfront._load_cloudfront_distributions_tx(tx, [], '111111111111', 1, 'ws')

    query = tx.run.call_args.args[0]
    for assignment in (
        'distribution.viewer_minimum_protocol_version = record.ViewerCertificate.MinimumProtocolVersion',
        'distribution.viewer_ssl_support_method = record.ViewerCertificate.SSLSupportMethod',
        'distribution.origin_protocol_policies = record.originProtocolPolicies',
        'distribution.origin_ssl_protocols = record.originSslProtocols',
    ):
        assert assignment in query
    # Set on every sync, not only when the node is created.
    assert 'viewer_minimum_protocol_version' not in query.split('SET distribution.lastupdated')[0]
