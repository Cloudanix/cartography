from unittest.mock import MagicMock
from unittest.mock import patch

from cartography.intel.aws import kms
from cartography.intel.aws.kms import filter_live_kms_keys


def test_filter_live_kms_keys_skips_pending_deletion():
    keys = [
        {'KeyId': 'k-enabled', 'KeyState': 'Enabled'},
        {'KeyId': 'k-disabled', 'KeyState': 'Disabled'},
        {'KeyId': 'k-pending', 'KeyState': 'PendingDeletion'},
        {'KeyId': 'k-missing'},
    ]
    filtered = filter_live_kms_keys(keys)
    assert [k['KeyId'] for k in filtered] == ['k-enabled', 'k-disabled', 'k-missing']


def test_filter_live_kms_keys_empty():
    assert filter_live_kms_keys([]) == []


def _described_key(key_id, **fields):
    return {
        'KeyId': key_id, 'Arn': 'arn:aws:kms:eu-west-1:000000000000:key/' + key_id,
        'CreationDate': '2019-01-01', **fields,
    }


@patch.object(kms, 'load_graph_data')
def test_load_kms_keys_stores_the_key_type_and_algorithms(load_graph_data):
    keys = [
        _described_key(
            'k-rsa', KeySpec='RSA_2048', KeyUsage='SIGN_VERIFY', Origin='AWS_KMS',
            SigningAlgorithms=['RSASSA_PSS_SHA_512', 'RSASSA_PKCS1_V1_5_SHA_256', 'RSASSA_PSS_SHA_256'],
        ),
        _described_key('k-ml-dsa', KeySpec='ML_DSA_65', KeyUsage='SIGN_VERIFY', SigningAlgorithms=['ML_DSA_SHAKE_256']),
        _described_key('k-ecdh', KeySpec='ECC_NIST_P256', KeyUsage='KEY_AGREEMENT', KeyAgreementAlgorithms=['ECDH']),
        _described_key(
            'k-ml-kem', KeySpec='ML_KEM_768', KeyUsage='ENCAPSULATE_DECAPSULATE', EncapsulationAlgorithms=['ML_KEM'],
        ),
        _described_key('k-bare'),
    ]

    kms.load_kms_keys(MagicMock(), keys, '000000000000', 1)

    query, rows = load_graph_data.call_args.args[1:3]
    for assignment in (
        'kmskey.keyspec = k.KeySpec', 'kmskey.keyusage = k.KeyUsage', 'kmskey.origin = k.Origin',
        'kmskey.signingalgorithms = k.SigningAlgorithms', 'kmskey.encryptionalgorithms = k.EncryptionAlgorithms',
        'kmskey.keyagreementalgorithms = k.KeyAgreementAlgorithms',
        'kmskey.encapsulationalgorithms = k.EncapsulationAlgorithms',
    ):
        assert assignment in query
    # Set on every sync, not only when the node is created, so keys already in the graph get them too.
    assert 'kmskey.keyspec' not in query.split('SET kmskey.deletiondate')[0]
    by_id = {row['KeyId']: row for row in rows}
    # Sorted, so the stored list does not change when the API returns another order.
    assert by_id['k-rsa']['SigningAlgorithms'] == [
        'RSASSA_PKCS1_V1_5_SHA_256', 'RSASSA_PSS_SHA_256', 'RSASSA_PSS_SHA_512',
    ]
    assert by_id['k-ml-dsa']['KeySpec'] == 'ML_DSA_65'
    assert by_id['k-ecdh']['KeyAgreementAlgorithms'] == ['ECDH']
    assert by_id['k-ml-kem']['EncapsulationAlgorithms'] == ['ML_KEM']
    # A list the API did not return stays absent: the property is left unset, not stored as empty.
    assert 'EncryptionAlgorithms' not in by_id['k-rsa']
    assert not set(kms.KMS_ALGORITHM_LIST_FIELDS) & set(by_id['k-bare'])
