from unittest.mock import MagicMock, patch

from libraries.authlibrary import AuthLibrary

DEFAULT = "arn:aws:iam::123456789012:role/default"
REQUEST = "arn:aws:iam::123456789012:role/request"


def _creds():
    return {"Credentials": {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}}


def test_request_role_arn_wins_over_default():
    context = MagicMock(cross_account_role_arn=DEFAULT)
    with patch("libraries.authlibrary.boto3.client") as client:
        client.return_value.assume_role.return_value = _creds()
        auth = AuthLibrary(context)
        auth._get_cross_account_session(REQUEST)
        auth._get_cross_account_session(None)
    calls = client.return_value.assume_role.call_args_list
    assert [c.kwargs["RoleArn"] for c in calls] == [REQUEST, DEFAULT]
    assert all(c.kwargs["RoleSessionName"] == "cdx-cross-account-session-cartography" for c in calls)


def test_assume_role_passes_cdx_customer_assume_role_arn_and_customer_params():
    context = MagicMock(cross_account_role_arn=DEFAULT)
    auth = AuthLibrary(context)
    customer = {**_creds(), "Credentials": {**_creds()["Credentials"], "Expiration": "x"}}
    with patch.object(auth, "_get_cross_account_session") as get_session:
        get_session.return_value.client.return_value.assume_role.return_value = customer
        auth.assume_role(
            {
                "customer_role_arn": "arn:aws:iam::111111111111:role/c",
                "customer_role_session_name": "s",
                "customer_external_id": "e",
                "cdx_customer_assume_role_arn": REQUEST,
            }
        )
        get_session.assert_called_once_with(REQUEST)
        kwargs = get_session.return_value.client.return_value.assume_role.call_args.kwargs
    assert kwargs["RoleArn"] == "arn:aws:iam::111111111111:role/c"
    assert kwargs["ExternalId"] == "e"
