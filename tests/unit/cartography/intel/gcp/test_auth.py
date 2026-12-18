import logging

import pytest
from google.auth.exceptions import DefaultCredentialsError

from cartography.intel.gcp import auth

URL = 'https://token-service.example.com/token'


@pytest.mark.parametrize(
    'url', ['http://localhost:8080/token', 'https://localhost/token', 'https://127.0.0.1/t', 'http://example.com/t'],
)
def test_id_token_headers_skips_local_and_plain_http_urls(mocker, url):
    fetch = mocker.patch('cartography.intel.gcp.auth.id_token.fetch_id_token')

    assert auth.id_token_headers(url) == {}
    fetch.assert_not_called()


def test_id_token_headers_returns_bearer_token_for_the_url_audience(mocker):
    fetch = mocker.patch('cartography.intel.gcp.auth.id_token.fetch_id_token', return_value='signed-id-token')

    assert auth.id_token_headers(URL) == {'Authorization': 'Bearer signed-id-token'}
    assert fetch.call_args.args[1] == URL


def test_id_token_headers_fails_open_and_warns_without_google_credentials(mocker, caplog):
    mocker.patch('cartography.intel.gcp.auth.id_token.fetch_id_token', side_effect=DefaultCredentialsError('no creds'))

    with caplog.at_level(logging.WARNING, logger='cartography.intel.gcp.auth'):
        assert auth.id_token_headers(URL) == {}

    assert 'could not fetch an ID token' in caplog.text


def test_get_credentials_sends_the_id_token_to_the_token_service(mocker):
    mocker.patch('cartography.intel.gcp.auth.id_token.fetch_id_token', return_value='signed-id-token')
    post = mocker.patch('cartography.intel.gcp.auth.requests.post')
    post.return_value.status_code = 200
    post.return_value.json.return_value = {'accessToken': 'access-token'}

    creds = auth.AuthHelper().get_credentials(URL, 'sa@example.com')

    assert creds.token == 'access-token'
    assert post.call_args.args[0] == URL
    assert post.call_args.kwargs['headers'] == {'Authorization': 'Bearer signed-id-token'}
    assert post.call_args.kwargs['json']['accountEmail'] == 'sa@example.com'
