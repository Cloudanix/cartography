# https://google-auth.readthedocs.io/en/latest/user-guide.html#user-credentials
# https://google-auth.readthedocs.io/en/latest/reference/google.oauth2.service_account.html#google.oauth2.service_account.Credentials
import logging
import uuid
from typing import Dict
from urllib.parse import urlparse

import google.auth.transport.requests
import requests
from google.auth.exceptions import GoogleAuthError
from google.oauth2 import credentials
from google.oauth2 import id_token

logger = logging.getLogger(__name__)

LOCAL_HOSTS = ("localhost", "127.0.0.1")


def id_token_headers(url: str) -> Dict[str, str]:
    """Authorization header carrying a Google-signed ID token for ``url``.

    The token service can then require authenticated callers. The token's audience is the URL itself, as
    Cloud Run / Cloud Functions expect. The token comes from the runtime's credentials (the metadata server
    on GCP).

    :param url: the token service URL, used verbatim as the audience
    :return: ``{"Authorization": "Bearer <id token>"}``, or ``{}`` for a local dev URL or when no ID token
        can be fetched
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname in LOCAL_HOSTS:
        return {}  # local dev server: no Google identity, no auth
    try:
        token = id_token.fetch_id_token(google.auth.transport.requests.Request(), url)
    except GoogleAuthError as e:
        # Fail open on the caller side: the token service enforces authentication, so a request without the
        # header shows up there as a 403 instead of failing here.
        logger.warning(f"could not fetch an ID token for the token service: {type(e).__name__}")
        return {}
    return {"Authorization": f"Bearer {token}"}


class AuthHelper:

    def get_credentials(self, token_uri: str, account_email: str) -> credentials.Credentials:
        try:
            session_string = str(uuid.uuid4())

            scopes = [
                "https://www.googleapis.com/auth/cloudplatformorganizations",
                "https://www.googleapis.com/auth/cloudplatformorganizations.readonly",
                "https://www.googleapis.com/auth/cloudplatformfolders",
                "https://www.googleapis.com/auth/cloudplatformfolders.readonly",
                "https://www.googleapis.com/auth/cloud-platform",
                "https://www.googleapis.com/auth/cloud-platform.read-only",
                "https://www.googleapis.com/auth/cloudplatformprojects",
                "https://www.googleapis.com/auth/cloudplatformprojects.readonly",
                "https://www.googleapis.com/auth/compute",
                "https://www.googleapis.com/auth/compute.readonly",
                "https://www.googleapis.com/auth/cloudkms",
                "https://www.googleapis.com/auth/iam",
                "https://www.googleapis.com/auth/logging.read",
                "https://www.googleapis.com/auth/logging.admin",
                "https://www.googleapis.com/auth/monitoring",
                "https://www.googleapis.com/auth/monitoring.read",
                "https://www.googleapis.com/auth/sqlservice.admin",
                "https://www.googleapis.com/auth/devstorage.read_only",
                "https://www.googleapis.com/auth/ndev.clouddns.readonly",
                "https://www.googleapis.com/auth/cloudfunctions",
                "https://www.googleapis.com/auth/pubsub",
                "https://www.googleapis.com/auth/bigquery",
                "https://www.googleapis.com/auth/bigquery.readonly",
                "https://www.googleapis.com/auth/datastore",
            ]

            pload = {'sessionString': session_string, 'accountEmail': account_email, 'scopes': scopes}
            resp = requests.post(token_uri, json=pload, headers=id_token_headers(token_uri))
            if resp.status_code == requests.codes['ok']:
                output = resp.json()

                return credentials.Credentials(output['accessToken'])

            else:
                print(f'failed while getting access token: {resp.status_code}')
                raise Exception(f'failed while getting access token: {resp.status_code}')

        except (ConnectionError, ConnectionRefusedError) as e:
            print(f'failed to connect to token generator: {str(e)}')
            raise Exception(f'{e}')

        except Exception as e:
            print(f'Failed while getting access token: {str(e)}')
            raise Exception(f'{e}')
