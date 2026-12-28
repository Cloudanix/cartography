"""Credentials of a scan request that arrive as HTTP headers, carried in the message as message["headers"]."""

HEADER_AWS_EXTERNAL_ID = "x-cloudanix-aws-external-id"
HEADER_AWS_EXTERNAL_ROLE_ARN = "x-cloudanix-aws-external-role-arn"
HEADER_AWS_CDX_CUSTOMER_ASSUME_ROLE_ARN = "x-cloudanix-aws-cdx-customer-assume-role-arn"
HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ID = "x-cloudanix-aws-logging-account-external-id"
HEADER_AWS_LOGGING_ACCOUNT_EXTERNAL_ROLE_ARN = "x-cloudanix-aws-logging-account-external-role-arn"
HEADER_AWS_LOGGING_ACCOUNT_CDX_CUSTOMER_ASSUME_ROLE_ARN = (
    "x-cloudanix-aws-logging-account-cdx-customer-assume-role-arn"
)
HEADER_AZURE_AUTH_MODE = "x-cloudanix-azure-auth-mode"
HEADER_AZURE_REFRESH_TOKEN = "x-cloudanix-azure-refresh-token"
HEADER_GCP_ACCOUNT_EMAIL = "x-cloudanix-gcp-account-email"
HEADER_GITHUB_AUTH_TOKEN = "x-cloudanix-github-auth-token"
HEADER_BITBUCKET_ACCESS_TOKEN = "x-cloudanix-bitbucket-access-token"
HEADER_GITLAB_ACCESS_TOKEN = "x-cloudanix-gitlab-access-token"
HEADER_GITLAB_HOSTED_DOMAIN = "x-cloudanix-gitlab-hosted-domain"
HEADER_OCI_TENANCY_OCID = "x-cloudanix-oci-tenancy-ocid"
HEADER_OCI_USER_OCID = "x-cloudanix-oci-user-ocid"
HEADER_OCI_FINGERPRINT = "x-cloudanix-oci-fingerprint"


def get_header(request, name):
    """Value of a header of the request, or None when it is absent or blank.

    A credential is read from its header only, never from the request body.

    :param name: the lower-case header name. The message may carry any case: it depends on what received the request.
    """
    for key, value in (request.get("headers") or {}).items():
        if key.lower() == name and isinstance(value, str) and value.strip():
            return value.strip()
    return None
