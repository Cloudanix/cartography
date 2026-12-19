# https://boto3.amazonaws.com/v1/documentation/api/latest/reference/core/session.html
# https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/sts.html
# https://docs.aws.amazon.com/STS/latest/APIReference/CommonErrors.html
import boto3
from boto3.session import Session
from botocore.exceptions import ClientError

from utils.errors import classify_error


class AuthLibrary:
    def __init__(self, context):
        self.context = context

    def _get_cross_account_session(self, cdx_customer_assume_role_arn=None) -> Session:
        """Assume the cross-account role using the execution role's default credentials.

        Uses the request's CDX role ARN when given, else the configured default.
        """
        sts_client = boto3.client("sts", region_name="us-east-1")
        response = sts_client.assume_role(
            RoleArn=cdx_customer_assume_role_arn or self.context.cross_account_role_arn,
            RoleSessionName="cdx-cross-account-session-cartography",
        )
        return Session(
            aws_access_key_id=response["Credentials"]["AccessKeyId"],
            aws_secret_access_key=response["Credentials"]["SecretAccessKey"],
            aws_session_token=response["Credentials"]["SessionToken"],
        )

    def assume_role(self, args):
        # Use cross-account role session to assume customer role
        cdx_customer_assume_role_arn = args.get("cdx_customer_assume_role_arn")
        if not isinstance(cdx_customer_assume_role_arn, str):
            cdx_customer_assume_role_arn = None
        session = self._get_cross_account_session(cdx_customer_assume_role_arn)

        try:
            sts_client = session.client(
                "sts",
                region_name="us-east-1",
                # endpoint_url=f"https://sts.{region_name}.amazonaws.com",
            )
        except ClientError as e:
            raise classify_error(self.context.logger, e, "Failed to create STS client")

        try:
            response = sts_client.assume_role(
                ExternalId=args["customer_external_id"],
                RoleArn=args["customer_role_arn"],
                RoleSessionName=args["customer_role_session_name"],
                DurationSeconds=3600 * 4,
            )

        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "")
            # For permission/auth errors, fail immediately — retrying won't help
            if error_code in ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId", "ExpiredTokenException"):
                raise classify_error(self.context.logger, e, "Failed to assume role")

            # For other errors (e.g., DurationSeconds exceeds MaxSessionDuration), retry with 1 hour
            try:
                response = sts_client.assume_role(
                    ExternalId=args["customer_external_id"],
                    RoleArn=args["customer_role_arn"],
                    RoleSessionName=args["customer_role_session_name"],
                    DurationSeconds=3600,
                )

            except ClientError as e:
                raise classify_error(self.context.logger, e, "Failed to assume role")

        return {
            "aws_access_key_id": response["Credentials"]["AccessKeyId"],
            "aws_secret_access_key": response["Credentials"]["SecretAccessKey"],
            "session_token": response["Credentials"]["SessionToken"],
            "expiration": response["Credentials"]["Expiration"],
        }

    def get_session(self, creds):
        # Create a Session with the credentials passed
        if creds["type"] == "credentials":
            return Session(
                aws_access_key_id=creds["aws_access_key_id"],
                aws_secret_access_key=creds["aws_secret_access_key"],
            )

        elif creds["type"] == "assumerole":
            return Session(
                aws_access_key_id=creds["aws_access_key_id"],
                aws_secret_access_key=creds["aws_secret_access_key"],
                aws_session_token=creds["session_token"],
            )
