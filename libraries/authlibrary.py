# https://boto3.amazonaws.com/v1/documentation/api/latest/reference/core/session.html
# https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/sts.html
# https://docs.aws.amazon.com/STS/latest/APIReference/CommonErrors.html
import re

import boto3
from boto3.session import Session
from botocore.exceptions import ClientError

from utils.errors import CdxConfigError
from utils.errors import CdxRoleError
from utils.errors import classify_error

# Env var names, not config: the deploy env ymls set these names.
ENV_CDX_AWS_ACCOUNT_ID = "CDX_AWS_ACCOUNT_ID"
ENV_CDX_COMMON_ROLE_ALLOWED = "CDX_COMMON_ROLE_ALLOWED"
ENV_CDX_CUSTOMER_CONNECTION_ROLE_PREFIX = "CDX_CUSTOMER_CONNECTION_ROLE_PREFIX"
ENV_CDX_ASSUME_ROLE_DURATION_SECONDS = "CDX_ASSUME_ROLE_DURATION_SECONDS"
ENV_CDX_ROLE_SESSION_NAME = "CDX_ROLE_SESSION_NAME"
ENV_CDX_STS_REGION = "CDX_STS_REGION"

# AWS contract, not config: an AWS account id is exactly 12 digits.
AWS_ACCOUNT_ID_PATTERN = re.compile(r"[0-9]{12}")
# Flag contract, not config: the two values of CDX_COMMON_ROLE_ALLOWED (trimmed, any case). Only "false" turns
# the common role off; any other value, a typo included, keeps today's path and is logged at ERROR.
COMMON_ROLE_ON_VALUE = "true"
COMMON_ROLE_OFF_VALUE = "false"
# IAM contract, not config: a role name (so its prefix) uses only these characters.
IAM_ROLE_NAME_PATTERN = re.compile(r"[\w+=,.@-]+", re.ASCII)
# Console contract, not config: a connection role name ends in the source id_string, lower-case a-z0-9.
CONNECTION_ROLE_ID_PATTERN = "[a-z0-9]+"

# STS contract, not config: validation bounds for CDX_ASSUME_ROLE_DURATION_SECONDS. AssumeRole takes at least
# 900 s, and both hops are role chaining (the worker's own credentials are a role session), which AWS caps
# at one hour. Asking for more fails.
MIN_ASSUME_ROLE_SECONDS = 900
MAX_CHAINED_ASSUME_ROLE_SECONDS = 3600
# STS contract, not config: a RoleSessionName is 2 to 64 characters of [\w+=,.@-].
ROLE_SESSION_NAME_PATTERN = re.compile(r"[\w+=,.@-]{2,64}", re.ASCII)
# AWS contract, not config: the shape of a region name (us-east-1, us-gov-west-1); validates CDX_STS_REGION.
AWS_REGION_PATTERN = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]+")


class AuthLibrary:
    def __init__(self, context):
        self.context = context

    def resolve_cdx_role_arn(self, requested, log_context=None) -> str:
        """Return the role in the Cloudanix account to assume before the customer role.

        :param requested: the request's cdxCustomerAssumeRoleArn for this source (any type; it crossed a queue).
        :param log_context: request identifiers for the error log. Never the external ID or credentials.
        :return: a valid per-connection role ARN, or, while CDX_COMMON_ROLE_ALLOWED is true, the configured
            common role when the request sends nothing (older consoles) or names the common role.
        :raises CdxRoleError: for anything else. Never falls back silently: a source whose role is wrong must
            fail visibly, not run under another role.
        :raises CdxConfigError: when the account id or prefix setting is missing, so no role can be validated.
        """
        if self._is_connection_role(requested):
            return requested

        common_role_arn = self.context.cross_account_role_arn
        if self.context.common_role_allowed and common_role_arn and requested in (None, "", common_role_arn):
            return common_role_arn

        reason = self._rejection_reason(requested)
        self.context.logger.error(
            "Rejected Cloudanix role for customer source",
            extra={
                **(log_context or {}),
                "reason": reason,
                # A non-string value is logged by type only; it is not an ARN.
                "requested_cdx_role_arn": requested if isinstance(requested, str) else type(requested).__name__,
                "common_role_allowed": self.context.common_role_allowed,
            },
        )
        settings_present = self.context.cdx_aws_account_id and self.context.cdx_connection_role_prefix
        error_class = CdxRoleError if settings_present else CdxConfigError
        raise error_class(f"No usable Cloudanix role for this source: {reason}")

    def _is_connection_role(self, arn) -> bool:
        account_id = self.context.cdx_aws_account_id
        prefix = self.context.cdx_connection_role_prefix
        if not account_id or not prefix or not isinstance(arn, str):
            return False  # fail closed: without the account id and prefix no connection role can be trusted
        # fullmatch, not "$": "$" also matches before a trailing newline. Both values are escaped: a "." or "+"
        # in them is literal, never a regex operator.
        pattern = rf"arn:aws:iam::{re.escape(account_id)}:role/{re.escape(prefix)}{CONNECTION_ROLE_ID_PATTERN}"
        return re.fullmatch(pattern, arn) is not None

    def _rejection_reason(self, requested) -> str:
        if not self.context.cdx_aws_account_id:
            return f"{ENV_CDX_AWS_ACCOUNT_ID} is missing or invalid, so no connection role can be validated"
        if not self.context.cdx_connection_role_prefix:
            return f"{ENV_CDX_CUSTOMER_CONNECTION_ROLE_PREFIX} is missing or invalid, so no connection role is accepted"
        if not self.context.common_role_allowed:
            return f"a connection role is required ({ENV_CDX_COMMON_ROLE_ALLOWED}=false)"
        if requested in (None, ""):
            return "no role in the request and no common role configured"
        return "role is neither a connection role of the Cloudanix account nor the common role"

    def _require_assume_settings(self):
        """Refuse to assume any role while a setting read at cold start is missing or invalid.

        :raises CdxConfigError: naming the env var. Not logged here: set_cdx_role_config logged it at cold start
            and app.process_message logs the failed message.
        """
        for name, value in (
            (ENV_CDX_ASSUME_ROLE_DURATION_SECONDS, self.context.assume_role_duration_seconds),
            (ENV_CDX_ROLE_SESSION_NAME, self.context.cdx_role_session_name),
            (ENV_CDX_STS_REGION, self.context.sts_region),
        ):
            if not value:
                raise CdxConfigError(f"Assume-role refused: {name} is missing or invalid")

    def _get_cross_account_session(self, cdx_role_arn: str) -> Session:
        """Assume the Cloudanix-account role using the worker's default credentials.

        cdx_role_arn is already resolved by resolve_cdx_role_arn; no fallback here.
        """
        sts_client = boto3.client("sts", region_name=self.context.sts_region)
        response = sts_client.assume_role(
            RoleArn=cdx_role_arn,
            RoleSessionName=self.context.cdx_role_session_name,
            DurationSeconds=self.context.assume_role_duration_seconds,
        )
        return Session(
            aws_access_key_id=response["Credentials"]["AccessKeyId"],
            aws_secret_access_key=response["Credentials"]["SecretAccessKey"],
            aws_session_token=response["Credentials"]["SessionToken"],
        )

    def assume_role(self, args):
        """Assume the customer role through the source's Cloudanix-account role.

        args: customer_role_arn, customer_external_id, customer_role_session_name, cdx_customer_assume_role_arn
        (request value, may be absent) and optional log_context (request identifiers, never secrets).
        """
        log_context = args.get("log_context") or {}
        self._require_assume_settings()
        cdx_role_arn = self.resolve_cdx_role_arn(args.get("cdx_customer_assume_role_arn"), log_context)
        self.context.logger.info(
            "Assuming customer role via Cloudanix role",
            extra={
                **log_context,
                "cdx_role_arn": cdx_role_arn,
                "cdx_role_kind": "connection" if self._is_connection_role(cdx_role_arn) else "common",
                "customer_role_arn": args.get("customer_role_arn"),
            },
        )
        try:
            session = self._get_cross_account_session(cdx_role_arn)
        except ClientError as e:
            raise classify_error(
                self.context.logger,
                e,
                "Failed to assume Cloudanix role",
                extra={**log_context, "cdx_role_arn": cdx_role_arn, "customer_role_arn": args.get("customer_role_arn")},
            )

        try:
            sts_client = session.client(
                "sts",
                region_name=self.context.sts_region,
                # endpoint_url=f"https://sts.{region_name}.amazonaws.com",
            )
        except ClientError as e:
            raise classify_error(self.context.logger, e, "Failed to create STS client")

        try:
            response = sts_client.assume_role(
                ExternalId=args["customer_external_id"],
                RoleArn=args["customer_role_arn"],
                RoleSessionName=args["customer_role_session_name"],
                DurationSeconds=self.context.assume_role_duration_seconds,
            )
        except ClientError as e:
            raise classify_error(
                self.context.logger,
                e,
                "Failed to assume role",
                extra={**log_context, "cdx_role_arn": cdx_role_arn, "customer_role_arn": args.get("customer_role_arn")},
            )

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
