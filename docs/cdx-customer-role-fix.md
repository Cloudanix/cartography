# Per-connection Cloudanix role: cartography fix plan

Status: plan only. No code in this document has been applied.

Code references point at `origin/main` (commit `36ebc045d`). The `development` branch of this
fork is an old upstream snapshot (December 2020) that has no `app.py`, no `libraries/` and no
`tests/unit/test_authlibrary.py`, so none of this applies there. The feature branch
`feat/cdx-customer-assume-role` carries the same auth code as `main` (it differs from `main` in
`app.py` only by three lines of Neo4j data-center routing). The implementation PR for this plan
should target `main`.

## Summary

Cartography reaches a customer AWS account in two hops: its own identity assumes a role in the
Cloudanix AWS account, and that session assumes the customer role with the customer's external ID.
Until now the first hop was always the common role (`CDX_CROSS_ACCOUNT_ROLE_ARN`), which every
customer role trusts.

The new design gives each connection (console source) its own role in the Cloudanix account,
`cdx-customer-conn-<source id>`. At cutover the common role is removed: each customer role trusts
only its own connection role, and each connection role may assume only its own customer's roles.
After cutover the only working path is:

```
cartography worker identity -> connection role of THIS source -> customer role of THIS source
```

Any other path (common role, another source's connection role, no role) gets AccessDenied.

Commit `68bda55eb` already lets the request choose the first-hop role (`cdxCustomerAssumeRoleArn`).
To survive the cutover, cartography still needs:

1. The logging account must use its own connection role (`loggingAccount.cdxCustomerAssumeRoleArn`),
   not the main source's. Today it uses the main source's role and will fail at cutover.
2. The common-role fallback must sit behind a flag, `CDX_COMMON_ROLE_ALLOWED`. While it is `true`
   (deploy default) behavior matches today. Once it is `false` (cutover), a missing or invalid role
   fails the request with a clear error instead of falling back.
3. The requested role must be validated against the Cloudanix account ID from config.
4. Every session must be requested at 3600 seconds or less (today the customer hop asks for 4 hours).
5. Infrastructure: every connection role must trust the identity that runs cartography, pinned to
   its egress IP, and that identity may assume only `cdx-customer-conn-*`.

## Contract (what the console sends)

Request body of an `AWSINVENTORYVIEWS` message:

| Key | Meaning |
|---|---|
| `externalRoleArn`, `externalId` | Customer role and external ID of the entity's own source. |
| `cdxCustomerAssumeRoleArn` | Connection role to assume first, for the entity's own source. |
| `refreshEntitlements` | When true, the console also attaches `loggingAccount` (right sizing). |
| `loggingAccount.externalRoleArn`, `loggingAccount.externalId` | Customer role and external ID of the logging account. |
| `loggingAccount.cdxCustomerAssumeRoleArn` | Connection role of the logging account's source. The logging account is a different source, so this value differs from the top-level one. |

Value rules:

- A current console sends a non-empty value: the source's own
  `arn:aws:iam::<cloudanix account>:role/cdx-customer-conn-<id>`, or, until that source is migrated,
  the common role ARN. After the console backfill every source has a connection role.
- Older consoles send nothing.
- Accept only `^arn:aws:iam::<CDX_AWS_ACCOUNT_ID>:role/cdx-customer-conn-[a-z0-9]+$`, where the
  account ID comes from config, never from code or from the request.
- While `CDX_COMMON_ROLE_ALLOWED=true`: the common role is also accepted; missing or empty means
  the common role; anything else is logged as a warning and replaced by the common role.
- While `CDX_COMMON_ROLE_ALLOWED=false`: anything that is not a valid connection role (missing,
  empty, malformed, another account, the common role) fails the request. Log at ERROR with the
  event, session, workspace and customer role ARN. Never log the external ID or credentials.
- Log the connection role ARN used (it is not secret).

## Current behavior

### Where the role is read

| Location | Read | Used for |
|---|---|---|
| `app.py:33-34` | env `CDX_CROSS_ACCOUNT_ROLE_ARN` into `context.cross_account_role_arn` | Default (common) first-hop role. |
| `app.py:419` (`get_auth_creds`) | top-level `cdxCustomerAssumeRoleArn` | Main source. Correct. |
| `app.py:452` (`get_logging_account_auth_creds`) | top-level `cdxCustomerAssumeRoleArn` | Logging account. Wrong source, see Gap 1. |
| `libraries/authlibrary.py:33-36` | `args["cdx_customer_assume_role_arn"]`, non-string becomes `None` | Passed to the first hop. |
| `libraries/authlibrary.py:22` | `cdx_customer_assume_role_arn or self.context.cross_account_role_arn` | Unconditional fallback to the common role. No validation. |

`get_auth_creds` is called twice per inventory message: once at `app.py:107` before the sync and
again at `app.py:392` when the IAM entitlement request is published. `get_logging_account_auth_creds`
is called once, at `app.py:399`, only when the request has a `loggingAccount`.

### The assume flow (`libraries/authlibrary.py`)

```
worker identity (default boto3 credential chain)
   |  sts:AssumeRole  RoleArn = request role or common role       authlibrary.py:20-24
   |                  RoleSessionName = cdx-cross-account-session-cartography
   |                  DurationSeconds = default (1 hour)
   v
Cloudanix-account role session
   |  sts:AssumeRole  RoleArn = customer role, ExternalId           authlibrary.py:47-53
   |                  DurationSeconds = 4 hours, then 1 hour on retry  authlibrary.py:61-71
   v
customer-account credentials -> dict -> boto3.Session in cartography/intel/aws/__init__.py:133-144
```

- **Identity used for the first hop.** `boto3.client("sts")` with no explicit credentials
  (`authlibrary.py:20`), so whatever the default chain finds. The service runs on EKS as an SQS
  poller (`app.py:764-766`, `CDX_RUN_AS=EKS`). The Lambda entry point (`app.py:477`,
  `Dockerfile.aws.lambda:81`) still exists but deployment is disabled (`deploy.sh:4`). This repo
  holds no EKS manifests and no IaC, so the exact role and egress IP are "to confirm" (see
  "Connection-role trust entry"). There is no GCP OIDC path for AWS in this repo: `main.py` and
  `gke.py` handle GCP, OCI and source-code providers only.
- **One hop to the Cloudanix-account role.** The code goes straight from the worker identity to the
  chosen role with `sts:AssumeRole`. It never assumes the common role and then chains into the
  connection role. Keep it that way.
- **Customer hop.** `sts:AssumeRole` from the first-hop session with `ExternalId`. Session name is
  the request's `sessionString` for the main source (`app.py:415`) and a random UUID for the
  logging account (`app.py:448`).
- **STS endpoint.** Both clients are pinned to `us-east-1` (`authlibrary.py:20`, `authlibrary.py:39`),
  so the `AssumeRole` CloudTrail events are recorded in `us-east-1`.
- **Caching.** None. Every `assume_role` call makes a fresh first hop and a fresh customer hop, so no
  credentials are shared across customers.
- **Session duration and the role chaining cap.** The worker's own credentials are a role session
  (IRSA, Pod Identity, node role or Lambda execution role), so both hops are role chaining, which AWS
  caps at one hour. Connection roles are also created with a 3600 second maximum session duration.
  The customer hop asks for 4 hours (`authlibrary.py:52`). STS rejects that with a `ValidationError`,
  which is not in the fail-fast list (`authlibrary.py:58`), so the code retries at 1 hour
  (`authlibrary.py:63-68`). Every customer hop is therefore two STS calls, one of them a failure, and
  the credentials last one hour.

### Credentials cartography publishes (IAM entitlement and right sizing)

When the request has `iamEntitlementRequestTopic`, `publish_request_iam_entitlement`
(`app.py:384-407`) mints fresh credentials and publishes them over SNS to the IAM entitlement
service:

- `credentials`: the main source's customer credentials (`app.py:392`).
- `loggingAccount.creds`: the logging account's customer credentials (`app.py:399`, written at
  `app.py:472`). The downstream service uses these to run the right-sizing Athena queries in the
  logging account.

Both are temporary credentials, at most one hour, and the `expiration` field is deleted before
publishing (`app.py:389-390`, `395-396`, `402-403`). The consumer uses them as-is; it does not
assume anything with them. After cutover each set must be minted through its own source's
connection role, which only works once Gap 1 is fixed.

### Tests today (`tests/unit/test_authlibrary.py`)

- `test_request_role_arn_wins_over_default` (lines 13-22): the first hop uses the request ARN when
  given and the default when `None`; session name is fixed.
- `test_assume_role_passes_cdx_customer_assume_role_arn_and_customer_params` (lines 25-42):
  `assume_role` passes the request ARN to the first hop and the customer role and external ID to
  the second.
- Nothing tests `app.py`'s `get_auth_creds` or `get_logging_account_auth_creds`, validation, or the
  flag (none of these exist yet).

### Other AWS assume paths

None. `libraries/authlibrary.py` is the only place in the repo that calls `sts:AssumeRole`.

- The AWS organization flow (`cartography/intel/aws/__init__.py:503`, `718-724`) lists accounts
  with the customer session but never assumes into member accounts. Each member account is its own
  console source and arrives as its own message with its own role fields.
- `cartography/intel/aws/organizations.py:33-35` only calls `GetCallerIdentity`.
- SQS and SNS clients (`libraries/sqslibrary.py`, `libraries/snslibrary.py`) use the worker's own
  credentials in the Cloudanix account and never touch a customer account.
- Outside `PRODUCTION` and `DEBUG`, `get_auth_creds` uses static keys from the request
  (`app.py:426-437`). That is a development path and is not affected.

## Gaps

### Gap 1: logging account uses the main source's role

`app.py:452` reads `args.get("cdxCustomerAssumeRoleArn")`, the main source's role, to reach the
logging account's customer role (`app.py:449-450`). A connection role may assume only its own
customer's roles, and a customer role trusts only its own connection role, so:

| Main source first hop | Logging source first hop | Result |
|---|---|---|
| nothing sent (old console) | nothing sent | Common role for both. Works only while the common role exists. |
| common role | common role | Works only while the common role exists. |
| connection role A | anything else | Role A may not assume the logging source's customer role. AccessDenied. |
| common role | connection role B | Logging customer role trusts only role B. AccessDenied. |
| connection role A | same source as main | Same role. Works. |

After cutover every case with two different sources fails.

Impact, by code reading (not observed):

- The exception is not caught in `publish_request_iam_entitlement` (`app.py:398-399`) or
  `publish_response` (`app.py:369-370`, `378-379`). It reaches `process_message`
  (`app.py:631-641`), which leaves the SQS message undeleted, so the whole inventory sync runs again
  and fails at the same point until the queue's redrive limit.
- The IAM entitlement request is never published for that account (`app.py:406`), so right sizing
  stops for it.
- Any inventory result publish for that message happens before the failure (`app.py:348-379`), so
  each retry repeats it.

### Gap 2: unconditional common-role fallback and no validation

`authlibrary.py:22` assumes any non-empty string the request carries, and silently uses the common
role when nothing is sent. Before cutover that hides sources that were never migrated. After
cutover the common role does not exist, so the fallback produces a confusing AccessDenied instead
of a clear "no connection role for this source" error. The request crosses a queue, so this
service must also validate the value itself and never assume an arbitrary role a message names.

### Gap 3: no config for the Cloudanix account ID or the cutover flag

Validation needs the Cloudanix AWS account ID. On EKS nothing in the service holds it:
`context.aws_account_id` is only set from the Lambda ARN (`app.py:58-59`). The common role ARN
cannot be the source either, because it goes away at cutover. There is also no switch to turn the
fallback off.

### Gap 4: the chosen role is not logged

There is no log line saying which first-hop role was used, or that a fallback happened. Rollout
step (c) depends on counting these.

### Gap 5: customer hop asks for 4 hours

See "Session duration". Every customer hop makes one failing STS call before the real one, which
also adds failed `AssumeRole` noise to CloudTrail exactly when the rollout is being verified there.

### Gap 6: the continuation payload drops the auth fields

When a sync returns more pages, `publish_response` republishes a payload to `requestTopic`
(`app.py:346-351`). That payload takes `externalRoleArn` and `externalId` from `body`
(`app.py:312-313`), which never holds them (`body` is built at `app.py:147-185`), and has no
`cdxCustomerAssumeRoleArn` or `loggingAccount`. No AWS module sets `hasNextPage` to true today
(`cartography/intel/aws/__init__.py:640-643` resets it), so the path looks unreachable for AWS. If
it ever fires after cutover, the next message has no connection role and fails. Fix it anyway:
stored or queued state must carry the connection role so the next worker can make the same hop.

### Gap 7: external ID reaches logs

The request carries `externalId` and `loggingAccount.externalId`. These lines log the full request:

- `app.py:110-115`: error log with `extra={"context": args}`. This is the line that will report
  cutover failures, so it must be fixed before the flag flips.
- `app.py:519`: debug log of the full message (Lambda path).
- `app.py:595`, `app.py:613-616`, `app.py:622-629`: debug logs of the message body.
- `app.py:632-640`: error log of the message body. Error level reaches Sentry.
- `app.py:669-675`: info log of the message body when processing fails.

The comment at `app.py:551` already says the raw body must not be logged.

## Required changes

### `app.py`: config

In `set_cross_account_role` (`app.py:33-38`), read the two new settings. Add matching defaults to
`AppContext.__init__` in `utils/context.py`.

```python
def set_cross_account_role(context):
    context.cross_account_role_arn = os.environ.get("CDX_CROSS_ACCOUNT_ROLE_ARN", "")
    # Cloudanix AWS account that owns the cdx-customer-conn-* roles; used only to validate ARNs.
    context.cdx_aws_account_id = os.environ.get("CDX_AWS_ACCOUNT_ID", "").strip()
    # Cutover switch: true until every source has a connection role, then false (no common role).
    context.common_role_allowed = os.environ.get("CDX_COMMON_ROLE_ALLOWED", "true").strip().lower() != "false"
    if not context.cdx_aws_account_id:
        if not context.common_role_allowed:
            raise RuntimeError("CDX_AWS_ACCOUNT_ID is required when CDX_COMMON_ROLE_ALLOWED=false")
        context.logger.error("CDX_AWS_ACCOUNT_ID not set; connection roles will be rejected")
    ...
```

Without `CDX_AWS_ACCOUNT_ID` every connection role is rejected (fail closed), so it must be set on
every deployment before step (a) of the rollout. Only the literal `false` turns the fallback off.

### `libraries/authlibrary.py`

Resolve the role in one place. The `or self.context.cross_account_role_arn` fallback at
`authlibrary.py:22` is removed; the only path to the common role is the flag-gated branch below.

```python
import re

CDX_ROLE_SESSION_NAME = "cdx-cross-account-session-cartography"
SESSION_SECONDS = 3600  # role chaining and the connection roles' max session both cap at 1 hour


class CdxRoleError(Exception):
    """The request did not name a usable Cloudanix-account role for this source."""


class AuthLibrary:
    def resolve_cdx_role_arn(self, requested) -> str:
        """Return the Cloudanix-account role to assume first.

        A valid connection role is always used. Otherwise, while CDX_COMMON_ROLE_ALLOWED is true,
        the common role is used (older consoles send nothing). Once it is false, raise.
        """
        if self._is_connection_role(requested):
            return requested
        if not self.context.common_role_allowed:
            raise CdxRoleError("request has no valid cdx-customer-conn role for this source")
        common = self.context.cross_account_role_arn
        if requested in (None, "", common):
            self.context.logger.info("Using common role", extra={"cdx_role_arn": common})
        else:
            self.context.logger.warning(
                "Rejected cdx role ARN from request, using common role",
                extra={"requested_cdx_role_arn": str(requested)},
            )
        return common

    def _is_connection_role(self, arn) -> bool:
        account_id = self.context.cdx_aws_account_id
        if not account_id or not isinstance(arn, str):
            return False  # fail closed
        pattern = rf"arn:aws:iam::{re.escape(account_id)}:role/cdx-customer-conn-[a-z0-9]+"
        return re.fullmatch(pattern, arn) is not None

    def _get_cross_account_session(self, cdx_role_arn: str) -> Session:
        sts_client = boto3.client("sts", region_name="us-east-1")
        response = sts_client.assume_role(
            RoleArn=cdx_role_arn,  # no fallback here; resolve_cdx_role_arn decided
            RoleSessionName=CDX_ROLE_SESSION_NAME,
            DurationSeconds=SESSION_SECONDS,
        )
        ...

    def assume_role(self, args):
        cdx_role_arn = self.resolve_cdx_role_arn(args.get("cdx_customer_assume_role_arn"))
        self.context.logger.info(
            "Assuming customer role via cdx role",
            extra={"cdx_role_arn": cdx_role_arn, "customer_role_arn": args.get("customer_role_arn")},
        )
        session = self._get_cross_account_session(cdx_role_arn)
        sts_client = session.client("sts", region_name="us-east-1")
        try:
            response = sts_client.assume_role(
                ExternalId=args["customer_external_id"],
                RoleArn=args["customer_role_arn"],
                RoleSessionName=args["customer_role_session_name"],
                DurationSeconds=SESSION_SECONDS,
            )
        except ClientError as e:
            raise classify_error(self.context.logger, e, "Failed to assume role")
        ...
```

Notes:

- The 4-hour attempt and its retry branch (`authlibrary.py:47-71`) are replaced by one call at
  3600 seconds. AccessDenied keeps raising through `classify_error`.
- `fullmatch` rejects role paths (`role/x/cdx-customer-conn-1`), upper case, whitespace, suffixes
  and a bare `cdx-customer-conn-`. The pattern matches the console's own check.
- Never put `customer_external_id` or credentials in any log `extra`.
- No credential cache. The EKS worker handles one message per process (`app.py:711-718`). If a cache
  is ever added, key it by connection role ARN and by (customer role ARN, external ID), and check
  expiry, so two sources never share an entry.

### `app.py`: logging account (Gap 1)

Read the logging account's own key. Do not fall back to the top-level value, before or after
cutover: a current console always sends both, and an older console sends neither.

```python
            # The logging account is its own source with its own connection role. Never use the
            # top-level value here: it belongs to the main source and cannot reach this account.
            "cdx_customer_assume_role_arn": logging_account.get("cdxCustomerAssumeRoleArn"),
```

With the flag `false`, a missing nested value raises `CdxRoleError` from `resolve_cdx_role_arn`.

### `app.py`: failure handling

- Main source, before the sync (`app.py:106-145`): `CdxRoleError` and AccessDenied already land in
  the existing `except`, which publishes a failure to `resultTopic` and returns, so the message is
  deleted and not retried. Change its log (`app.py:110-115`) to identifiers only: `eventId`,
  `sessionString`, `workspace`, `externalRoleArn`, `dc`, and the error. Never `args`.
- IAM entitlement publish (`app.py:369-370`, `378-379`): wrap the `publish_request_iam_entitlement`
  call so a role or STS failure for either source is logged at ERROR with the same identifiers
  (plus which source failed: main or logging) and does not re-raise. The sync result is already
  published; re-running the whole sync cannot fix a missing role. The entitlement request for that
  account is then skipped for this run, which is the same outcome as today minus the retries.

### `app.py`: continuation payload (Gap 6)

At `app.py:312-313`, take the auth fields from `args` (the original request) and carry the role
fields through:

```python
                "externalRoleArn": args.get("externalRoleArn"),
                "externalId": args.get("externalId"),
                "cdxCustomerAssumeRoleArn": args.get("cdxCustomerAssumeRoleArn"),
                "loggingAccount": args.get("loggingAccount"),
                "primaryRegion": args.get("primaryRegion"),
```

### `app.py`: logs (Gap 7)

Replace the full-body and `args` logs listed in Gap 7 with one small helper that returns non-secret
identifiers (`templateType`, `eventId`, `sessionString`, `dc`, workspace id, `externalRoleArn`).

## Connection-role trust entry for this service

The console creates each connection role with a trust list from its settings. Cartography's
worker identity must be in that list, or the first hop fails for every customer. Today's common
role trust is the starting point for that list, so an identity that reaches the common role today
is already covered once it is copied; the check below confirms which entry is cartography's.

Shape of the entry (placeholders; fill from the checks below):

```yaml
- SID: "CartographyEksWorker"
  AWS_ROLES: ["arn:aws:iam::123456789012:role/<graph cluster role>"]   # to confirm
  SOURCE_IPS: ["<NAT egress IP>/32"]                                    # to confirm
# Only if cartography workers also run in a second cluster or region:
- SID: "CartographyEksWorkerRegion2"
  AWS_ROLES: ["arn:aws:iam::123456789012:role/<second cluster IRSA role>"]
  SOURCE_IPS: ["<second cluster NAT egress IP>/32"]
# Only if the Lambda entry point is still deployed and invoked (deploy.sh says it is not):
- SID: "CartographyLambda"
  AWS_ROLES: ["arn:aws:iam::123456789012:role/<lambda execution role>"]
  SOURCE_IPS: ["<Lambda VPC NAT egress IP>/32"]
```

`AWS_ROLES` names the role, not the session: an IRSA, Pod Identity or node-role session of that
role matches it. No `GOOGLE_SUBJECTS` entry is needed; cartography does not reach AWS from GCP.

How to confirm (run in the Cloudanix account, read-only):

1. Who calls today, and from where. Every cartography first hop uses the session name
   `cdx-cross-account-session-cartography` and the `us-east-1` endpoint:

   ```
   aws cloudtrail lookup-events --region us-east-1 \
     --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
     --start-time <7 days ago> --query 'Events[].CloudTrailEvent' --output text \
   | jq -r 'select(.requestParameters.roleSessionName == "cdx-cross-account-session-cartography")
            | [.userIdentity.sessionContext.sessionIssuer.arn, .sourceIPAddress, (.vpcEndpointId // "-")] | @tsv' \
   | sort | uniq -c
   ```

   Each distinct (role, IP) pair is one trust entry. A non-empty `vpcEndpointId` is a blocker (see
   below).
2. Cross-check the pod identity: `kubectl -n <namespace> get deploy <cartography deployment>
   -o jsonpath='{.spec.template.spec.serviceAccountName}'`, then
   `kubectl -n <namespace> get sa <that sa> -o jsonpath='{.metadata.annotations.eks\.amazonaws\.com/role-arn}'`.
   Empty means Pod Identity (`aws eks list-pod-identity-associations --cluster-name <cluster>`) or
   the node role (`aws eks describe-nodegroup --cluster-name <cluster> --nodegroup-name <ng>
   --query nodegroup.nodeRole`).
3. Lambda: `aws lambda list-functions --query "Functions[?contains(FunctionName, 'cartography')].[FunctionName, Role, VpcConfig.VpcId]"`.
   If one exists and has recent invocations, it needs a VPC with a NAT gateway (fixed egress IP) or
   it must be removed. Without a VPC it has no fixed egress IP and the IP-pinned trust denies it.

IP pinning caveats:

- `aws:SourceIp` is only present when the call leaves through the public endpoint. If the worker VPC
  has an STS interface endpoint for `us-east-1` with private DNS, the call carries `aws:VpcSourceIp`
  instead and the pinned trust denies it. Check 1 shows this as a non-empty `vpcEndpointId`.
- The customer hop runs from the same worker, so the same egress IP must also be in the console's
  egress IP list once the customer-side IP condition is turned on.

## Identity policy for the worker role (Cloudanix account)

On each role from the trust entry above:

```json
{
  "Effect": "Allow",
  "Action": ["sts:AssumeRole", "sts:TagSession"],
  "Resource": "arn:aws:iam::123456789012:role/cdx-customer-conn-*"
}
```

- `sts:TagSession` is needed when the worker's session carries transitive session tags (STS
  re-applies them on each hop).
- At cutover remove the grant on the common role and any `sts:AssumeRole` on `*`.
- The worker role needs no permission on customer roles: the customer hop is made with the
  connection role's session.
- This repo has no Terraform or other IaC for these roles; the change goes wherever the worker
  roles are managed.

## Tests to add or update

`tests/unit/test_authlibrary.py` (context mock gets `cdx_aws_account_id="123456789012"` and
`common_role_allowed`):

- Update `REQUEST` to a valid connection role, `arn:aws:iam::123456789012:role/cdx-customer-conn-abc123`,
  and `DEFAULT` to `arn:aws:iam::123456789012:role/common-role`.
- Replace `test_request_role_arn_wins_over_default`: `_get_cross_account_session` now always uses
  the ARN it is given, with `DurationSeconds=3600`.
- Flag `true`: a valid connection role is returned; `None`, `""` and the common role return the
  common role with an info log; a role in another account
  (`arn:aws:iam::210987654321:role/cdx-customer-conn-abc123`), another name, a role path, upper case,
  trailing whitespace, a bare `cdx-customer-conn-`, and a dict return the common role with one
  warning.
- Flag `false`: a valid connection role is returned; every other input above, including the common
  role, raises `CdxRoleError`.
- `cdx_aws_account_id` empty: a connection role is rejected (common role when the flag is true,
  `CdxRoleError` when false).
- `assume_role` makes exactly one customer `assume_role` call with `DurationSeconds=3600`.
- No log call from `assume_role` contains the external ID value.

New `tests/unit/test_app_auth_creds.py` (patch `app.AuthLibrary` or STS; `context.app_env = "PRODUCTION"`):

- `get_auth_creds` passes the top-level `cdxCustomerAssumeRoleArn`.
- `get_logging_account_auth_creds` passes `loggingAccount.cdxCustomerAssumeRoleArn` when top-level
  and nested values differ. This is the regression test for Gap 1 and fails on `main` today.
- `get_logging_account_auth_creds` passes `None` when only the top-level value is present.
- `set_cross_account_role`: default flag is `true`; `CDX_COMMON_ROLE_ALLOWED=false` with no
  `CDX_AWS_ACCOUNT_ID` raises at startup.
- A `CdxRoleError` from the logging account inside the entitlement publish is logged and does not
  propagate; the logged context has no `externalId`.
- `publish_response` continuation payload carries `externalRoleArn`, `externalId`,
  `cdxCustomerAssumeRoleArn` and `loggingAccount` from the request.

## Rollout

(a) **Deploy cartography with `CDX_COMMON_ROLE_ALLOWED=true`** and `CDX_AWS_ACCOUNT_ID` set on every
deployment. Behavior is unchanged for sources still on the common role; migrated sources use their
connection role, including the logging account. Add the trust entry and the identity-policy grant
for `cdx-customer-conn-*` before or with this step (keep the common-role grant for now).

(b) **Console backfills a connection role for every source.** From then on every message carries a
connection role for the main source and, when present, the logging account.

(c) **Verify that cartography reaches customers only through connection roles.** Over at least one
full inventory cycle after the backfill (every AWS source synced at least once, with entitlement
refresh):

1. Cloudanix account, `us-east-1` CloudTrail, `AssumeRole` events with session name
   `cdx-cross-account-session-cartography`: group by `requestParameters.roleArn`. Every value matches
   `cdx-customer-conn-*`; zero events target the common role.
2. Same events: zero with `errorCode` set (`AccessDenied` in particular), and the caller and source
   IP match the trust entry.
3. Worker logs: zero `Using common role` and zero `Rejected cdx role ARN` lines; the
   `Assuming customer role via cdx role` lines show only connection roles. Count separately for
   messages with a `loggingAccount`.
4. Worker logs and Sentry: no `Failed to assume role` errors and no entitlement-publish errors.
5. Test customer account (`111111111111`) with a separate logging account (`222222222222`): in each
   account's CloudTrail, `AssumeRole` on the customer role shows
   `userIdentity.arn = arn:aws:sts::123456789012:assumed-role/cdx-customer-conn-<that source id>/cdx-cross-account-session-cartography`,
   different ids in the two accounts, no failed attempts.
6. Search worker logs and Sentry for the test external IDs: no matches.

(d) **Set `CDX_COMMON_ROLE_ALLOWED=false`** and restart the workers. Repeat checks 2 to 4 for one
cycle. Any source still lacking a connection role now fails with a clear ERROR naming it.

(e) **Common role removed**: drop the worker role's grant on it and any `sts:AssumeRole` on `*`.
`CDX_CROSS_ACCOUNT_ROLE_ARN` is then unused and can be removed in a follow-up.

Rollback: before (d), reverting cartography restores today's behavior but breaks the logging
account for migrated sources (Gap 1). After (e) there is nothing to roll back to; fix forward.

## Cutover blockers

1. The code changes above are not implemented. Gap 1 alone breaks right sizing for every source
   with a separate logging account at cutover.
2. The worker identity and egress IP are not confirmed from this repo. Run the checks in
   "Connection-role trust entry" and make sure that entry is in the console's trust list before (b).
3. `CDX_AWS_ACCOUNT_ID` and `CDX_COMMON_ROLE_ALLOWED` are new settings and must be added to every
   deployment.
4. If an STS VPC endpoint is in the worker's path, the IP-pinned trust denies it.
5. If the Lambda entry point is still deployed and used, it needs a VPC with a NAT gateway, or it
   must be retired.
6. The published entitlement credentials last at most one hour from publish, with no expiration
   field. That is already true today; confirm the IAM entitlement consumer finishes right sizing
   within that window.

## Open questions

- Should a logging-account failure skip the whole entitlement request (proposed above), or publish
  it without `loggingAccount`? That depends on how the IAM entitlement consumer behaves without a
  logging account, which is not in this repo.
