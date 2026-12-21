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
customer role trusts. The new design gives each connection its own role in the Cloudanix account,
`cdx-customer-conn-<source id>`, and each customer role trusts only its own connection role.

Commit `68bda55eb` already lets the request choose the first-hop role (`cdxCustomerAssumeRoleArn`).
Four things are still missing:

1. The logging-account credentials use the main source's role instead of the logging account's own
   role. This breaks as soon as either source moves to its own connection role.
2. The role from the request is used without any check. Any role ARN a request names is assumed.
3. The role choice is not logged, so there is no easy way to confirm which role was used.
4. Small related issues: a continuation payload that drops the auth fields, a customer AssumeRole
   that always fails once before a retry, and error logs that print the external ID.

## Contract (what the console sends)

Request body of an `AWSINVENTORYVIEWS` message:

| Key | Meaning |
|---|---|
| `externalRoleArn`, `externalId` | Customer role and external ID of the entity's own source. |
| `cdxCustomerAssumeRoleArn` | Role in the Cloudanix account to assume first, for the entity's own source. |
| `loggingAccount.externalRoleArn`, `loggingAccount.externalId` | Customer role and external ID of the logging account. |
| `loggingAccount.cdxCustomerAssumeRoleArn` | Role in the Cloudanix account to assume first, for the logging account. The logging account is a different source, so this value can differ from the top-level one. |

Value rules:

- A current console always sends a non-empty value: either the source's own
  `arn:aws:iam::<cloudanix account>:role/cdx-customer-conn-<id>` or, for a source not migrated yet,
  the common role ARN.
- Older consoles send nothing. Missing or empty means: use the common role from
  `CDX_CROSS_ACCOUNT_ROLE_ARN`, exactly as before. Never fail because the value is missing.
- Accept only `arn:aws:iam::<cloudanix account>:role/cdx-customer-conn-*` or the configured common
  role ARN. Anything else: log a warning and use the common role.
- Log the role ARN that was used (it is not secret). Never log the external ID or credentials.

## Current behavior

### Where the role is read

| Location | Read | Used for |
|---|---|---|
| `app.py:33-34` | env `CDX_CROSS_ACCOUNT_ROLE_ARN` into `context.cross_account_role_arn` | Default (common) first-hop role. |
| `app.py:419` (`get_auth_creds`) | top-level `cdxCustomerAssumeRoleArn` | Main source. Correct. |
| `app.py:452` (`get_logging_account_auth_creds`) | top-level `cdxCustomerAssumeRoleArn` | Logging account. Wrong source, see Gap 1. |
| `libraries/authlibrary.py:33-36` | `args["cdx_customer_assume_role_arn"]`, non-string becomes `None` | Passed to the first hop. |
| `libraries/authlibrary.py:22` | `cdx_customer_assume_role_arn or self.context.cross_account_role_arn` | Empty string and `None` fall back to the common role. No validation. |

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
  `Dockerfile.aws.lambda:81`) still exists but deployment is disabled (`deploy.sh:4`). This repo does
  not contain the EKS manifests, so whether pods get credentials from IRSA, EKS Pod Identity or the
  node role cannot be confirmed here. There is no GCP OIDC path for AWS in this repo: `main.py` and
  `gke.py` handle GCP, OCI and source-code providers only.
- **How the Cloudanix role is assumed.** Plain `sts:AssumeRole` from the default credentials. The
  code does not assume the common role first and then chain into the connection role; it goes to
  whichever role was chosen in one hop. This matches how the common role is reached today, so a
  connection role only needs to trust the same worker principal the common role trusts.
- **How the customer role is assumed.** `sts:AssumeRole` from the first-hop session with
  `ExternalId`. Session name is the request's `sessionString` for the main source (`app.py:415`) and
  a random UUID for the logging account (`app.py:448`).
- **Caching.** None. Every call to `assume_role` makes a fresh first hop and a fresh customer hop.
  There is therefore no cache entry that could be shared across customers.
- **Session duration and the role chaining cap.** Both hops start from role-session credentials
  (the worker's own credentials are a role session, whatever the source), so both are role
  chaining, which AWS caps at one hour. The first customer call asks for 4 hours
  (`authlibrary.py:52`), which AWS rejects for chained sessions with a `ValidationError`. That error
  is not in the fail-fast list (`authlibrary.py:58`), so the code retries with 1 hour
  (`authlibrary.py:63-68`). In practice every customer hop is two STS calls and the credentials last
  one hour. This is the same for the common role and for connection roles.

### Tests today (`tests/unit/test_authlibrary.py`)

- `test_request_role_arn_wins_over_default` (lines 13-22): the first hop uses the request ARN when
  given and the default when `None`; session name is fixed.
- `test_assume_role_passes_cdx_customer_assume_role_arn_and_customer_params` (lines 25-42):
  `assume_role` passes the request ARN to the first hop and the customer role and external ID to
  the second.
- Nothing tests `app.py`'s `get_auth_creds` or `get_logging_account_auth_creds`, and nothing tests
  rejection of a bad ARN (there is no rejection).

### Other AWS assume paths

None. `libraries/authlibrary.py` is the only place in the repo that calls `sts:AssumeRole`.

- The AWS organization flow (`cartography/intel/aws/__init__.py:503`, `718-724`) lists accounts
  with the customer session but never assumes into member accounts. Each member account is its own
  console source and arrives as its own message with its own role fields.
- `cartography/intel/aws/organizations.py:33-35` only calls `GetCallerIdentity`.
- SQS and SNS clients (`libraries/sqslibrary.py`, `libraries/snslibrary.py`) use the worker's own
  credentials in the Cloudanix account and never touch a customer account.
- The IAM entitlement request (`app.py:384-407`) forwards credentials already minted here; it does
  not assume anything itself in this repo.

## Gaps

### Gap 1: logging account uses the main source's role

`app.py:452` reads `args.get("cdxCustomerAssumeRoleArn")`, the main source's role, to reach the
logging account's customer role (`app.py:449-450`). What happens today, by case:

| Main source first hop | Logging source first hop | Result |
|---|---|---|
| nothing sent (old console) | nothing sent | Common role for both. Works. |
| common role | common role | Works. |
| connection role A | common role | Connection role A tries to assume a customer role that trusts the whole Cloudanix account. It succeeds only if role A's permission policy allows `sts:AssumeRole` on that customer role. If role A is scoped to its own customer (as it should be), AccessDenied. If it is not scoped, it works but crosses the isolation boundary the design exists to create. |
| common role | connection role B | The logging customer role trusts only role B. Common role is denied. AccessDenied. |
| connection role A | connection role B | Logging customer role trusts only role B. AccessDenied. |
| connection role A | same source as main | Same role. Works. |

So it works only while both sources use the common role (or the logging account is the same
source). It breaks as soon as either source has its own connection role.

Impact of the failure, by code reading (not observed):

- The exception from `get_logging_account_auth_creds` is not caught in
  `publish_request_iam_entitlement` (`app.py:398-399`) or `publish_response` (`app.py:369-370`,
  `378-379`). It reaches `process_message` (`app.py:631-641`), which leaves the SQS message
  undeleted. The message becomes visible again and the whole inventory sync runs again, failing at
  the same point each time until the queue's redrive limit.
- The IAM entitlement request is never published for that account (`app.py:406`).
- Any inventory result publish for that message happens before the failure (`app.py:348-379`), so
  each retry repeats it.

### Gap 2: no validation of the requested role

`authlibrary.py:22` assumes any non-empty string the request carries. The console validates, but
the request crosses a queue, and this service is the trust boundary for its own STS calls. A bad or
tampered value should never route the worker into an arbitrary role. The worker's identity policy
limits what it can assume, but this code should not rely on that alone.

### Gap 3: the chosen role is not logged

There is no log line saying which first-hop role was used or that a fallback happened. Rollout
verification and incident triage need it.

### Gap 4: the continuation payload drops the auth fields

When a sync returns more pages, `publish_response` republishes a payload to `requestTopic`
(`app.py:346-351`). That payload takes `externalRoleArn` and `externalId` from `body`
(`app.py:312-313`), which never holds them (`body` is built at `app.py:147-185`), and it has no
`cdxCustomerAssumeRoleArn` or `loggingAccount`. No AWS module in this repo sets `hasNextPage` to
true (`cartography/intel/aws/__init__.py:640-643` resets it), so this path looks unreachable for
AWS today. If it ever fires, the next message has no customer role at all. Low priority; fix it
in the same change because it is three lines.

### Gap 5: customer hop always asks for 4 hours

See "Session duration" above. The first customer `AssumeRole` always fails with a role chaining
`ValidationError` and is retried at 1 hour. Harmless but doubles STS calls and may add failed
`AssumeRole` entries to customer CloudTrail, which is confusing during verification. Optional
cleanup: ask for 1 hour directly.

### Gap 6: external ID reaches logs

The contract says never log the external ID. These lines log the full request, which carries
`externalId` and `loggingAccount.externalId`:

- `app.py:110-115`: error log with `extra={"context": args}`.
- `app.py:519`: debug log of the full message (Lambda path).
- `app.py:595`, `app.py:613-616`, `app.py:622-629`: debug logs of the message body.
- `app.py:669-675`: info log of the message body when processing fails.
- `app.py:632-640`: error log of the message body. Error level reaches Sentry.

The comment at `app.py:551` already says the raw body must not be logged. Out of scope for the role
change itself, but it should be fixed in the same series.

## Required changes

### `libraries/authlibrary.py`

Add one resolver that turns the requested ARN into the ARN to assume, and use it in `assume_role`.
The Cloudanix account ID is taken from the configured common role ARN, so no new setting is needed
(`context.aws_account_id` is only set on Lambda, `app.py:58-59`, so it is not usable on EKS).

```python
import re

CONNECTION_ROLE_NAME = re.compile(r"cdx-customer-conn-[a-z0-9]+")
CDX_ROLE_SESSION_NAME = "cdx-cross-account-session-cartography"
CUSTOMER_SESSION_SECONDS = 3600  # role chaining caps chained sessions at 1 hour


class AuthLibrary:
    def _resolve_cdx_role_arn(self, requested) -> str:
        """Return the Cloudanix-account role to assume first.

        Accepts only this account's cdx-customer-conn-* roles or the configured common role.
        Missing or empty uses the common role (older consoles send nothing). Anything else is
        logged and replaced by the common role.
        """
        common = self.context.cross_account_role_arn
        if not isinstance(requested, str) or not requested:
            return common
        if requested == common:
            return common
        if self._is_connection_role(requested, common):
            return requested
        self.context.logger.warning(
            "Rejected cdx role ARN from request, using common role",
            extra={"requested_cdx_role_arn": requested},
        )
        return common

    @staticmethod
    def _is_connection_role(arn: str, common: str) -> bool:
        account_id = common.split(":")[4] if common.count(":") >= 5 else ""
        if not account_id:
            return False  # cannot tell our account; fail closed to the common role
        prefix = f"arn:aws:iam::{account_id}:role/"
        return arn.startswith(prefix) and CONNECTION_ROLE_NAME.fullmatch(arn[len(prefix):]) is not None
```

`assume_role` then becomes:

```python
    def assume_role(self, args):
        cdx_role_arn = self._resolve_cdx_role_arn(args.get("cdx_customer_assume_role_arn"))
        self.context.logger.info(
            "Assuming customer role via cdx role",
            extra={"cdx_role_arn": cdx_role_arn, "customer_role_arn": args.get("customer_role_arn")},
        )
        session = self._get_cross_account_session(cdx_role_arn)
        ...
```

Notes:

- The `fullmatch` on the role name rejects role paths (`role/x/cdx-customer-conn-1`), upper case,
  whitespace and suffixes. The pattern matches the console's own check.
- `_get_cross_account_session` keeps its `or self.context.cross_account_role_arn` fallback so
  direct callers and the existing test keep working.
- Never add `customer_external_id` or credentials to any log `extra`.
- Optional (Gap 5): call the customer hop once with `DurationSeconds=CUSTOMER_SESSION_SECONDS` and
  drop the 4-hour attempt and its retry branch. Keep the AccessDenied fail-fast handling.
- No credential cache. The EKS worker handles one message per process (`app.py:711-718`), and the
  three assume calls per message are cheap. If a cache is ever added, key it by the first-hop role
  ARN and by (customer role ARN, external ID), and check expiry, so two customers never share an
  entry.

### `app.py`

Gap 1, the actual bug. Read the logging account's own key and do not fall back to the top-level one:

```python
def get_logging_account_auth_creds(context, args):
    auth_helper = AuthLibrary(context)
    logging_account = args.get("loggingAccount", {})

    if context.app_env == "PRODUCTION" or context.app_env == "DEBUG":
        auth_params = {
            "customer_role_session_name": str(uuid.uuid4()),
            "customer_role_arn": logging_account.get("externalRoleArn"),
            "customer_external_id": logging_account.get("externalId"),
            # The logging account is its own source with its own cdx role. Never use the top-level
            # value here: it belongs to the main source. Missing means the common role.
            "cdx_customer_assume_role_arn": logging_account.get("cdxCustomerAssumeRoleArn"),
        }
```

Why no fallback to the top-level value: a current console always sends both values, and an older
console sends neither. Falling back would bring Gap 1 back for any message that has the top-level
value but not the nested one.

Gap 4, continuation payload (`app.py:312-313`): take the auth fields from `args`, which is the
original request, and carry the role fields through:

```python
                "externalRoleArn": args.get("externalRoleArn"),
                "externalId": args.get("externalId"),
                "cdxCustomerAssumeRoleArn": args.get("cdxCustomerAssumeRoleArn"),
                "loggingAccount": args.get("loggingAccount"),
                "primaryRegion": args.get("primaryRegion"),
```

Gap 6, logging: replace the full-body and `args` logs listed above with a small dict of
non-secret identifiers (`templateType`, `eventId`, `sessionString`, `dc`, workspace id). One helper
used by all five sites is enough.

### Infrastructure (outside this repo)

- Each `cdx-customer-conn-*` role must trust the same worker principal that the common role trusts
  today for cartography, because the code assumes it directly from the worker's default
  credentials with `sts:AssumeRole`. If the connection roles trust only an OIDC web identity
  (`sts:AssumeRoleWithWebIdentity`) and not the worker's IAM role, this code cannot reach them. In
  that case either add the worker role to the connection role trust (preferred: one hop, same as
  today) or change the first hop to `assume_role_with_web_identity` using the pod's token file.
  Do not chain common role then connection role.
- The worker's identity policy must allow `sts:AssumeRole` on
  `arn:aws:iam::<cloudanix account>:role/cdx-customer-conn-*`.
- When the console's egress IP trust condition is turned on (off by default), the customer role
  trust will require `aws:SourceIp`. The EKS egress (NAT) IPs used by cartography must be in the
  console's egress IP list, or the customer hop fails with AccessDenied.

## Tests to add or update

`tests/unit/test_authlibrary.py`:

- Update the constants so the request ARN is a valid connection role, for example
  `DEFAULT = "arn:aws:iam::123456789012:role/common-role"` and
  `REQUEST = "arn:aws:iam::123456789012:role/cdx-customer-conn-abc123"`. With validation in place
  the current `role/request` value would be rejected and
  `test_assume_role_passes_cdx_customer_assume_role_arn_and_customer_params` would fail.
- `_resolve_cdx_role_arn` accepts a connection role in the Cloudanix account.
- Accepts the common role ARN.
- Returns the common role, with no warning, for `None`, `""` and a non-string (for example a dict).
- Returns the common role and logs one warning for: a connection role in another account
  (`arn:aws:iam::210987654321:role/cdx-customer-conn-abc123`), a different role name, a role path
  (`role/x/cdx-customer-conn-abc123`), upper case, trailing whitespace, `cdx-customer-conn-` with no
  id.
- Returns the common role when `cross_account_role_arn` is empty or malformed (fail closed).
- `assume_role` with a rejected ARN calls `_get_cross_account_session` with the common role.
- No log call made by `assume_role` contains the external ID value (assert on the mock logger's
  call arguments).
- If Gap 5 is done: the customer hop is called once with `DurationSeconds=3600`.

New `tests/unit/test_app_auth_creds.py` (patch `app.AuthLibrary`, set
`context.app_env = "PRODUCTION"`):

- `get_auth_creds` passes the top-level `cdxCustomerAssumeRoleArn`.
- `get_logging_account_auth_creds` passes `loggingAccount.cdxCustomerAssumeRoleArn` when top-level
  and nested values differ (the regression test for Gap 1; it fails on `main` today).
- `get_logging_account_auth_creds` passes `None` when only the top-level value is present (no
  fallback to the main source's role).
- Both functions pass `None` when no role fields are present (older console).
- If Gap 4 is done: `publish_response` continuation payload carries `externalRoleArn`,
  `externalId`, `cdxCustomerAssumeRoleArn` and `loggingAccount` from the request.

## Rollout and compatibility

- **Older consoles** send no role fields. Both functions pass `None`, the resolver returns the
  common role, behavior is identical to today.
- **Current console, source not migrated** sends the common role ARN. Accepted as-is.
- **Current console, source migrated** sends its connection role. Accepted when it matches the
  pattern; otherwise warned and replaced by the common role, which the migrated customer role no
  longer trusts, so the assume fails loudly instead of using an unexpected role.
- **Deploy order.** Cartography first (it is safe with any console), then the console change that
  migrates sources. Do not migrate any source that has a logging account until this fix is live,
  or that account's IAM entitlement refresh breaks and its inventory messages retry (Gap 1).
- **Rollback.** Reverting cartography restores today's behavior. Sources already migrated would
  then fail on the logging account again, so rollback of cartography should be paired with pausing
  source migration.
- No config change is required. `CDX_CROSS_ACCOUNT_ROLE_ARN` stays the common role and also
  supplies the Cloudanix account ID for validation.

## Verification steps

Use a test customer account (placeholder `111111111111`) with a separate logging account (placeholder
`222222222222`), connected as two sources. The Cloudanix account is shown as `123456789012`.

1. **Unit tests**: `make test_unit`, plus the new tests above. The Gap 1 regression test should fail
   on `main` before the fix and pass after.
2. **Main source migrated, logging source not.** Trigger an AWS inventory sync for the main source.
   - Worker logs show `Assuming customer role via cdx role` twice with
     `cdx_role_arn = arn:aws:iam::123456789012:role/cdx-customer-conn-<main id>` and once with the
     common role (the logging account).
   - In `111111111111` CloudTrail, `AssumeRole` events for the customer role show
     `userIdentity.arn = arn:aws:sts::123456789012:assumed-role/cdx-customer-conn-<main id>/cdx-cross-account-session-cartography`.
   - In `222222222222` CloudTrail, the `AssumeRole` caller is the common role session.
3. **Both migrated.** Repeat. In `222222222222` the caller is now
   `assumed-role/cdx-customer-conn-<logging id>/cdx-cross-account-session-cartography`, and there
   are no `AccessDenied` `AssumeRole` events. The IAM entitlement request is published and the SQS
   message is deleted (no second sync for the same event).
4. **Validation.** In a non-production environment, send a message with
   `cdxCustomerAssumeRoleArn` set to a role in another account. The worker logs one warning with
   the rejected ARN and uses the common role. Cloudanix-account CloudTrail shows no `AssumeRole`
   on the rejected ARN.
5. **Older console.** Send a message with no role fields. Behavior and CloudTrail callers match
   today (common role for both).
6. **Logs.** Search worker logs and Sentry for the test external IDs. There should be no matches.

Helpful CloudTrail query in the customer account:

```
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
  --start-time <sync start> \
  --query 'Events[].CloudTrailEvent' --output text \
  | jq -r 'select(.requestParameters.roleArn | test("<customer role name>")) | [.eventTime, .userIdentity.arn, (.errorCode // "ok")] | @tsv'
```

## Open questions

- Which principal do cartography's EKS pods use for the first hop (IRSA role, Pod Identity, or node
  role)? The connection role trust and the worker's `sts:AssumeRole` permission must match it. Not
  visible from this repo.
- Do connection roles' permission policies restrict `sts:AssumeRole` to their own customer role?
  If not, the "connection role A, common logging role" case in Gap 1 silently succeeds across
  sources instead of failing.
