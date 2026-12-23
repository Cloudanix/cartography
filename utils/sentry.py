import os
from typing import Any
from typing import cast
from typing import Optional

import sentry_sdk
from sentry_sdk import capture_exception
from sentry_sdk import capture_message
from sentry_sdk.types import Breadcrumb
from sentry_sdk.types import BreadcrumbHint
from sentry_sdk.types import Event
from sentry_sdk.types import Hint

# Set traces_sample_rate to 1.0 to capture 100% of transactions for performance monitoring.
TRACES_SAMPLE_RATE = 0.1
FILTERED = "[Filtered]"
# A key whose normalized name (lowercase, no "_" or "-") contains any of these is treated as a
# credential. Written without separators so snake_case, kebab-case and the PascalCase keys AWS and
# Azure responses use (PrivateKey, ConnectionString) all match.
SENSITIVE_KEY_PARTS = (
    "token",
    "password",
    "passwd",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "keymaterial",
    "connectionstring",
    "accountkey",
    "credential",
    "session",
    "cookie",
    "bearer",
    "authorization",
    # externalId, external_id, X-Cloudanix-Aws-External-Id: the assume-role external ID.
    "externalid",
)
# Event sections that can carry caller-supplied data. Each is redacted by key name.
SCRUBBED_EVENT_SECTIONS = ("extra", "contexts", "request", "tags", "user")


def is_sensitive_key(key: str) -> bool:
    """Return True when a mapping key names a credential-like value."""
    normalized = key.lower().replace("_", "").replace("-", "")
    return any(part in normalized for part in SENSITIVE_KEY_PARTS)


def scrub(value: Any) -> Any:
    """Return a copy of value with every sensitive-keyed entry replaced by FILTERED, at any depth.

    Redaction is by key name only: a secret under a neutral key gets through, so code must still
    never put secret values into Sentry context. This is the second line of defense.
    """
    if isinstance(value, dict):
        return {key: FILTERED if is_sensitive_key(str(key)) else scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub(item) for item in value)
    return value


def _drop_frame_vars(container: Any) -> None:
    """Remove local variables from every stack frame under an exception or threads entry."""
    if not isinstance(container, dict):
        return
    for entry in container.get("values") or []:
        for frame in (entry.get("stacktrace") or {}).get("frames") or []:
            frame.pop("vars", None)


def scrub_breadcrumb(crumb: Breadcrumb, _hint: BreadcrumbHint) -> Breadcrumb:
    """Sentry before_breadcrumb hook: redact sensitive keys in breadcrumb data."""
    if "data" in crumb:
        crumb["data"] = scrub(crumb["data"])
    return crumb


def scrub_event(event: Event, _hint: Hint) -> Event:
    """Sentry before_send hook: drop frame locals and redact sensitive keys.

    Sync code holds raw AWS API responses (stack parameters, environment variables, policies) in
    local variables, so frame locals must never leave the process.
    """
    data = cast(dict, event)
    _drop_frame_vars(data.get("exception"))
    _drop_frame_vars(data.get("threads"))
    for section in SCRUBBED_EVENT_SECTIONS:
        if section in data:
            data[section] = scrub(data[section])
    breadcrumbs = data.get("breadcrumbs")
    if isinstance(breadcrumbs, dict):
        breadcrumbs["values"] = [scrub_breadcrumb(crumb, {}) for crumb in breadcrumbs.get("values") or []]
    return event


def init_sentry(dsn: Optional[str]) -> None:
    """Initialize Sentry with frame locals and PII off and the scrub hooks on."""
    sentry_sdk.init(
        dsn=dsn,
        traces_sample_rate=TRACES_SAMPLE_RATE,
        include_local_variables=False,
        send_default_pii=False,
        before_send=scrub_event,
        # The SDK skips before_send for transaction events, so they need their own hook.
        before_send_transaction=scrub_event,
        before_breadcrumb=scrub_breadcrumb,
    )


init_sentry(os.environ.get("CDX_SENTRY_DSN"))


def capture_error(
    message: str,
    error: BaseException,
    extra: Optional[dict],
):
    if os.getenv("CDX_APP_ENV") == "PRODUCTION":
        if extra:
            payload = scrub(extra)
            payload["message"] = message
            sentry_sdk.set_extra("context", payload)

        # If error is "Unable to retrieve routing information", skip it
        if str(error) == "Unable to retrieve routing information":
            return

        capture_exception(error)

    else:
        pass


def capture_warning(message: str, extra: dict | None = None, level: str = "warning"):
    if os.getenv("CDX_APP_ENV") == "PRODUCTION":
        if extra:
            sentry_sdk.set_context("context", scrub(extra))

        capture_message(message, level=level)

    else:
        pass
