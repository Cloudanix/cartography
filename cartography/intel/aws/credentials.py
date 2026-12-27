"""Refresh assumerole credentials during a long AWS inventory sync.

boto3 Sessions built from static keys do not refresh. A 1-hour token can expire
inside one service-group subrun, so assumerole sessions use botocore refreshable
credentials: both hops are assumed again when less than 5 minutes remain, and
again if a forced refresh is requested after ExpiredToken.
"""
import logging
import threading
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Any
from typing import Callable
from typing import Dict
from typing import Optional

import boto3
import botocore.exceptions
import botocore.session
from botocore.credentials import RefreshableCredentials

logger = logging.getLogger(__name__)

# Refresh this long before Expiration so in-flight AWS calls still have a live token.
REFRESH_IF_REMAINING = timedelta(minutes=5)
_REFRESH_TIMEOUT_SECONDS = int(REFRESH_IF_REMAINING.total_seconds())
EXPIRED_TOKEN_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
    },
)
_REFRESH_LOCK_KEY = "_refresh_lock"
_REFRESH_FAILED_KEY = "_refresh_failed"
_REFRESH_METHOD = "cdx-assumerole"
_REFRESH_STATE_LOCK = threading.Lock()
_REFRESH_FAILED = False
_REFRESH_ATTEMPTS = 3
_REFRESH_RETRY_SECONDS = 1
_CREDENTIAL_KEYS = (
    "aws_access_key_id",
    "aws_secret_access_key",
    "session_token",
    "expiration",
    "type",
    "primary_region",
)


class CredentialRefreshError(Exception):
    """Raised when a new assumerole session cannot be minted. The subrun must fail."""


def is_expired_token_error(error: BaseException) -> bool:
    """True when `error` or its cause is an AWS expired-token ClientError."""
    seen = set()
    current: Optional[BaseException] = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, botocore.exceptions.ClientError):
            code = current.response.get("Error", {}).get("Code", "")
            if code in EXPIRED_TOKEN_CODES:
                return True
        current = current.__cause__ or current.__context__
    return False


def can_build_session(creds: Any) -> bool:
    return isinstance(creds, dict) and creds.get("type") in ("self", "assumerole")


def refresh_failed(creds: Any = None) -> bool:
    if _REFRESH_FAILED:
        return True
    return isinstance(creds, dict) and bool(creds.get(_REFRESH_FAILED_KEY))


def reset_refresh_failure(creds: Any = None) -> None:
    """Clear the run-scoped refresh failure flag. Call at the start and end of an AWS sync."""
    global _REFRESH_FAILED
    with _REFRESH_STATE_LOCK:
        _REFRESH_FAILED = False
    if isinstance(creds, dict):
        creds.pop(_REFRESH_FAILED_KEY, None)


def _mark_refresh_failed(creds: Dict[str, Any]) -> None:
    global _REFRESH_FAILED
    creds[_REFRESH_FAILED_KEY] = True
    with _REFRESH_STATE_LOCK:
        _REFRESH_FAILED = True


def session_from_credentials(creds: Dict[str, Any]) -> boto3.session.Session:
    """Build a boto3 Session from the current keys, refreshing first when needed."""
    ensure_fresh_credentials(creds)
    if creds["type"] == "self":
        return boto3.Session(
            aws_access_key_id=creds["aws_access_key_id"],
            aws_secret_access_key=creds["aws_secret_access_key"],
        )
    if creds["type"] == "assumerole":
        if callable(creds.get("refresh")):
            return _refreshable_session(creds)
        return boto3.Session(
            aws_access_key_id=creds["aws_access_key_id"],
            aws_secret_access_key=creds["aws_secret_access_key"],
            aws_session_token=creds["session_token"],
        )
    raise CredentialRefreshError(f"Unsupported AWS credential type: {creds.get('type')}")


def ensure_fresh_credentials(
    creds: Dict[str, Any],
    force: bool = False,
    stale_key_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Re-assume when the token is inside the refresh window, or when `force` is set.

    No-op when the credentials are not assumerole, or when no refresh callback was attached
    (local CLI runs). Refresh failure raises CredentialRefreshError so the subrun stops
    instead of continuing on expired keys. A failure stays set for the rest of the run so a
    later successful refresh cannot re-enable cleanup for a service that already lost data.
    """
    if not isinstance(creds, dict) or creds.get("type") != "assumerole":
        return creds
    refresh = creds.get("refresh")
    if not callable(refresh):
        return creds

    lock = creds.setdefault(_REFRESH_LOCK_KEY, threading.Lock())

    with lock:
        if force and stale_key_id and creds.get("aws_access_key_id") != stale_key_id:
            return creds
        if not force and not _expires_soon(creds.get("expiration")):
            return creds
        logger.info("Refreshing AWS assumerole session")
        fresh = _refresh_with_retries(creds, refresh)
        if not isinstance(fresh, dict) or not fresh.get("aws_access_key_id"):
            _mark_refresh_failed(creds)
            raise CredentialRefreshError("Credential refresh returned no usable keys")
        _apply_fresh_credentials(creds, fresh)
        return creds


def _refresh_with_retries(creds: Dict[str, Any], refresh: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    last_error: Optional[BaseException] = None
    for attempt in range(1, _REFRESH_ATTEMPTS + 1):
        try:
            return refresh()
        except Exception as e:
            last_error = e
            logger.warning(
                "AWS assumerole refresh attempt %s of %s failed: %s",
                attempt,
                _REFRESH_ATTEMPTS,
                type(e).__name__,
            )
            if attempt < _REFRESH_ATTEMPTS:
                time.sleep(_REFRESH_RETRY_SECONDS)
    _mark_refresh_failed(creds)
    logger.error("Failed to refresh AWS assumerole session")
    raise CredentialRefreshError("Failed to refresh AWS assumerole session") from last_error


def attach_refresh(creds: Dict[str, Any], refresh: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """Keep the assume callback on the in-memory credentials used by the sync."""
    if isinstance(creds, dict) and creds.get("type") == "assumerole":
        creds["refresh"] = refresh
    return creds


def _refreshable_session(creds: Dict[str, Any]) -> boto3.session.Session:
    """Session whose clients re-assume when the 1-hour token is close to expiry."""

    def refresh_using() -> Dict[str, str]:
        # Botocore calls this when this session is inside the refresh window.
        # Reuse keys another worker already renewed; otherwise assume again.
        stale_key_id = creds.get("aws_access_key_id")
        ensure_fresh_credentials(creds)
        if _expires_soon(creds.get("expiration")):
            ensure_fresh_credentials(creds, force=True, stale_key_id=stale_key_id)
        return _credential_metadata(creds)

    refreshable = RefreshableCredentials.create_from_metadata(
        _credential_metadata(creds),
        refresh_using=refresh_using,
        method=_REFRESH_METHOD,
        advisory_timeout=_REFRESH_TIMEOUT_SECONDS,
        mandatory_timeout=_REFRESH_TIMEOUT_SECONDS,
    )
    botocore_session = botocore.session.get_session()
    botocore_session._credentials = refreshable
    return boto3.Session(botocore_session=botocore_session)


def _credential_metadata(creds: Dict[str, Any]) -> Dict[str, str]:
    expires_at = _as_utc(creds.get("expiration"))
    if expires_at is None:
        raise CredentialRefreshError("Assumerole credentials are missing an expiration")
    return {
        "access_key": creds["aws_access_key_id"],
        "secret_key": creds["aws_secret_access_key"],
        "token": creds["session_token"],
        "expiry_time": expires_at.isoformat(),
    }


def _apply_fresh_credentials(creds: Dict[str, Any], fresh: Dict[str, Any]) -> None:
    for key in _CREDENTIAL_KEYS:
        if key in fresh:
            creds[key] = fresh[key]


def _expires_soon(expiration: Any) -> bool:
    expires_at = _as_utc(expiration)
    if expires_at is None:
        return True
    return expires_at - datetime.now(timezone.utc) <= REFRESH_IF_REMAINING


def _as_utc(expiration: Any) -> Optional[datetime]:
    if expiration is None:
        return None
    if isinstance(expiration, datetime):
        if expiration.tzinfo is None:
            return expiration.replace(tzinfo=timezone.utc)
        return expiration.astimezone(timezone.utc)
    return None
