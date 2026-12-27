import asyncio
import logging
import re
import sys
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from datetime import timezone
from functools import partial
from functools import wraps
from string import Template
from typing import Any
from typing import Awaitable
from typing import BinaryIO
from typing import Callable
from typing import cast
from typing import Dict
from typing import Iterable
from typing import Iterator
from typing import List
from typing import Optional
from typing import Set
from typing import Tuple
from typing import TypeVar
from typing import Union

import backoff
import boto3
import botocore
import neo4j
import requests
from requests.exceptions import RequestException

from cartography.graph.job import GraphJob
from cartography.graph.statement import get_job_shortname
from cartography.stats import get_stats_client
from cartography.stats import ScopedStatsClient


if sys.version_info >= (3, 7):
    from importlib.resources import open_binary, read_text
else:
    from importlib_resources import open_binary, read_text

logger = logging.getLogger(__name__)


STATUS_SUCCESS = 0
STATUS_FAILURE = 1
STATUS_KEYBOARD_INTERRUPT = 130
DEFAULT_BATCH_SIZE = 1000


def get_azure_resource_group_name(id: str) -> str:
    resource_group = ""
    id = id.lower()
    if id is not None and "resourcegroups" in id:
        x = id.split("/")
        resource_group = x[x.index("resourcegroups") + 1]
        return resource_group

    return resource_group


def run_analysis_job(
    filename: str,
    neo4j_session: neo4j.Session,
    common_job_parameters: Dict,
    package: str = "cartography.data.jobs.analysis",
) -> None:
    """
    Enriches existing graph data with analysis jobs. This is designed for use with the sync stage
    cartography.intel.analysis.
    Runs the queries in the given Python `package` directory (cartography.data.jobs.analysis by default) for the given
    `filename`. All queries in this directory are intended to be run at the end of a full graph sync. As such, they are
    not scoped to a single sub resource. That is they will apply to _all_ AWS accounts/_all_ GCP projects/_all_ Okta
    organizations/etc.
    """
    GraphJob.run_from_json(
        neo4j_session,
        read_text(
            package,
            filename,
        ),
        common_job_parameters,
        get_job_shortname(filename),
    )


# Identifiers worth putting in a failed-analysis-job log line; whichever the provider sets are logged.
ANALYSIS_SCOPE_KEYS = (
    "WORKSPACE_ID",
    "AWS_ID",
    "GCP_PROJECT_ID",
    "AZURE_TENANT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "OCI_TENANCY_ID",
    "OCI_COMPARTMENT_ID",
)

# Analysis jobs that failed in the current sync, for the sync response. A ContextVar, not a module global, because one
# process serves concurrent sync requests on separate threads; each thread sees only the list its own sync set.
# Not common_job_parameters: that dict is passed to Neo4j as query parameters. Analysis jobs run on the sync's own
# thread today; a job moved into a ThreadPoolExecutor worker would still be logged but not collected.
_failed_analysis_jobs: ContextVar[Optional[List[Dict[str, Any]]]] = ContextVar("failed_analysis_jobs", default=None)


@contextmanager
def collect_failed_analysis_jobs() -> Iterator[List[Dict[str, Any]]]:
    """
    Collect the analysis jobs run_analysis_job_logged lets fail inside this block.
    Yields the list it appends to; each entry is {"job": <job file>, "scope": {<ANALYSIS_SCOPE_KEYS that were set>}}.
    """
    failed: List[Dict[str, Any]] = []
    token = _failed_analysis_jobs.set(failed)
    try:
        yield failed
    finally:
        _failed_analysis_jobs.reset(token)


# Time budget of the current sync and the services it cut short, for the sync response. ContextVars for the same reason
# as _failed_analysis_jobs. Services sync in ThreadPoolExecutor workers, so the pool must submit through
# contextvars.copy_context().run for a worker to see them (the copied context shares the list object).
_sync_deadline: ContextVar[Optional[float]] = ContextVar("sync_deadline", default=None)
_withheld_services: ContextVar[Optional[List[str]]] = ContextVar("withheld_services", default=None)
# Plain string, not a ContextVar: the GCP timeout watchdog reads this from another thread.
_sync_step = "starting"
_sync_step_lock = threading.Lock()


class SyncDeadlineExceeded(Exception):
    """The sync used up its time budget; the service that raised it stopped before its cleanup."""


@contextmanager
def sync_deadline(budget_seconds: Optional[float]) -> Iterator[None]:
    """
    Give the syncs inside this block a time budget, enforced by check_sync_deadline. A falsy budget sets none.

    Exists because a serverless host kills the process at its timeout with no chance to publish a reply (the GCP
    cartographyworker at 540s, cloudanix-web #5336 / #5688). Stopping a service early and publishing what is
    done beats that.
    """
    token = _sync_deadline.set(time.monotonic() + budget_seconds if budget_seconds else None)
    try:
        yield
    finally:
        _sync_deadline.reset(token)


def set_sync_step(step: str) -> None:
    """Name the work in flight, so a timeout reply can say where the worker was."""
    global _sync_step
    with _sync_step_lock:
        _sync_step = step


def current_sync_step() -> str:
    with _sync_step_lock:
        return _sync_step


def check_sync_deadline(where: str) -> None:
    """
    Raise SyncDeadlineExceeded when the sync's budget is spent. Call it between units of work in a long fan-out loop.

    GCP BigQuery, VM precheck, and load-balancer backend members do this today: those are the loops
    measured past the cartographyworker budget.
    """
    deadline = _sync_deadline.get()
    if deadline is not None and time.monotonic() > deadline:
        raise SyncDeadlineExceeded(where)


@contextmanager
def collect_withheld_services() -> Iterator[List[str]]:
    """Collect the services record_withheld_service names inside this block (sync names, e.g. "bigquery")."""
    withheld: List[str] = []
    token = _withheld_services.set(withheld)
    try:
        yield withheld
    finally:
        _withheld_services.reset(token)


def record_withheld_service(service: str) -> None:
    """Note a service that stopped on SyncDeadlineExceeded: its graph data is partial and its cleanup did not run."""
    withheld = _withheld_services.get()
    if withheld is not None and service not in withheld:
        withheld.append(service)


def withheld_services() -> List[str]:
    """The services recorded so far in the enclosing collect_withheld_services block ([] outside one)."""
    return list(_withheld_services.get() or [])


def run_analysis_job_logged(
    filename: str,
    neo4j_session: neo4j.Session,
    common_job_parameters: Dict,
    package: str = "cartography.data.jobs.analysis",
) -> None:
    """
    Same as run_analysis_job, but a failure is logged at error level (job name, account/project ids, traceback) and
    recorded for collect_failed_analysis_jobs instead of raised. Provider syncs run their analysis jobs in sequence, so
    a raise from one job would skip every later job for that account and leave their exposure values stale. Statements
    inside the failing job still stop at the first error (later statements can depend on earlier ones, e.g. reset then
    set).
    Integration tests call run_analysis_job directly, so they still see failures.
    """
    run_analysis_step_logged(
        filename, lambda: run_analysis_job(filename, neo4j_session, common_job_parameters, package),
        common_job_parameters,
    )


def run_analysis_step_logged(name: str, step: Callable[[], Any], common_job_parameters: Dict) -> None:
    """
    Run one post-sync analysis step (a job file or Python code such as the exposure layers). A failure is logged at
    error level and recorded for collect_failed_analysis_jobs under `name` instead of raised, so the sync response
    tells the caller which step failed for which account and later steps still run.
    """
    try:
        step()
    except Exception:
        scope = {key: common_job_parameters[key] for key in ANALYSIS_SCOPE_KEYS if key in common_job_parameters}
        logger.error(
            "Analysis job '%s' failed for %s; continuing with the remaining analysis jobs.",
            name,
            scope,
            exc_info=True,
        )
        failed = _failed_analysis_jobs.get()
        if failed is not None:
            failed.append({"job": name, "scope": scope})


def run_analysis_and_ensure_deps(
    analysis_job_name: str,
    resource_dependencies: Set[str],
    requested_syncs: Set[str],
    common_job_parameters: Dict[str, Any],
    neo4j_session: neo4j.Session,
) -> None:
    """
    Runs analysis job only if the given set of resource dependencies was included in the requested_syncs.
    :param analysis_job_name: The name of the analysis job to run e.g. "aws_foreign_accounts.json"
    :param resource_dependencies: Set of resource sync names that must succeed in order to run the given analysis job.
    If there are no requirements, specify the empty set.
    :param requested_syncs: The value passed to cartography.config requested syncs as a set of strings.
    :param common_job_parameters: The common job params dict used in cartography.
    :param neo4j_session: The neo4j session object.
    """
    if not resource_dependencies.issubset(requested_syncs):
        logger.info(
            f"Did not run {analysis_job_name} because it needs {resource_dependencies} to be included "
            f"as a requested sync. You specified: {requested_syncs}. If you want this job to run, please change your "
            f"CLI args/cartography config so that all required resources are included.",
        )
        return

    run_analysis_job(
        analysis_job_name,
        neo4j_session,
        common_job_parameters,
    )


def run_scoped_analysis_job(
    filename: str,
    neo4j_session: neo4j.Session,
    common_job_parameters: Dict,
    package: str = "cartography.data.jobs.scoped_analysis",
) -> None:
    """
    Enriches existing graph data scoped to a given sub resource - e.g. the current AWS account.
    Runs the queries in the cartography.data.jobs.scoped_analysis directory for the given `filename`. View the queries
    in cartography.data.jobs.scoped_analysis for specifics.
    """
    run_analysis_job(
        filename,
        neo4j_session,
        common_job_parameters,
        package,
    )


def run_cleanup_job(
    filename: str,
    neo4j_session: neo4j.Session,
    common_job_parameters: Dict,
    package: str = "cartography.data.jobs.cleanup",
    retry: int = 1,
) -> None:
    try:
        GraphJob.run_from_json(
            neo4j_session,
            read_text(
                package,
                filename,
            ),
            common_job_parameters,
            get_job_shortname(filename),
            is_cleanup=True,
        )

    except Exception as e:
        logger.warning(
            f"Failed to cleanup - {filename}. parameters - {common_job_parameters}, Error - {e}",
        )
        # to handle deadlocks retry transaction
        if retry < 2:
            retry += 1
            run_cleanup_job(
                filename=filename,
                neo4j_session=neo4j_session,
                common_job_parameters=common_job_parameters,
                retry=retry,
            )


def merge_module_sync_metadata(
    neo4j_session: neo4j.Session,
    group_type: str,
    group_id: Union[str, int],
    synced_type: str,
    update_tag: int,
    stat_handler: ScopedStatsClient,
) -> None:
    """
    This creates `ModuleSyncMetadata` nodes when called from each of the individual modules or sub-modules.
    The 'types' used here should be actual node labels. For example, if we did sync a particular AWSAccount's S3Buckets,
    the `grouptype` is 'AWSAccount', the `groupid` is the particular account's `id`, and the `syncedtype` is 'S3Bucket'.

    :param neo4j_session: Neo4j session object
    :param group_type: The parent module's type
    :param group_id: The parent module's id
    :param synced_type: The sub-module's type
    :param update_tag: Timestamp used to determine data freshness
    """
    template = Template("""
        MERGE (n:ModuleSyncMetadata{id:'${group_type}_${group_id}_${synced_type}'})
        ON CREATE SET
            n:SyncMetadata, n.firstseen=timestamp()
        SET n.syncedtype='${synced_type}',
            n.grouptype='${group_type}',
            n.groupid='${group_id}',
            n.lastupdated=$UPDATE_TAG
    """)
    neo4j_session.run(
        template.safe_substitute(
            group_type=group_type, group_id=group_id, synced_type=synced_type,
        ),
        UPDATE_TAG=update_tag,
    )
    stat_handler.incr(f"{group_type}_{group_id}_{synced_type}_lastupdated", update_tag)


def load_resource_binary(package: str, resource_name: str) -> BinaryIO:
    return open_binary(package, resource_name)


R = TypeVar("R")
F = TypeVar("F", bound=Callable[..., Any])


def timeit(method: F) -> F:
    """
    This decorator uses statsd to time the execution of the wrapped method and sends it to the statsd server.
    This is only active if config.statsd_enabled is True.
    :param method: The function to measure execution
    """

    # Allow access via `inspect` to the wrapped function. This is used in integration tests to standardize param names.
    @wraps(method)
    def timed(*args, **kwargs):  # type: ignore
        stats_client = get_stats_client(method.__module__)
        if stats_client.is_enabled():
            timer = stats_client.timer(method.__name__)
            timer.start()
            result = method(*args, **kwargs)
            timer.stop()
            return result
        else:
            # statsd is disabled, so don't time anything
            return method(*args, **kwargs)

    return cast(F, timed)


def aws_paginate(
    client: boto3.client,
    method_name: str,
    object_name: str,
    **kwargs: Any,
) -> List[Dict]:
    """
    Helper method for boilerplate boto3 pagination
    The **kwargs will be forwarded to the paginator
    """
    paginator = client.get_paginator(method_name)
    items = []
    i = 0
    for i, page in enumerate(paginator.paginate(**kwargs), start=1):
        if i % 100 == 0:
            logger.info(f"fetching page number {i}")
        if object_name in page:
            items.extend(page[object_name])
        else:
            logger.warning(
                f"""aws_paginate: Key "{object_name}" is not present, check if this is a typo.
If not, then the AWS datatype somehow does not have this key.""",
            )
    return items


AWSGetFunc = TypeVar("AWSGetFunc", bound=Callable[..., List])

# fix for AWS TooManyRequestsException
# https://github.com/lyft/cartography/issues/297
# https://github.com/lyft/cartography/issues/243
# https://github.com/lyft/cartography/issues/65
# https://github.com/lyft/cartography/issues/25


# Denials the customer controls (IAM policy, SCP, region not enabled). Expected,
# so callers log them below error level to keep them out of Sentry.
AWS_ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthFailure",
    "AuthorizationError",
    "Client.UnauthorizedOperation",
    "OptInRequired",
    "UnauthorizedOperation",
    "UnrecognizedClientException",
}
SCP_DENY_PHRASE = "explicit deny in a service control policy"


def is_aws_access_denied(e: Exception) -> bool:
    """
    True when `e` is a botocore ClientError caused by an IAM/SCP denial or a disabled region.
    """
    if not isinstance(e, botocore.exceptions.ClientError):
        return False
    error = e.response.get("Error", {})
    return error.get(
        "Code", "",
    ) in AWS_ACCESS_DENIED_CODES or SCP_DENY_PHRASE in error.get("Message", "")


def log_aws_error(log: logging.Logger, message: str, e: Exception) -> None:
    """
    Log a failed AWS call: info for customer IAM/SCP/region denials (expected, so they stay
    out of Sentry), error for anything else.
    """
    if is_aws_access_denied(e):
        log.info(message)
        return
    log.error(message, exc_info=True)


def backoff_handler(details: Dict) -> None:
    """
    Handler that will be executed on exception by backoff mechanism
    """
    logger.warning(
        "Backing off {wait:0.1f} seconds after {tries} tries. Calling function {target}".format(
            **details,
        ),
    )


# TODO Move this to cartography.intel.aws.util.common
def aws_handle_regions(func: AWSGetFunc) -> AWSGetFunc:
    """
    A decorator for returning a default value on functions that would return a client error
     like AccessDenied for opt-in AWS regions, and other regions that might be disabled.

    The convenience of this decorator is that it auto-catches some of the potential
     Exceptions related to opt-in regions, and returns the specified `default_return_value`.

    This should be used on `get_` functions that normally return a list of items.
    """
    # Skipped on top of is_aws_access_denied, which covers the IAM/SCP/opt-in denials.
    ERROR_CODES = [
        "InvalidClientTokenId",
        "InternalServerErrorException",
    ]

    @wraps(func)
    # fix for AWS TooManyRequestsException
    # https://github.com/lyft/cartography/issues/297
    # https://github.com/lyft/cartography/issues/243
    # https://github.com/lyft/cartography/issues/65
    # https://github.com/lyft/cartography/issues/25
    @backoff.on_exception(
        backoff.expo,
        botocore.exceptions.ClientError,
        max_tries=3,
        max_time=600,
        on_backoff=backoff_handler,
    )
    def inner_function(*args, **kwargs):  # type: ignore
        try:
            return func(*args, **kwargs)
        except botocore.exceptions.ClientError as e:
            # The account is not authorized to use this service in this region
            # so we can continue without raising an exception
            if is_aws_access_denied(e) or e.response["Error"]["Code"] in ERROR_CODES:
                logger.warning(
                    "{} in this region. Skipping...".format(
                        e.response["Error"]["Message"],
                    ),
                )
                return []
            else:
                raise

    return cast(AWSGetFunc, inner_function)


def dict_value_to_str(obj: Dict, key: str) -> Optional[str]:
    """
    Convert the value referenced by the key in the dict to a string, if it exists, and return it. If it doesn't exist,
    return None.
    """
    value = obj.get(key)
    if value is not None:
        return str(value)
    else:
        return None


def dict_value_to_iso(obj: Dict, key: str) -> Optional[str]:
    """
    ISO-8601 string of the datetime under key, to whole seconds ('2026-10-30T10:00:00+00:00'), or None if absent.
    The AWS evaluator parses graph-sourced dates with '%Y-%m-%dT%H:%M:%S%z', which neither str(datetime) (space
    separator) nor fractional seconds satisfy. Non-datetime values fall back to str().
    """
    value = obj.get(key)
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    return dict_value_to_str(obj, key)


def dict_date_to_epoch(obj: Dict, key: str) -> Optional[int]:
    """
    Convert the date referenced by the key in the dict to an epoch timestamp, if it exists, and return it. If it
    doesn't exist, return None.
    """
    value = obj.get(key)
    if value is not None:
        return int(value.timestamp())
    else:
        return None


def camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def normalize_datetime(date_str: Optional[str]):
    """
    Normalize an ISO 8601 datetime string to a standard UTC format and compute its timestamp.

    Returns a tuple (iso_str, timestamp_ms):
      - iso_str: "YYYY-MM-DDTHH:MM:SSZ" normalized to UTC, no sub-second precision
      - timestamp_ms: integer milliseconds since Unix epoch

    Returns (None, None) if the input is None, empty, or cannot be parsed.
    """
    if not date_str:
        return None, None
    try:
        # fromisoformat in Python < 3.11 does not handle 'Z' suffix
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        dt_utc = dt.astimezone(timezone.utc)
        iso_str = dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        timestamp_ms = int(dt_utc.timestamp() * 1000)
        return iso_str, timestamp_ms
    except (ValueError, TypeError):
        return None, None


def batch(items: Iterable, size: int = DEFAULT_BATCH_SIZE) -> List[List]:
    """
    Takes an Iterable of items and returns a list of lists of the same items,
     batched into chunks of the provided `size`.

    Use:
    x = [1,2,3,4,5,6,7,8]
    batch(x, size=3) -> [[1, 2, 3], [4, 5, 6], [7, 8]]
    """
    items = list(items)
    return [items[i: i + size] for i in range(0, len(items), size)]


def is_throttling_exception(exc: Exception) -> bool:
    """
    Returns True if the exception is caused by a client libraries throttling mechanism
    """
    # https://boto3.amazonaws.com/v1/documentation/api/1.19.9/guide/error-handling.html
    if isinstance(exc, botocore.exceptions.ClientError):
        if exc.response["Error"]["Code"] in ["LimitExceededException", "Throttling"]:
            return True
    # add other exceptions here, if needed, like:
    # https://cloud.google.com/python/docs/reference/storage/1.39.0/retry_timeout#configuring-retries
    # if isinstance(exc, google.api_core.exceptions.TooManyRequests):
    #     return True
    return False


def to_asynchronous(func: Callable[..., R], *args: Any, **kwargs: Any) -> Awaitable[R]:
    """
    Returns a Future that will run a function and its arguments in the default threadpool.
    Helper until we start using python 3.9's asyncio.to_thread

    Calls are also wrapped within a backoff decorator to handle throttling errors.

    :param func: the function to be wrapped by the Future
    :param args: a series of arguments to be passed into func
    :param kwargs: a series of keyword arguments to be passed into func

    example:
    def my_func(arg1, arg2, kwarg1):
        return arg1 + arg2 + kwarg1

    # normal synchronous call:
    result = my_func(1, 2, kwarg1=3)

    # asynchronous call:
    future = to_asynchronous(my_func, 1, 2, kwarg1=3)

    # the result is stored in the future, and can be retrieved
    # from within another async function with:
    await future

    # or from within a synchronous function with our helper:
    to_synchronous(future)

    NOTE: to use this in a Jupyter notebook, you need to do:
    # import nest_asyncio
    # nest_asyncio.apply()
    """
    CartographyThrottlingException = type(
        "CartographyThrottlingException", (Exception,), {},
    )

    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> R:
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            if is_throttling_exception(exc):
                raise CartographyThrottlingException from exc
            raise

    # don't use @backoff as decorator, to preserve typing
    wrapped = backoff.on_exception(backoff.expo, CartographyThrottlingException)(
        wrapper,
    )
    call = partial(wrapped, *args, **kwargs)
    return asyncio.get_event_loop().run_in_executor(None, call)


def to_synchronous(*awaitables: Awaitable[Any]) -> List[Any]:
    """
    Synchronously waits for the Awaitable(s) to complete and returns their result(s).
    See https://docs.python.org/3.8/library/asyncio-task.html#asyncio-awaitables

    :param awaitables: a series of Awaitable objects, with each object being its own argument.
        i.e., not a single list of Awaitables

    example:
    async def my_async_func(my_arg):
        return my_arg

    async def another_async_func(my_arg2):
        return my_arg2

    remember that an invocation of an async function returns a Future (Awaitable),
    which needs to be awaited to get the result. You cannot await a Future from within
    a non-async function, so you could use this helper to get the result from a Future

    future_1 = my_async_func(1)
    future_2 = another_async_func(2)

    results = to_synchronous(future_1, future_2)
    """
    return asyncio.get_event_loop().run_until_complete(asyncio.gather(*awaitables))


def make_requests_url(
    url: str, access_token: str, return_raw: bool = False, return_status: bool = False,
) -> Union[Dict, requests.Response, Tuple[Union[Dict, requests.Response], Optional[int]]]:
    try:
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        }
        response = requests.request(
            "GET",
            url,
            headers=headers,
        )

        if response.status_code != 200:
            logger.warning(
                f"non-200 response calling {url}: status={response.status_code} body={response.text[:100]!r}",
            )
            if return_status:
                return {}, response.status_code
            return {}

        payload: Union[Dict, requests.Response] = response if return_raw else response.json()
        if return_status:
            return payload, response.status_code
        return payload

    except RequestException as e:
        logger.info(f"failed to get response from {url}: {e}")
        if return_status:
            return {}, None
        return {}
