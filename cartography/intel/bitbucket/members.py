import logging
import time
from typing import Any
from typing import Dict
from typing import List
from typing import Tuple

import neo4j
import requests
from clouduniqueid.clouds.bitbucket import BitbucketUniqueId
from requests.exceptions import RequestException

from .common import cleanse_string
from .common import get_console_link
from cartography.util import make_requests_url
from cartography.util import run_cleanup_job
from cartography.util import timeit
logger = logging.getLogger(__name__)
bitbucket_linker = BitbucketUniqueId()


@timeit
def get_workspace_members(access_token: str, workspace: str) -> Tuple[List[Dict], bool]:
    """
    Return the members and whether every page was read.
    """
    url = f"https://api.bitbucket.org/2.0/workspaces/{workspace}/members?pagelen=100"
    members: List[Dict] = []

    while url:
        response, status = make_requests_url(url, access_token, return_status=True)
        if status != 200:
            logger.warning(
                "bitbucket member page failed after %s members were read: HTTP %s",
                len(members),
                status,
            )
            return members, False
        members.extend(response.get('values', []))
        url = response.get('next')

    return members, True


def transform_members(workspace_members: List[Dict], workspace: str) -> List[Dict]:
    transformed_members = []
    for member in workspace_members:
        try:
            member['workspace']['uuid'] = member['workspace']['uuid'].replace('{', '').replace('}', '')
            member['user']['uuid'] = member['user']['uuid'].replace('{', '').replace('}', '')

            member_name = (
                member["user"].get("nickname") or
                member["user"].get("display_name") or
                member["user"].get("uuid")
            )
            data = {
                "workspace": workspace,
                "member": cleanse_string(member_name),
            }
            member['uniqueId'] = bitbucket_linker.get_unique_id(service="bitbucket", data=data, resource_type="member")
            # Bitbucket has no per-user page; link the workspace's user directory.
            member['consolelink'] = get_console_link("member", workspace=workspace)
            transformed_members.append(member)

        except Exception as e:
            logger.warning(
                f"skipping malformed bitbucket member record for workspace={workspace}: {e}",
                extra={"member": member},
            )
            continue

    return transformed_members


def load_members_data(session: neo4j.Session, members_data: List[Dict], common_job_parameters: Dict) -> None:
    session.execute_write(_load_members_data, members_data, common_job_parameters)


def _load_members_data(tx: neo4j.Transaction, members_data: List[Dict], common_job_parameters: Dict) -> None:
    ingest_workspace = """
    UNWIND $membersData as member
    MERGE (mem:BitbucketMember{id: member.user.uuid})
    ON CREATE SET mem.firstseen = timestamp()

    SET mem.slug = member.slug,
    mem.type = member.user.type,
    mem.name= member.user.display_name,
    mem.account_id=member.user.account_id,
    mem.unique_id = member.uniqueId,
    mem.consolelink = member.consolelink,
    mem.lastupdated = $UpdateTag

    WITH mem,member
    MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(owner:BitbucketWorkspace{id:member.workspace.uuid})
    merge (owner)-[o:MEMBER]->(mem)
    ON CREATE SET o.firstseen = timestamp()
    SET o.lastupdated = $UpdateTag

    """
    tx.run(
        ingest_workspace,
        membersData=members_data,
        WORKSPACE_ID=common_job_parameters['WORKSPACE_ID'],
        UpdateTag=common_job_parameters['UPDATE_TAG'],
    )


def cleanup(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job('bitbucket_workspace_member_cleanup.json', neo4j_session, common_job_parameters)


def sync(
        neo4j_session: neo4j.Session,
        workspace_name: str,
        bitbucket_access_token: str,
        common_job_parameters: Dict[str, Any],
) -> None:
    """
    Performs the sequential tasks to collect, transform, and sync bitbucket data
    :param neo4j_session: Neo4J session for database interface
    :param common_job_parameters: Common job parameters containing UPDATE_TAG
    :return: Nothing
    """
    tic = time.perf_counter()
    logger.info("BEGIN Syncing Bitbucket Members", extra={"workspace": common_job_parameters["WORKSPACE_ID"], "slug": workspace_name, "start": tic})

    workspace_members, list_complete = get_workspace_members(bitbucket_access_token, workspace_name)
    workspace_members = transform_members(workspace_members, workspace_name)
    load_members_data(neo4j_session, workspace_members, common_job_parameters)
    if list_complete:
        cleanup(neo4j_session, common_job_parameters)
    else:
        logger.warning(
            "Bitbucket member list failed for workspace '%s'; skipping cleanup so current members stay in the graph.",
            workspace_name,
        )

    toc = time.perf_counter()
    logger.info("END Syncing Bitbucket Members", extra={"workspace": common_job_parameters["WORKSPACE_ID"], "slug": workspace_name, "end": toc, "duration": f"{toc - tic:0.4f}"})
