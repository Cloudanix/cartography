import logging
import time
from typing import Dict
from typing import List

import boto3
import neo4j
from botocore.exceptions import ClientError
from cloudconsolelink.clouds.aws import AWSLinker

from .util import get_botocore_config
from cartography.client.core.tx import load_graph_data
from cartography.graph.job import GraphJob
from cartography.models.aws.ec2.subnet_instance import EC2SubnetInstanceSchema
from cartography.util import run_cleanup_job
from cartography.util import timeit
# from cartography.intel.aws.util.common import get_default_vpc

logger = logging.getLogger(__name__)
aws_console_link = AWSLinker()


def get_default_vpc(ec2_client):
    try:
        response = ec2_client.describe_vpcs(
            Filters=[{'Name': 'isDefault', 'Values': ['true']}],
        )
        vpcs = response.get('Vpcs', [])

        if not vpcs:
            logger.info("No default VPC found.")
            return {}

        return vpcs[0]

    except Exception as e:
        logger.error(f"Error fetching default VPC: {e}")
        return {}


@timeit
def get_subnet_data(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    client = boto3_session.client('ec2', region_name=region, config=get_botocore_config())
    subnets = []
    try:

        paginator = client.get_paginator('describe_subnets')
        subnets: List[Dict] = []
        for page in paginator.paginate():
            subnets.extend(page['Subnets'])

        default_vpc = get_default_vpc(client)

        for subnet in subnets:
            if default_vpc and subnet.get('VpcId') != default_vpc.get('VpcId'):
                subnet['isDefault'] = False
            else:
                subnet['isDefault'] = True

            subnet['region'] = region
            subnet['consolelink'] = aws_console_link.get_console_link(arn=subnet['SubnetArn'])

    except ClientError:
        logger.warning(
            'ec2:describe_subnets failed; skipping cleanup so live subnets stay in the graph.',
            exc_info=True,
        )
        raise

    return subnets


@timeit
def load_subnets(
    neo4j_session: neo4j.Session, data: List[Dict], aws_account_id: str,
    aws_update_tag: int, workspace_id: str,
) -> None:

    subnet_props = """snet.lastupdated = $aws_update_tag,
    snet.name = subnet.CidrBlock, snet.cidr_block = subnet.CidrBlock,
    snet.available_ip_address_count = subnet.AvailableIpAddressCount, snet.default_for_az = subnet.DefaultForAz,
    snet.map_customer_owned_ip_on_launch = subnet.MapCustomerOwnedIpOnLaunch,snet.region = subnet.region,
    snet.state = subnet.State, snet.assignipv6addressoncreation = subnet.AssignIpv6AddressOnCreation,
    snet.map_public_ip_on_launch = subnet.MapPublicIpOnLaunch, snet.subnet_arn = subnet.SubnetArn,
    snet.availability_zone = subnet.AvailabilityZone, snet.availability_zone_id = subnet.AvailabilityZoneId,
    snet.subnetid = subnet.SubnetId, snet.arn = subnet.SubnetArn, snet.consolelink = subnet.consolelink,
    snet.is_default = subnet.isDefault
    """
    ingest_subnets = """
    UNWIND $DictList as subnet
    MERGE (snet:EC2Subnet{subnetid: subnet.SubnetId})
    ON CREATE SET snet.firstseen = timestamp()
    SET """ + subnet_props

    # A subnet shared into this account through RAM belongs to OwnerId, maybe another tenant: create a stub
    # if the owner is not synced, but never claim it or overwrite the owner's facts (is_default is computed
    # against this account's default VPC). It still joins its VPC, which this account's instances reach.
    ingest_shared_subnets = """
    UNWIND $DictList as subnet
    MERGE (snet:EC2Subnet{subnetid: subnet.SubnetId})
    ON CREATE SET snet.firstseen = timestamp(), """ + subnet_props

    owned = [s for s in data if s.get('OwnerId', aws_account_id) == aws_account_id]
    shared = [s for s in data if s.get('OwnerId', aws_account_id) != aws_account_id]

    ingest_subnet_vpc_relations = """
    UNWIND $DictList as subnet
    MATCH (aws:AWSAccount{id: $aws_account_id})-[:RESOURCE]->(snet:EC2Subnet{subnetid: subnet.SubnetId})
    MATCH (aws)-[:RESOURCE]->(vpc:AWSVpc{id: subnet.VpcId})
    MERGE (snet)-[r:MEMBER_OF_AWS_VPC]->(vpc)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """
    # A shared subnet and its VPC belong to OwnerId: linked only when an account of this workspace owns both.
    ingest_shared_subnet_vpc_relations = """
    UNWIND $DictList as subnet
    MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(:AWSOrganization)-[:OWNER]->(owner:AWSAccount)
        -[:RESOURCE]->(snet:EC2Subnet{subnetid: subnet.SubnetId})
    MATCH (owner)-[:RESOURCE]->(vpc:AWSVpc{id: subnet.VpcId})
    MERGE (snet)-[r:MEMBER_OF_AWS_VPC]->(vpc)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    ingest_subnet_aws_account_relations = """
    UNWIND $DictList as subnet
    MATCH (snet:EC2Subnet{subnetid: subnet.SubnetId}), (aws:AWSAccount{id: $aws_account_id})
    MERGE (aws)-[r:RESOURCE]->(snet)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    for statement, rows in (
        (ingest_subnets, owned),
        (ingest_shared_subnets, shared),
        (ingest_subnet_aws_account_relations, owned),
        (ingest_subnet_vpc_relations, owned),
        (ingest_shared_subnet_vpc_relations, shared),
    ):
        if not rows:
            continue
        load_graph_data(
            neo4j_session,
            statement,
            rows,
            aws_update_tag=aws_update_tag,
            aws_account_id=aws_account_id,
            WORKSPACE_ID=workspace_id,
        )


@timeit
def cleanup_subnets(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job('aws_ingest_subnets_cleanup.json', neo4j_session, common_job_parameters)
    GraphJob.from_node_schema(EC2SubnetInstanceSchema(), common_job_parameters).run(neo4j_session)


@timeit
def sync_subnets(
        neo4j_session: neo4j.Session, boto3_session: boto3.session.Session, regions: List[str],
        current_aws_account_id: str, update_tag: int, common_job_parameters: Dict,
) -> None:
    tic = time.perf_counter()

    logger.info("Syncing EC2 subnets for account '%s', at %s.", current_aws_account_id, tic)

    data = []
    list_failed = False
    for region in regions:
        logger.info("Syncing EC2 subnets for region '%s' in account '%s'.", region, current_aws_account_id)
        try:
            data.extend(get_subnet_data(boto3_session, region))
        except ClientError:
            list_failed = True

    logger.info(f"Total Subnets: {len(data)}")

    load_subnets(neo4j_session, data, current_aws_account_id, update_tag, common_job_parameters['WORKSPACE_ID'])
    if list_failed:
        logger.error(
            "Skipping EC2 subnet cleanup for account '%s' because a subnet list failed.",
            current_aws_account_id,
        )
        return
    cleanup_subnets(neo4j_session, common_job_parameters)

    toc = time.perf_counter()
    logger.info(f"Time to process EC2 subnets: {toc - tic:0.4f} seconds")
