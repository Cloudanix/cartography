import logging
import time
from string import Template
from typing import Dict
from typing import List

import boto3
import neo4j
from botocore.exceptions import ClientError
from cloudconsolelink.clouds.aws import AWSLinker

from .util import get_botocore_config
from cartography.client.core.tx import load_graph_data
from cartography.client.core.tx import run_write_query
from cartography.intel.aws.util.arns import DEFAULT_PARTITION
from cartography.intel.aws.util.arns import get_partition_from_params
from cartography.util import run_cleanup_job
from cartography.util import timeit

logger = logging.getLogger(__name__)
aws_console_link = AWSLinker()


@timeit
def get_ec2_vpcs(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    client = boto3_session.client('ec2', region_name=region, config=get_botocore_config())
    vpcs = []
    try:
        paginator = client.get_paginator('describe_vpcs')
        for page in paginator.paginate():
            vpcs.extend(page.get('Vpcs', []))
        for vpc in vpcs:
            is_default = vpc.get('IsDefault', False)
            if is_default:
                vpc['isDefault'] = True
            else:
                vpc['isDefault'] = False

            vpc['region'] = region

    except ClientError:
        logger.warning(
            'ec2:describe_vpcs failed; skipping cleanup so live VPCs stay in the graph.',
            exc_info=True,
        )
        raise

    return vpcs


def _get_cidr_association_statement(block_type: str) -> str:
    INGEST_CIDR_TEMPLATE = Template("""
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(vpc:AWSVpc{id: $VpcId})
    WITH vpc
    UNWIND $DictList as block_data
        MERGE (new_block:$block_label{id: $VpcId + '|' + block_data.$block_cidr})
        ON CREATE SET new_block.firstseen = timestamp()
        SET new_block.association_id = block_data.AssociationId,
        new_block.cidr_block = block_data.$block_cidr,
        new_block.block_state = block_data.$state_name.State,
        new_block.block_state_message = block_data.$state_name.StatusMessage,
        new_block.lastupdated = $update_tag
        WITH vpc, new_block
        MERGE (vpc)-[r:BLOCK_ASSOCIATION]->(new_block)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $update_tag""")

    BLOCK_CIDR = "CidrBlock"
    STATE_NAME = "CidrBlockState"

    # base label type. We add the AWS ipv4 or 6 depending on block type
    BLOCK_TYPE = "AWSCidrBlock"

    if block_type == "ipv6":
        BLOCK_CIDR = "Ipv6" + BLOCK_CIDR
        STATE_NAME = "Ipv6" + STATE_NAME
        BLOCK_TYPE = BLOCK_TYPE + ":AWSIpv6CidrBlock"
    elif block_type == "ipv4":
        BLOCK_TYPE = BLOCK_TYPE + ":AWSIpv4CidrBlock"
    else:
        raise ValueError(f"Unsupported block type specified - {block_type}")

    return INGEST_CIDR_TEMPLATE.safe_substitute(block_label=BLOCK_TYPE, block_cidr=BLOCK_CIDR, state_name=STATE_NAME)


@timeit
def load_cidr_association_set(
    neo4j_session: neo4j.Session, vpc_id: str, vpc_data: Dict, block_type: str,
    update_tag: int, current_aws_account_id: str,
) -> None:
    # Only this account's VPC: a VPC shared in through RAM gets its blocks from its owner's sync.
    ingest_statement = _get_cidr_association_statement(block_type)

    if block_type == "ipv6":
        data = vpc_data.get("Ipv6CidrBlockAssociationSet", [])
    else:
        data = vpc_data.get("CidrBlockAssociationSet", [])

    load_graph_data(
        neo4j_session,
        ingest_statement,
        data,
        VpcId=vpc_id,
        AWS_ACCOUNT_ID=current_aws_account_id,
        update_tag=update_tag,
    )


@timeit
def load_ec2_vpcs(
    neo4j_session: neo4j.Session, data: List[Dict], current_aws_account_id: str,
    update_tag: int, partition: str = DEFAULT_PARTITION,
) -> None:
    # https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-vpcs.html
    # {
    #     "Vpcs": [
    #         {
    #             "VpcId": "vpc-a01106c2",
    #             "InstanceTenancy": "default",
    #             "Tags": [
    #                 {
    #                     "Value": "MyVPC",
    #                     "Key": "Name"
    #                 }
    #             ],
    #             "CidrBlockAssociations": [
    #                 {
    #                     "AssociationId": "vpc-cidr-assoc-a26a41ca",
    #                     "CidrBlock": "10.0.0.0/16",
    #                     "CidrBlockState": {
    #                         "State": "associated"
    #                     }
    #                 }
    #             ],
    #             "State": "available",
    #             "DhcpOptionsId": "dopt-7a8b9c2d",
    #             "CidrBlock": "10.0.0.0/16",
    #             "IsDefault": false
    #         }
    #     ]
    # }

    ingest_vpc = """
    MERGE (new_vpc:AWSVpc{id: $VpcId})
    ON CREATE SET new_vpc.firstseen = timestamp(), new_vpc.vpcid =$VpcId
    SET new_vpc.instance_tenancy = $InstanceTenancy,
    new_vpc.state = $State,
    new_vpc.is_default = $IsDefault,
    new_vpc.primary_cidr_block = $PrimaryCIDRBlock,
    new_vpc.dhcp_options_id = $DhcpOptionsId,
    new_vpc.region = $Region,
    new_vpc.lastupdated = $update_tag,
    new_vpc.consolelink = $consolelink,
    new_vpc.arn = $Arn,
    new_vpc.is_default = $isDefault,
    new_vpc.name = $Name
    WITH new_vpc
    MATCH (awsAccount:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (awsAccount)-[r:RESOURCE]->(new_vpc)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $update_tag"""

    # A VPC shared into this account through RAM belongs to OwnerId, maybe another tenant: no RESOURCE claim,
    # and its owner's facts (name tag, is_default, state) are not overwritten with this account's view. The
    # arn, built from OwnerId, is the same whoever writes it; it is SET so a node an older sync stamped with
    # this account's arn stops passing aws_import_vpc_cleanup.json's owner check (which would delete it).
    ingest_shared_vpc = """
    MERGE (new_vpc:AWSVpc{id: $VpcId})
    ON CREATE SET new_vpc.firstseen = timestamp(), new_vpc.vpcid = $VpcId, new_vpc.region = $Region,
        new_vpc.primary_cidr_block = $PrimaryCIDRBlock, new_vpc.lastupdated = $update_tag
    SET new_vpc.arn = $Arn, new_vpc.consolelink = $consolelink"""

    for vpc in data:
        region = vpc.get('region', '')
        vpc_id = vpc["VpcId"]  # fail if not present
        owner_id = vpc.get("OwnerId", current_aws_account_id)
        vpc_arn = f"arn:{partition}:ec2:{region}:{owner_id}:vpc/{vpc_id}"
        consolelink = aws_console_link.get_console_link(arn=vpc_arn)
        vpc_name = vpc_id
        for tag in vpc.get("Tags", []):
            if tag.get("Key") == "Name":
                vpc_name = tag.get("Value")
                break

        run_write_query(
            neo4j_session,
            ingest_vpc if owner_id == current_aws_account_id else ingest_shared_vpc,
            VpcId=vpc_id,
            InstanceTenancy=vpc.get("InstanceTenancy", None),
            State=vpc.get("State", None),
            IsDefault=vpc.get("IsDefault", None),
            PrimaryCIDRBlock=vpc.get("CidrBlock", None),
            DhcpOptionsId=vpc.get("DhcpOptionsId", None),
            Region=region,
            consolelink=consolelink,
            Arn=vpc_arn,
            AWS_ACCOUNT_ID=current_aws_account_id,
            update_tag=update_tag,
            isDefault=vpc.get("isDefault", None),
            Name=vpc_name,
        )

        load_cidr_association_set(
            neo4j_session,
            vpc_id=vpc_id,
            block_type="ipv4",
            vpc_data=vpc,
            update_tag=update_tag,
            current_aws_account_id=current_aws_account_id,
        )

        load_cidr_association_set(
            neo4j_session,
            vpc_id=vpc_id,
            block_type="ipv6",
            vpc_data=vpc,
            update_tag=update_tag,
            current_aws_account_id=current_aws_account_id,
        )


@timeit
def cleanup_ec2_vpcs(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job('aws_import_vpc_cleanup.json', neo4j_session, common_job_parameters)


@timeit
def sync_vpc(
    neo4j_session: neo4j.Session, boto3_session: boto3.session.Session, regions: List[str], current_aws_account_id: str,
    update_tag: int, common_job_parameters: Dict,
) -> None:
    tic = time.perf_counter()

    logger.info("Syncing EC2 VPC for account '%s', at %s.", current_aws_account_id, tic)

    data = []
    list_failed = False
    for region in regions:
        logger.info("Syncing EC2 VPC for region '%s' in account '%s'.", region, current_aws_account_id)
        try:
            data.extend(get_ec2_vpcs(boto3_session, region))
        except ClientError:
            list_failed = True

    logger.info(f"Total VPCs: {len(data)}")

    load_ec2_vpcs(
        neo4j_session, data, current_aws_account_id, update_tag,
        partition=get_partition_from_params(common_job_parameters),
    )
    if list_failed:
        logger.error(
            "Skipping EC2 VPC cleanup for account '%s' because a VPC list failed.",
            current_aws_account_id,
        )
        return
    cleanup_ec2_vpcs(neo4j_session, common_job_parameters)

    toc = time.perf_counter()
    logger.info(f"Time to process EC2 VPC: {toc - tic:0.4f} seconds")
