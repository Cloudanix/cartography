import json
import logging
import time
from typing import Dict
from typing import List

import boto3
import botocore.config
import neo4j
from botocore.exceptions import ClientError
from cloudconsolelink.clouds.aws import AWSLinker
from policyuniverse.policy import Policy

from cartography.client.core.tx import load_graph_data
from cartography.client.core.tx import run_write_query
from cartography.intel.aws.ec2.util import get_botocore_config
from cartography.intel.aws.util.arns import DEFAULT_PARTITION
from cartography.intel.aws.util.arns import get_partition_from_params
from cartography.intel.dns import ingest_dns_record_by_fqdn
from cartography.util import aws_handle_regions
from cartography.util import log_aws_error
from cartography.util import run_cleanup_job
from cartography.util import timeit

logger = logging.getLogger(__name__)
aws_console_link = AWSLinker()


@timeit
@aws_handle_regions
def _get_es_domains(client: botocore.client.BaseClient) -> List[Dict]:
    """
    Get ES domains.

    :param client: ES boto client
    :return: list of ES domains
    """
    data = client.list_domain_names()
    domain_names = [d['DomainName'] for d in data.get('DomainNames', [])]
    # NOTE describe_elasticsearch_domains takes at most 5 domain names
    domain_name_chunks = [domain_names[i:i + 5] for i in range(0, len(domain_names), 5)]
    domains: List[Dict] = []
    for domain_name_chunk in domain_name_chunks:
        chunk_data = client.describe_elasticsearch_domains(DomainNames=domain_name_chunk)
        domains.extend(chunk_data['DomainStatusList'])
    return domains


@timeit
def transform_es_domains(
    dms: List[Dict], region: str, account_id: str, partition: str = DEFAULT_PARTITION,
) -> List[Dict]:
    domains = []
    for domain in dms:
        domain['arn'] = (
            f"arn:{partition}:es:{region if region else ''}:{account_id if account_id else ''}"
            f":domain/{domain['DomainName']}"
        )
        domain['consolelink'] = aws_console_link.get_console_link(arn=domain['arn'])
        domain['region'] = region
        # AWS returns VPCOptions.VPCId (botocore VPCDerivedInfo); VpcId is kept for older fixtures.
        vpc_options = domain.get('VPCOptions') or {}
        domain['isPublicFacing'] = not (vpc_options.get('VPCId') or vpc_options.get('VpcId'))
        domains.append(domain)

    return domains


@timeit
def _load_es_domains(
    neo4j_session: neo4j.Session, domain_list: List[Dict], aws_account_id: str, aws_update_tag: int,
    workspace_id: str,
) -> None:
    """
    Ingest Elastic Search domains

    :param neo4j_session: Neo4j session object
    :param aws_account_id: The AWS account related to the domains
    :param domains: Domain list to ingest
    """
    ingest_records = """
    UNWIND $DictList as record
    MERGE (es:ESDomain{id: record.DomainId})
    ON CREATE SET es.firstseen = timestamp(), es.arn = record.ARN, es.domainid = record.DomainId
    SET es.lastupdated = $aws_update_tag, es.deleted = record.Deleted, es.created = record.created,
    es.endpoint = record.Endpoint, es.elasticsearch_version = record.ElasticsearchVersion,
    es.elasticsearch_cluster_config_instancetype = record.ElasticsearchClusterConfig.InstanceType,
    es.elasticsearch_cluster_config_instancecount = record.ElasticsearchClusterConfig.InstanceCount,
    es.elasticsearch_cluster_config_dedicatedmasterenabled = record.ElasticsearchClusterConfig.DedicatedMasterEnabled,
    es.elasticsearch_cluster_config_zoneawarenessenabled = record.ElasticsearchClusterConfig.ZoneAwarenessEnabled,
    es.elasticsearch_cluster_config_dedicatedmastertype = record.ElasticsearchClusterConfig.DedicatedMasterType,
    es.elasticsearch_cluster_config_dedicatedmastercount = record.ElasticsearchClusterConfig.DedicatedMasterCount,
    es.ebs_options_ebsenabled = record.EBSOptions.EBSEnabled,
    es.ebs_options_volumetype = record.EBSOptions.VolumeType,
    es.ebs_options_volumesize = record.EBSOptions.VolumeSize,
    es.region = record.region,
    es.consolelink = record.consolelink,
    es.isPublicFacing = record.isPublicFacing,
    es.ebs_options_iops = record.EBSOptions.Iops,
    es.encryption_at_rest_options_enabled = record.EncryptionAtRestOptions.Enabled,
    es.encryption_at_rest_options_kms_key_id = record.EncryptionAtRestOptions.KmsKeyId,
    es.node_to_node_encryption_options_enabled = record.NodeToNodeEncryptionOptions.Enabled,
    es.domain_endpoint_options_enforce_https = record.DomainEndpointOptions.EnforceHTTPS,
    es.domain_endpoint_options_tls_security_policy = record.DomainEndpointOptions.TLSSecurityPolicy,
    es.log_publishing_options_cloudwatch_log_group_arn = record.LogPublishingOptions.CloudWatchLogsLogGroupArn,
    es.log_publishing_options_enabled = record.LogPublishingOptions.Enabled,
    es.access_policies = record.AccessPolicies,
    es.advanced_security_options_enabled = record.AdvancedSecurityOptions.Enabled,
    es.advanced_security_options_anonymous_auth_enabled = record.AdvancedSecurityOptions.AnonymousAuthEnabled
    WITH es
    MATCH (account:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (account)-[r:RESOURCE]->(es)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    # TODO this is a hacky workaround -- neo4j doesn't accept datetime objects and this section of the object
    # TODO contains one. we really shouldn't be sending the entire object to neo4j
    for d in domain_list:
        del d['ServiceSoftwareOptions']

    load_graph_data(
        neo4j_session,
        ingest_records,
        domain_list,
        AWS_ACCOUNT_ID=aws_account_id,
        aws_update_tag=aws_update_tag,
    )

    for domain in domain_list:
        domain_id = domain["DomainId"]
        _link_es_domains_to_dns(neo4j_session, domain_id, domain, aws_update_tag)
        _link_es_domain_vpc(neo4j_session, domain_id, domain, aws_account_id, workspace_id, aws_update_tag)
        _process_access_policy(neo4j_session, domain_id, domain, aws_account_id)


@timeit
def _link_es_domains_to_dns(
    neo4j_session: neo4j.Session, domain_id: str, domain_data: Dict, aws_update_tag: int,
) -> None:
    """
    Link the ES domain to its DNS FQDN endpoint and create associated nodes in the graph
    if needed

    :param neo4j_session: Neo4j session object
    :param domain_id: ES domain id
    :param domain_data: domain data
    """
    # TODO add support for endpoints to this method
    if domain_data.get("Endpoint"):
        ingest_dns_record_by_fqdn(
            neo4j_session, aws_update_tag, domain_data["Endpoint"], domain_id,
            record_label="ESDomain", dns_node_additional_label="AWSDNSRecord",
        )
    else:
        logger.debug(f"No es endpoint data for domain id {domain_id}")


@timeit
def _link_es_domain_vpc(
    neo4j_session: neo4j.Session, domain_id: str, domain_data: Dict, aws_account_id: str, workspace_id: str,
    aws_update_tag: int,
) -> None:
    """
    Link the ES domain to its DNS FQDN endpoint and create associated nodes in the graph
    if needed

    The domain is this account's; its subnets and security groups can be shared in from another account of
    the workspace (VPC sharing), never another customer's.

    :param neo4j_session: Neo4j session object
    :param domain_id: ES domain id
    :param domain_data: domain data
    """
    ingest_subnet = """
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(es:ESDomain{id: $DomainId})
    WITH es
    UNWIND $DictList as subnet_id
        MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(:AWSOrganization)-[:OWNER]->(:AWSAccount)
            -[:RESOURCE]->(subnet_node:EC2Subnet{subnetid: subnet_id})
        MERGE (es)-[r:PART_OF_SUBNET]->(subnet_node)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $aws_update_tag
    """

    ingest_sec_groups = """
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(es:ESDomain{id: $DomainId})
    WITH es
    UNWIND $DictList as ecsecgroup_id
        MATCH (:CloudanixWorkspace{id: $WORKSPACE_ID})-[:OWNER]->(:AWSOrganization)-[:OWNER]->(:AWSAccount)
            -[:RESOURCE]->(group_node:EC2SecurityGroup{id: ecsecgroup_id})
        MERGE (es)-[r:MEMBER_OF_EC2_SECURITY_GROUP]->(group_node)
        ON CREATE SET r.firstseen = timestamp()
        SET r.lastupdated = $aws_update_tag
    """
    # TODO we really shouldn't be sending full objects to Neo4j
    if domain_data.get("VPCOptions"):
        vpc_data = domain_data["VPCOptions"]
        subnetList = vpc_data.get("SubnetIds", [])
        groupList = vpc_data.get("SecurityGroupIds", [])

        load_graph_data(
            neo4j_session,
            ingest_subnet,
            subnetList,
            DomainId=domain_id,
            AWS_ACCOUNT_ID=aws_account_id,
            WORKSPACE_ID=workspace_id,
            aws_update_tag=aws_update_tag,
        )
        load_graph_data(
            neo4j_session,
            ingest_sec_groups,
            groupList,
            DomainId=domain_id,
            AWS_ACCOUNT_ID=aws_account_id,
            WORKSPACE_ID=workspace_id,
            aws_update_tag=aws_update_tag,
        )


@timeit
def _process_access_policy(
    neo4j_session: neo4j.Session, domain_id: str, domain_data: Dict, aws_account_id: str,
) -> None:
    """
    Link the ES domain to its DNS FQDN endpoint and create associated nodes in the graph
    if needed

    :param neo4j_session: Neo4j session object
    :param domain_id: ES domain id
    :param domain_data: domain data
    """
    tag_es = """
    MATCH (:AWSAccount{id: $AWS_ACCOUNT_ID})-[:RESOURCE]->(es:ESDomain{id: $DomainId})
    SET es.exposed_internet = $InternetExposed
    """

    exposed_internet = False

    if domain_data.get("Endpoint") and domain_data.get("AccessPolicies"):
        policy = Policy(json.loads(domain_data['AccessPolicies']))
        if policy.is_internet_accessible():
            exposed_internet = True

    run_write_query(
        neo4j_session, tag_es, DomainId=domain_id, InternetExposed=exposed_internet, AWS_ACCOUNT_ID=aws_account_id,
    )


@timeit
def cleanup(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job(
        'aws_import_es_cleanup.json',
        neo4j_session,
        common_job_parameters,
    )


def filter_active_elasticsearch_reserved_instances(reserved_instances: List[Dict]) -> List[Dict]:
    """Keep only reserved Elasticsearch instances in active state."""
    return [ri for ri in reserved_instances if ri.get('State') == 'active']


@timeit
@aws_handle_regions
def get_elasticsearch_reserved_instances(
    client: botocore.client.BaseClient, region: str, current_aws_account_id: str, partition: str = DEFAULT_PARTITION,
) -> List[Dict]:
    reserved_instances = []
    try:
        paginator = client.get_paginator('describe_reserved_elasticsearch_instances')

        page_iterator = paginator.paginate()
        for page in page_iterator:
            reserved_instances.extend(page.get('ReservedElasticsearchInstances', []))
        reserved_instances = filter_active_elasticsearch_reserved_instances(reserved_instances)
        for reserved_instance in reserved_instances:
            reserved_instance['arn'] = (
                f"arn:{partition}:es:{region}:{current_aws_account_id}"
                f":reserved-instances/{reserved_instance['ReservedElasticsearchInstanceId']}"
            )
            reserved_instance['region'] = region
            reserved_instance['consolelink'] = aws_console_link.get_console_link(arn=reserved_instance['arn'])

        return reserved_instances

    except ClientError as e:
        log_aws_error(logger, f'Failed to call ES describe_reserved_elasticsearch_instances: {region} - {e}', e)
        return reserved_instances


def load_elasticsearch_reserved_instances(session: neo4j.Session, reserved_instances: List[Dict], current_aws_account_id: str, aws_update_tag: int) -> None:
    session.execute_write(
        _load_elasticsearch_reserved_instances_tx,
        reserved_instances, current_aws_account_id, aws_update_tag,
    )


@timeit
def _load_elasticsearch_reserved_instances_tx(tx: neo4j.Transaction, reserved_instances: List[Dict], current_aws_account_id: str, aws_update_tag: int) -> None:
    query: str = """
    UNWIND $Records as record
    MERGE (instance:AWSESReservedInstance{id: record.arn})
    ON CREATE SET instance.firstseen = timestamp(),
        instance.arn = record.arn
    SET instance.lastupdated = $aws_update_tag,
        instance.name = record.ReservedElasticsearchInstanceId,
        instance.region = record.region,
        instance.consolelink = record.consolelink,
        instance.fixed_price = record.FixedPrice,
        instance.reserved_elasticsearch_instance_offering_id = record.ReservedElasticsearchInstanceOfferingId,
        instance.reservation_name = record.ReservationName,
        instance.payment_option = record.PaymentOption,
        instance.usage_price = record.UsagePrice,
        instance.state = record.State,
        instance.start_time = record.StartTime,
        instance.elasticsearch_instance_count = record.ElasticsearchInstanceCount,
        instance.duration = record.Duration,
        instance.elasticsearch_instance_type = record.ElasticsearchInstanceType,
        instance.currency_code = record.CurrencyCode
    WITH instance
    MATCH (owner:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (owner)-[r:RESOURCE]->(instance)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        query,
        Records=reserved_instances,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def cleanup_elasticsearch_reserved_instances(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job('aws_import_elasticsearch_reserved_instance_cleanup.json', neo4j_session, common_job_parameters)


@timeit
def sync(
    neo4j_session: neo4j.Session, boto3_session: boto3.session.Session, regions: List[str], current_aws_account_id: str,
    update_tag: int, common_job_parameters: Dict,
) -> None:
    for region in regions:
        logger.info("Syncing Elasticsearch Service for region '%s' in account '%s'.", region, current_aws_account_id)
        client = boto3_session.client('es', region_name=region, config=get_botocore_config())
        data = _get_es_domains(client)
        _load_es_domains(neo4j_session, data, current_aws_account_id, update_tag, common_job_parameters['WORKSPACE_ID'])

    tic = time.perf_counter()
    logger.info("Syncing Elasticsearch Service for account '%s', at %s.", current_aws_account_id, tic)

    partition = get_partition_from_params(common_job_parameters)
    data = []
    reserved_instances = []
    for region in regions:
        client = boto3_session.client('es', region_name=region, config=get_botocore_config())
        domains = _get_es_domains(client)
        data.extend(transform_es_domains(domains, region, current_aws_account_id, partition=partition))
        reserved_instances.extend(
            get_elasticsearch_reserved_instances(client, region, current_aws_account_id, partition=partition),
        )

    logger.info(f"Total ElasticSearch Domains: {len(data)}")

    logger.info(f"Total ElasticSearch Reserved Instances: {len(data)}")

    _load_es_domains(neo4j_session, data, current_aws_account_id, update_tag, common_job_parameters['WORKSPACE_ID'])

    cleanup(neo4j_session, common_job_parameters)

    load_elasticsearch_reserved_instances(neo4j_session, reserved_instances, current_aws_account_id, update_tag)
    cleanup_elasticsearch_reserved_instances(neo4j_session, common_job_parameters)

    toc = time.perf_counter()
    logger.info(f"Time to process Elasticsearch Service: {toc - tic:0.4f} seconds")
