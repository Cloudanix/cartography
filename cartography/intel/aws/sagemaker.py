import logging
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Any
from typing import Dict
from typing import List

import boto3
import neo4j
from cloudconsolelink.clouds.aws import AWSLinker

from cartography.intel.aws.ec2.util import get_botocore_config
from cartography.intel.aws.util.arns import DEFAULT_PARTITION
from cartography.intel.aws.util.arns import get_partition_from_params
from cartography.intel.aws.util.common import cap_with_warning
from cartography.intel.aws.util.common import list_up_to
from cartography.util import run_cleanup_job
from cartography.util import timeit

logger = logging.getLogger(__name__)
aws_console_link = AWSLinker()

# MaxResults ceiling of the SageMaker list APIs.
LIST_PAGE_SIZE = 100
# Training jobs are history: SageMaker keeps every job forever and one hyperparameter tuning job alone can create up
# to 750. A month covers a monthly retraining cadence, so each live pipeline shows up through its latest jobs.
TRAINING_JOB_WINDOW_DAYS = 30
TRAINING_JOB_ACTIVE_STATUSES = ('InProgress', 'Stopping')
# Hard bound per region: at most 11 list calls (100 per page) and 1000 nodes, whatever the account's history.
MAX_TRAINING_JOBS_PER_REGION = 1000
# Processing jobs share the scanner's sagemaker-job type with training jobs, and the same history bounds.
PROCESSING_JOB_WINDOW_DAYS = TRAINING_JOB_WINDOW_DAYS
PROCESSING_JOB_ACTIVE_STATUSES = TRAINING_JOB_ACTIVE_STATUSES
MAX_PROCESSING_JOBS_PER_REGION = MAX_TRAINING_JOBS_PER_REGION
# Models pile up (pipelines create one per run and nothing deletes them) but are not history: an old model can back a
# live endpoint, so there is no time window, only this cap on the newest models.
MAX_MODELS_PER_REGION = 1000
# Endpoint configs and model packages also accumulate (one per deployment / registered version) and are never
# expired, so the newest are kept under the same per-region bound as models.
MAX_ENDPOINT_CONFIGS_PER_REGION = 1000
MAX_MODEL_PACKAGES_PER_REGION = 1000


def get_boto3_client(boto3_session: boto3.session.Session, service: str, region: str) -> Any:
    client = boto3_session.client(service, region_name=region, config=get_botocore_config())
    return client


@timeit
def get_notebook_instances_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    instances: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_notebook_instances")
        for page in paginator.paginate():
            instances.extend(page["NotebookInstances"])

        for instance in instances:
            instance["region"] = region
            instance["consolelink"] = aws_console_link.get_console_link(arn=instance['NotebookInstanceArn'])
            # The list summary omits role / network / KMS / DirectInternetAccess; enrich with describe.
            # DirectInternetAccess stays None (not flagged) when the describe call fails.
            instance["DirectInternetAccess"] = None
            try:
                detail = client.describe_notebook_instance(
                    NotebookInstanceName=instance["NotebookInstanceName"],
                )
                instance["RoleArn"] = detail.get("RoleArn")
                instance["SubnetId"] = detail.get("SubnetId")
                instance["SecurityGroups"] = detail.get("SecurityGroups", [])
                instance["KmsKeyId"] = detail.get("KmsKeyId")
                instance["DirectInternetAccess"] = detail.get("DirectInternetAccess")
            except Exception as e:
                logger.warning(
                    f"Could not describe sagemaker notebook instance {instance.get('NotebookInstanceName')}. "
                    f"skipping enrichment. - {e}",
                )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker notebook instances. skipping. - {e}",
        )
    return instances


@timeit
def load_notebook_instances(
    neo4j_session: neo4j.Session,
    instances: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_notebook_instances_tx, instances, current_aws_account_id, aws_update_tag)


@timeit
def _load_notebook_instances_tx(
    tx: neo4j.Transaction,
    instances: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_instances = """
    UNWIND $instances AS instance
    MERGE (i:AWSSagemakerNotebookInstance{arn:instance.NotebookInstanceArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = instance.NotebookInstanceArn,
    i.creationtime = instance.CreationTime
    SET i.lastmodifiedtime = instance.LastModifiedTime,
    i.name = instance.NotebookInstanceName,
    i.status = instance.NotebookInstanceStatus,
    i.url = instance.Url,
    i.instancetype = instance.InstanceType,
    i.defaultcoderepository = instance.DefaultCodeRepository,
    i.rolearn = instance.RoleArn,
    i.kmskeyid = instance.KmsKeyId,
    i.direct_internet_access = instance.DirectInternetAccess,
    i.lastupdated =$aws_update_tag,
    i.region = instance.region,
    i.consolelink = instance.consolelink
    WITH i, instance
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    FOREACH (_ IN CASE WHEN instance.RoleArn IS NULL THEN [] ELSE [1] END |
        MERGE (p:AWSPrincipal{arn: instance.RoleArn})
        ON CREATE SET p.firstseen = timestamp()
        SET p.lastupdated = $aws_update_tag
        MERGE (i)-[ar:SAGEMAKER_ASSUMEROLE_ALLOW]->(p)
        ON CREATE SET ar.firstseen = timestamp()
        SET ar.lastupdated = $aws_update_tag
    )
    // Link only the account's own subnet / security groups. ec2:* syncs after sagemaker, so on an account's
    // first sync these edges appear one cycle later.
    WITH i, instance, aa,
        [(aa)-[:RESOURCE]->(sn:EC2Subnet{subnetid: instance.SubnetId}) | sn] AS subnets,
        [(aa)-[:RESOURCE]->(sg:EC2SecurityGroup) WHERE sg.id IN instance.SecurityGroups | sg] AS groups
    FOREACH (sn IN subnets |
        MERGE (i)-[insub:IN_SUBNET]->(sn)
        ON CREATE SET insub.firstseen = timestamp()
        SET insub.lastupdated = $aws_update_tag
    )
    FOREACH (sg IN groups |
        MERGE (i)-[msg:MEMBER_OF_EC2_SECURITY_GROUP]->(sg)
        ON CREATE SET msg.firstseen = timestamp()
        SET msg.lastupdated = $aws_update_tag
    )
    // KmsKeyId is whatever the user passed: key id, key ARN, alias name or alias ARN. Link the account's
    // own key when it is a key id or ARN; an alias stays only in the kmskeyid property.
    WITH i, instance, aa,
        [(aa)-[:RESOURCE]->(k:KMSKey) WHERE k.id = instance.KmsKeyId OR k.arn = instance.KmsKeyId | k] AS keys
    FOREACH (k IN keys |
        MERGE (i)-[enc:ENCRYPTED_BY]->(k)
        ON CREATE SET enc.firstseen = timestamp()
        SET enc.lastupdated = $aws_update_tag
    )
    """

    tx.run(
        ingest_instances,
        instances=instances,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_endpoints_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    endpoints: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_endpoints")
        for page in paginator.paginate():
            endpoints.extend(page["Endpoints"])

        for endpoint in endpoints:
            endpoint["region"] = region
            endpoint["consolelink"] = aws_console_link.get_console_link(arn=endpoint['EndpointArn'])
            # The list summary omits the endpoint config name; enrich with describe
            # so we can link the endpoint to its config node.
            try:
                detail = client.describe_endpoint(EndpointName=endpoint["EndpointName"])
                endpoint["EndpointConfigName"] = detail.get("EndpointConfigName")
            except Exception as e:
                logger.warning(
                    f"Could not describe sagemaker endpoint {endpoint.get('EndpointName')}. "
                    f"skipping enrichment. - {e}",
                )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker endpoints. skipping. - {e}",
        )
    return endpoints


@timeit
def load_endpoints(
    neo4j_session: neo4j.Session,
    endpoints: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_endpoints_tx, endpoints, current_aws_account_id, aws_update_tag)


@timeit
def _load_endpoints_tx(
    tx: neo4j.Transaction,
    endpoints: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_endpoints = """
    UNWIND $endpoints AS endpoint
    MERGE (e:AWSSagemakerEndpoint{arn:endpoint.EndpointArn})
    ON CREATE SET e.firstseen = timestamp(),
    e.arn = endpoint.EndpointArn,
    e.creationtime = endpoint.CreationTime
    SET e.lastmodifiedtime = endpoint.LastModifiedTime,
    e.name = endpoint.EndpointName,
    e.status = endpoint.EndpointStatus,
    e.endpointconfigname = endpoint.EndpointConfigName,
    e.lastupdated =$aws_update_tag,
    e.region = endpoint.region,
    e.consolelink = endpoint.consolelink
    WITH e, endpoint
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(e)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH e, endpoint, aa
    WHERE endpoint.EndpointConfigName IS NOT NULL
    MATCH (aa)-[:RESOURCE]->(ec:AWSSagemakerEndpointConfig{name: endpoint.EndpointConfigName, region: endpoint.region})
    MERGE (e)-[uc:USES_CONFIG]->(ec)
    ON CREATE SET uc.firstseen = timestamp()
    SET uc.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_endpoints,
        endpoints=endpoints,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_training_jobs_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
) -> List[Dict]:
    """
    Running jobs whatever their age, plus every job created in the last TRAINING_JOB_WINDOW_DAYS, newest first and
    capped per region. Unfiltered, list_training_jobs returns the account's whole job history.
    """
    training_jobs: Dict[str, Dict] = {}
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        window_start = datetime.now(timezone.utc) - timedelta(days=TRAINING_JOB_WINDOW_DAYS)
        queries: List[Dict[str, Any]] = [{'StatusEquals': status} for status in TRAINING_JOB_ACTIVE_STATUSES]
        queries.append({'CreationTimeAfter': window_start})
        for query in queries:
            for job in list_up_to(
                client, "list_training_jobs", "TrainingJobSummaries", MAX_TRAINING_JOBS_PER_REGION + 1,
                LIST_PAGE_SIZE, SortBy='CreationTime', SortOrder='Descending', **query,
            ):
                training_jobs.setdefault(job['TrainingJobArn'], job)

        for training_job in training_jobs.values():
            training_job["region"] = region
            training_job["consolelink"] = aws_console_link.get_console_link(arn=training_job['TrainingJobArn'])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker training jobs. skipping. - {e}",
        )
    return cap_with_warning(
        list(training_jobs.values()), MAX_TRAINING_JOBS_PER_REGION, "SageMaker training jobs",
        current_aws_account_id, region,
    )


@timeit
def load_training_jobs(
    neo4j_session: neo4j.Session,
    training_jobs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_training_jobs_tx, training_jobs, current_aws_account_id, aws_update_tag)


@timeit
def _load_training_jobs_tx(
    tx: neo4j.Transaction,
    training_jobs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_training_jobs = """
    UNWIND $training_jobs AS job
    MERGE (i:AWSSagemakerTrainingJob{arn:job.TrainingJobArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = job.TrainingJobArn,
    i.creationtime = job.CreationTime
    SET i.lastmodifiedtime = job.LastModifiedTime,
    i.name = job.TrainingJobName,
    i.status = job.TrainingJobStatus,
    i.trainingplanarn = job.TrainingPlanArn,
    i.lastupdated =$aws_update_tag,
    i.region = job.region,
    i.consolelink = job.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_training_jobs,
        training_jobs=training_jobs,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_processing_jobs_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
) -> List[Dict]:
    """
    Running jobs whatever their age, plus every job created in the last PROCESSING_JOB_WINDOW_DAYS, newest first
    and capped per region. The audit scanner reports these under aws-machinelearning-sagemaker-job.
    """
    processing_jobs: Dict[str, Dict] = {}
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        window_start = datetime.now(timezone.utc) - timedelta(days=PROCESSING_JOB_WINDOW_DAYS)
        queries: List[Dict[str, Any]] = [{'StatusEquals': status} for status in PROCESSING_JOB_ACTIVE_STATUSES]
        queries.append({'CreationTimeAfter': window_start})
        for query in queries:
            for job in list_up_to(
                client, "list_processing_jobs", "ProcessingJobSummaries", MAX_PROCESSING_JOBS_PER_REGION + 1,
                LIST_PAGE_SIZE, SortBy='CreationTime', SortOrder='Descending', **query,
            ):
                processing_jobs.setdefault(job['ProcessingJobArn'], job)

        for processing_job in processing_jobs.values():
            processing_job["region"] = region
            processing_job["consolelink"] = aws_console_link.get_console_link(arn=processing_job['ProcessingJobArn'])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker processing jobs. skipping. - {e}",
        )
    return cap_with_warning(
        list(processing_jobs.values()), MAX_PROCESSING_JOBS_PER_REGION, "SageMaker processing jobs",
        current_aws_account_id, region,
    )


@timeit
def load_processing_jobs(
    neo4j_session: neo4j.Session,
    processing_jobs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_processing_jobs_tx, processing_jobs, current_aws_account_id, aws_update_tag)


@timeit
def _load_processing_jobs_tx(
    tx: neo4j.Transaction,
    processing_jobs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_processing_jobs = """
    UNWIND $processing_jobs AS job
    MERGE (i:AWSSagemakerProcessingJob{arn:job.ProcessingJobArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = job.ProcessingJobArn,
    i.creationtime = job.CreationTime
    SET i.lastmodifiedtime = job.LastModifiedTime,
    i.name = job.ProcessingJobName,
    i.status = job.ProcessingJobStatus,
    i.lastupdated =$aws_update_tag,
    i.region = job.region,
    i.consolelink = job.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_processing_jobs,
        processing_jobs=processing_jobs,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_models_list(boto3_session: boto3.session.Session, current_aws_account_id: str, region: str) -> List[Dict]:
    models: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        models = list_up_to(
            client, "list_models", "Models", MAX_MODELS_PER_REGION + 1, LIST_PAGE_SIZE,
            SortBy='CreationTime', SortOrder='Descending',
        )

        for model in models:
            model["region"] = region
            model["consolelink"] = aws_console_link.get_console_link(arn=model['ModelArn'])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker models. skipping. - {e}",
        )
    return cap_with_warning(models, MAX_MODELS_PER_REGION, "SageMaker models", current_aws_account_id, region)


@timeit
def load_models(
    neo4j_session: neo4j.Session,
    models: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_models_tx, models, current_aws_account_id, aws_update_tag)


@timeit
def _load_models_tx(
    tx: neo4j.Transaction,
    models: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_models = """
    UNWIND $models AS model
    MERGE (e:AWSSagemakerModel{arn:model.ModelArn})
    ON CREATE SET e.firstseen = timestamp(),
    e.arn = model.ModelArn,
    e.creationtime = model.CreationTime
    SET e.name = model.ModelName,
    e.lastupdated =$aws_update_tag,
    e.region = model.region,
    e.consolelink = model.consolelink
    WITH e
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(e)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_models,
        models=models,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_domains_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    domains: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_domains")
        for page in paginator.paginate():
            domains.extend(page["Domains"])

        for domain in domains:
            domain["region"] = region
            domain["consolelink"] = aws_console_link.get_console_link(arn=domain['DomainArn'])
            # The list summary omits role / network / KMS; enrich with describe.
            try:
                detail = client.describe_domain(DomainId=domain["DomainId"])
                domain["ExecutionRole"] = detail.get("DefaultUserSettings", {}).get("ExecutionRole")
                domain["VpcId"] = detail.get("VpcId")
                domain["SubnetIds"] = detail.get("SubnetIds", [])
                domain["KmsKeyId"] = detail.get("KmsKeyId")
            except Exception as e:
                logger.warning(
                    f"Could not describe sagemaker domain {domain.get('DomainId')}. "
                    f"skipping enrichment. - {e}",
                )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker domains. skipping. - {e}",
        )
    return domains


@timeit
def load_domains(
    neo4j_session: neo4j.Session,
    domains: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_domains_tx, domains, current_aws_account_id, aws_update_tag)


@timeit
def _load_domains_tx(
    tx: neo4j.Transaction,
    domains: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_domains = """
    UNWIND $domains AS domain
    MERGE (i:AWSSagemakerDomain{arn:domain.DomainArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = domain.DomainArn,
    i.creationtime = domain.CreationTime
    SET i.lastmodifiedtime = domain.LastModifiedTime,
    i.name = domain.DomainName,
    i.status = domain.Status,
    i.url = domain.Url,
    i.id = domain.DomainId,
    i.rolearn = domain.ExecutionRole,
    i.vpcid = domain.VpcId,
    i.kmskeyid = domain.KmsKeyId,
    i.lastupdated =$aws_update_tag,
    i.region = domain.region,
    i.consolelink = domain.consolelink
    WITH i, domain
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    FOREACH (_ IN CASE WHEN domain.ExecutionRole IS NULL THEN [] ELSE [1] END |
        MERGE (p:AWSPrincipal{arn: domain.ExecutionRole})
        ON CREATE SET p.firstseen = timestamp()
        SET p.lastupdated = $aws_update_tag
        MERGE (i)-[ar:SAGEMAKER_ASSUMEROLE_ALLOW]->(p)
        ON CREATE SET ar.firstseen = timestamp()
        SET ar.lastupdated = $aws_update_tag
    )
    // Link only the account's own VPC / subnets. ec2:* syncs after sagemaker, so on an account's first sync
    // these edges appear one cycle later.
    WITH i, domain, aa,
        [(aa)-[:RESOURCE]->(v:AWSVpc{id: domain.VpcId}) | v] AS vpcs,
        [(aa)-[:RESOURCE]->(sn:EC2Subnet) WHERE sn.subnetid IN domain.SubnetIds | sn] AS subnets
    FOREACH (v IN vpcs |
        MERGE (i)-[mv:MEMBER_OF_AWS_VPC]->(v)
        ON CREATE SET mv.firstseen = timestamp()
        SET mv.lastupdated = $aws_update_tag
    )
    FOREACH (sn IN subnets |
        MERGE (i)-[insub:IN_SUBNET]->(sn)
        ON CREATE SET insub.firstseen = timestamp()
        SET insub.lastupdated = $aws_update_tag
    )
    // KmsKeyId is whatever the user passed: key id, key ARN, alias name or alias ARN. Link the account's
    // own key when it is a key id or ARN; an alias stays only in the kmskeyid property.
    WITH i, domain, aa,
        [(aa)-[:RESOURCE]->(k:KMSKey) WHERE k.id = domain.KmsKeyId OR k.arn = domain.KmsKeyId | k] AS keys
    FOREACH (k IN keys |
        MERGE (i)-[enc:ENCRYPTED_BY]->(k)
        ON CREATE SET enc.firstseen = timestamp()
        SET enc.lastupdated = $aws_update_tag
    )
    """

    tx.run(
        ingest_domains,
        domains=domains,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_clusters_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    clusters: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_clusters")
        for page in paginator.paginate():
            clusters.extend(page["ClusterSummaries"])

        for cluster in clusters:
            cluster["region"] = region
            cluster["consolelink"] = aws_console_link.get_console_link(arn=cluster['ClusterArn'])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker clusters. skipping. - {e}",
        )
    return clusters


@timeit
def load_clusters(
    neo4j_session: neo4j.Session,
    clusters: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_clusters_tx, clusters, current_aws_account_id, aws_update_tag)


@timeit
def _load_clusters_tx(
    tx: neo4j.Transaction,
    clusters: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_clusters = """
    UNWIND $clusters AS cluster
    MERGE (i:AWSSagemakerCluster{arn:cluster.ClusterArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = cluster.ClusterArn,
    i.creationtime = cluster.CreationTime
    SET i.name = cluster.ClusterName,
    i.status = cluster.ClusterStatus,
    i.lastupdated =$aws_update_tag,
    i.region = cluster.region,
    i.consolelink = cluster.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_clusters,
        clusters=clusters,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_user_profiles_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
    partition: str = DEFAULT_PARTITION,
) -> List[Dict]:
    user_profiles: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_user_profiles")
        for page in paginator.paginate():
            user_profiles.extend(page["UserProfiles"])

        for up in user_profiles:
            up["region"] = region
            # The summary has no ARN; build it. DomainId alone is a 12-character id.
            up["id"] = (
                f"arn:{partition}:sagemaker:{region}:{current_aws_account_id}:"
                f"user-profile/{up['DomainId']}/{up['UserProfileName']}"
            )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker user profiles. skipping. - {e}",
        )
    return user_profiles


@timeit
def load_user_profiles(
    neo4j_session: neo4j.Session,
    user_profiles: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_user_profiles_tx, user_profiles, current_aws_account_id, aws_update_tag)


@timeit
def _load_user_profiles_tx(
    tx: neo4j.Transaction,
    user_profiles: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_user_profiles = """
    UNWIND $user_profiles AS up
    MERGE (i:AWSSagemakerUserProfile{id:up.id})
    ON CREATE SET i.firstseen = timestamp(),
    i.id = up.id,
    i.creationtime = up.CreationTime
    SET i.name = up.UserProfileName,
    i.status = up.Status,
    i.domainid = up.DomainId,
    i.lastmodifiedtime = up.LastModifiedTime,
    i.lastupdated = $aws_update_tag,
    i.region = up.region
    WITH i, up
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH i, up, aa
    MATCH (aa)-[:RESOURCE]->(d:AWSSagemakerDomain{id: up.DomainId})
    MERGE (d)-[hup:HAS_USER_PROFILE]->(i)
    ON CREATE SET hup.firstseen = timestamp()
    SET hup.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_user_profiles,
        user_profiles=user_profiles,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_apps_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
    partition: str = DEFAULT_PARTITION,
) -> List[Dict]:
    apps: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_apps")
        for page in paginator.paginate():
            apps.extend(page["Apps"])

        for app in apps:
            app["region"] = region
            # The summary has no ARN; build it. The profile slot holds the space name for a space's app.
            scope = app.get("UserProfileName") or app.get("SpaceName") or ""
            app["id"] = (
                f"arn:{partition}:sagemaker:{region}:{current_aws_account_id}:"
                f"app/{app['DomainId']}/{scope}/{app.get('AppType', '')}/{app.get('AppName', '')}"
            )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker apps. skipping. - {e}",
        )
    return apps


@timeit
def load_apps(
    neo4j_session: neo4j.Session,
    apps: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_apps_tx, apps, current_aws_account_id, aws_update_tag)


@timeit
def _load_apps_tx(
    tx: neo4j.Transaction,
    apps: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_apps = """
    UNWIND $apps AS app
    MERGE (i:AWSSagemakerApp{id:app.id})
    ON CREATE SET i.firstseen = timestamp(),
    i.id = app.id,
    i.creationtime = app.CreationTime
    SET i.name = app.AppName,
    i.apptype = app.AppType,
    i.status = app.Status,
    i.domainid = app.DomainId,
    i.userprofilename = app.UserProfileName,
    i.spacename = app.SpaceName,
    i.lastupdated = $aws_update_tag,
    i.region = app.region
    WITH i, app
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH i, app, aa
    MATCH (aa)-[:RESOURCE]->(d:AWSSagemakerDomain{id: app.DomainId})
    MERGE (d)-[ha:HAS_APP]->(i)
    ON CREATE SET ha.firstseen = timestamp()
    SET ha.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_apps,
        apps=apps,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_spaces_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
    partition: str = DEFAULT_PARTITION,
) -> List[Dict]:
    spaces: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_spaces")
        for page in paginator.paginate():
            spaces.extend(page["Spaces"])

        for space in spaces:
            space["region"] = region
            # The summary has no ARN; build it. DomainId alone is a 12-character id.
            space["id"] = (
                f"arn:{partition}:sagemaker:{region}:{current_aws_account_id}:"
                f"space/{space['DomainId']}/{space['SpaceName']}"
            )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker spaces. skipping. - {e}",
        )
    return spaces


@timeit
def load_spaces(
    neo4j_session: neo4j.Session,
    spaces: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_spaces_tx, spaces, current_aws_account_id, aws_update_tag)


@timeit
def _load_spaces_tx(
    tx: neo4j.Transaction,
    spaces: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_spaces = """
    UNWIND $spaces AS space
    MERGE (i:AWSSagemakerSpace{id:space.id})
    ON CREATE SET i.firstseen = timestamp(),
    i.id = space.id,
    i.creationtime = space.CreationTime
    SET i.name = space.SpaceName,
    i.status = space.Status,
    i.domainid = space.DomainId,
    i.lastmodifiedtime = space.LastModifiedTime,
    i.lastupdated = $aws_update_tag,
    i.region = space.region
    WITH i, space
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH i, space, aa
    MATCH (aa)-[:RESOURCE]->(d:AWSSagemakerDomain{id: space.DomainId})
    MERGE (d)-[hs:HAS_SPACE]->(i)
    ON CREATE SET hs.firstseen = timestamp()
    SET hs.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_spaces,
        spaces=spaces,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_feature_groups_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    feature_groups: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_feature_groups")
        for page in paginator.paginate():
            feature_groups.extend(page["FeatureGroupSummaries"])

        for fg in feature_groups:
            fg["region"] = region
            fg["consolelink"] = aws_console_link.get_console_link(arn=fg["FeatureGroupArn"])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker feature groups. skipping. - {e}",
        )
    return feature_groups


@timeit
def load_feature_groups(
    neo4j_session: neo4j.Session,
    feature_groups: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_feature_groups_tx, feature_groups, current_aws_account_id, aws_update_tag)


@timeit
def _load_feature_groups_tx(
    tx: neo4j.Transaction,
    feature_groups: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_feature_groups = """
    UNWIND $feature_groups AS fg
    MERGE (i:AWSSagemakerFeatureGroup{arn:fg.FeatureGroupArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = fg.FeatureGroupArn,
    i.creationtime = fg.CreationTime
    SET i.name = fg.FeatureGroupName,
    i.status = fg.FeatureGroupStatus,
    i.lastupdated = $aws_update_tag,
    i.region = fg.region,
    i.consolelink = fg.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_feature_groups,
        feature_groups=feature_groups,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_code_repositories_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    code_repositories: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_code_repositories")
        for page in paginator.paginate():
            code_repositories.extend(page["CodeRepositorySummaryList"])

        for repo in code_repositories:
            repo["region"] = region
            repo["consolelink"] = aws_console_link.get_console_link(arn=repo["CodeRepositoryArn"])
            repo["RepositoryUrl"] = (repo.get("GitConfig", {}) or {}).get("RepositoryUrl")

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker code repositories. skipping. - {e}",
        )
    return code_repositories


@timeit
def load_code_repositories(
    neo4j_session: neo4j.Session,
    code_repositories: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_code_repositories_tx, code_repositories, current_aws_account_id, aws_update_tag)


@timeit
def _load_code_repositories_tx(
    tx: neo4j.Transaction,
    code_repositories: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_code_repositories = """
    UNWIND $code_repositories AS repo
    MERGE (i:AWSSagemakerCodeRepository{arn:repo.CodeRepositoryArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = repo.CodeRepositoryArn,
    i.creationtime = repo.CreationTime
    SET i.name = repo.CodeRepositoryName,
    i.repositoryurl = repo.RepositoryUrl,
    i.lastmodifiedtime = repo.LastModifiedTime,
    i.lastupdated = $aws_update_tag,
    i.region = repo.region,
    i.consolelink = repo.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_code_repositories,
        code_repositories=code_repositories,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_images_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    images: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_images")
        for page in paginator.paginate():
            images.extend(page["Images"])

        for image in images:
            image["region"] = region
            image["consolelink"] = aws_console_link.get_console_link(arn=image["ImageArn"])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker images. skipping. - {e}",
        )
    return images


@timeit
def load_images(
    neo4j_session: neo4j.Session,
    images: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_images_tx, images, current_aws_account_id, aws_update_tag)


@timeit
def _load_images_tx(
    tx: neo4j.Transaction,
    images: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_images = """
    UNWIND $images AS image
    MERGE (i:AWSSagemakerImage{arn:image.ImageArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = image.ImageArn,
    i.creationtime = image.CreationTime
    SET i.name = image.ImageName,
    i.displayname = image.DisplayName,
    i.status = image.ImageStatus,
    i.lastmodifiedtime = image.LastModifiedTime,
    i.lastupdated = $aws_update_tag,
    i.region = image.region,
    i.consolelink = image.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_images,
        images=images,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_monitoring_schedules_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    schedules: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_monitoring_schedules")
        for page in paginator.paginate():
            schedules.extend(page["MonitoringScheduleSummaries"])

        for schedule in schedules:
            schedule["region"] = region
            schedule["consolelink"] = aws_console_link.get_console_link(arn=schedule["MonitoringScheduleArn"])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker monitoring schedules. skipping. - {e}",
        )
    return schedules


@timeit
def load_monitoring_schedules(
    neo4j_session: neo4j.Session,
    schedules: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_monitoring_schedules_tx, schedules, current_aws_account_id, aws_update_tag)


@timeit
def _load_monitoring_schedules_tx(
    tx: neo4j.Transaction,
    schedules: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_schedules = """
    UNWIND $schedules AS sched
    MERGE (i:AWSSagemakerMonitoringSchedule{arn:sched.MonitoringScheduleArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = sched.MonitoringScheduleArn,
    i.creationtime = sched.CreationTime
    SET i.name = sched.MonitoringScheduleName,
    i.status = sched.MonitoringScheduleStatus,
    i.endpointname = sched.EndpointName,
    i.lastmodifiedtime = sched.LastModifiedTime,
    i.lastupdated = $aws_update_tag,
    i.region = sched.region,
    i.consolelink = sched.consolelink
    WITH i, sched
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH i, sched, aa
    WHERE sched.EndpointName IS NOT NULL
    MATCH (aa)-[:RESOURCE]->(e:AWSSagemakerEndpoint{name: sched.EndpointName, region: sched.region})
    MERGE (i)-[mon:MONITORS]->(e)
    ON CREATE SET mon.firstseen = timestamp()
    SET mon.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_schedules,
        schedules=schedules,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_model_package_groups_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    groups: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_model_package_groups")
        for page in paginator.paginate():
            groups.extend(page["ModelPackageGroupSummaryList"])

        for group in groups:
            group["region"] = region
            group["consolelink"] = aws_console_link.get_console_link(arn=group["ModelPackageGroupArn"])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker model package groups. skipping. - {e}",
        )
    return groups


@timeit
def load_model_package_groups(
    neo4j_session: neo4j.Session,
    groups: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_model_package_groups_tx, groups, current_aws_account_id, aws_update_tag)


@timeit
def _load_model_package_groups_tx(
    tx: neo4j.Transaction,
    groups: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_groups = """
    UNWIND $groups AS group
    MERGE (i:AWSSagemakerModelPackageGroup{arn:group.ModelPackageGroupArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = group.ModelPackageGroupArn,
    i.creationtime = group.CreationTime
    SET i.name = group.ModelPackageGroupName,
    i.status = group.ModelPackageGroupStatus,
    i.description = group.ModelPackageGroupDescription,
    i.lastupdated = $aws_update_tag,
    i.region = group.region,
    i.consolelink = group.consolelink
    WITH i
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_groups,
        groups=groups,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_model_packages_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str, groups: List[Dict],
) -> List[Dict]:
    """`groups` is the model package groups already listed for this region (no second ListModelPackageGroups)."""
    packages: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)
        limit = MAX_MODEL_PACKAGES_PER_REGION + 1
        newest_first = {'SortBy': 'CreationTime', 'SortOrder': 'Descending'}

        # Unversioned (standalone) model packages are returned by the default
        # call, but *versioned* packages registered inside a model package group
        # are only returned when ModelPackageGroupName is supplied. List both so
        # registry versions aren't missed.
        packages.extend(
            list_up_to(client, "list_model_packages", "ModelPackageSummaryList", limit, LIST_PAGE_SIZE, **newest_first),
        )

        for group in groups:
            group_name = group["ModelPackageGroupName"]
            try:
                packages.extend(
                    list_up_to(
                        client, "list_model_packages", "ModelPackageSummaryList", limit, LIST_PAGE_SIZE,
                        ModelPackageGroupName=group_name, **newest_first,
                    ),
                )
            except Exception as e:
                logger.warning(
                    f"Could not list model packages for group {group_name}. skipping. - {e}",
                )

        # De-duplicate by ARN (a package could appear in both listings).
        seen = set()
        deduped: List[Dict] = []
        for package in packages:
            arn = package.get("ModelPackageArn")
            if arn in seen:
                continue
            seen.add(arn)
            package["region"] = region
            package["consolelink"] = aws_console_link.get_console_link(arn=arn)
            deduped.append(package)
        packages = deduped

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker model packages. skipping. - {e}",
        )
    # The cap keeps list order (standalone first, then group by group, each newest first), not newest overall.
    return cap_with_warning(
        packages, MAX_MODEL_PACKAGES_PER_REGION, "SageMaker model packages", current_aws_account_id, region,
    )


@timeit
def load_model_packages(
    neo4j_session: neo4j.Session,
    packages: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_model_packages_tx, packages, current_aws_account_id, aws_update_tag)


@timeit
def _load_model_packages_tx(
    tx: neo4j.Transaction,
    packages: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_packages = """
    UNWIND $packages AS package
    MERGE (i:AWSSagemakerModelPackage{arn:package.ModelPackageArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = package.ModelPackageArn,
    i.creationtime = package.CreationTime
    SET i.name = package.ModelPackageName,
    i.status = package.ModelPackageStatus,
    i.version = package.ModelPackageVersion,
    i.approvalstatus = package.ModelApprovalStatus,
    i.modelpackagegroupname = package.ModelPackageGroupName,
    i.lastupdated = $aws_update_tag,
    i.region = package.region,
    i.consolelink = package.consolelink
    WITH i, package
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    WITH i, package, aa
    WHERE package.ModelPackageGroupName IS NOT NULL
    MATCH (aa)-[:RESOURCE]->(g:AWSSagemakerModelPackageGroup{
        name: package.ModelPackageGroupName, region: package.region
    })
    MERGE (i)-[mo:MEMBER_OF]->(g)
    ON CREATE SET mo.firstseen = timestamp()
    SET mo.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_packages,
        packages=packages,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_pipelines_list(boto3_session: boto3.session.Session, region: str) -> List[Dict]:
    pipelines: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        paginator = client.get_paginator("list_pipelines")
        for page in paginator.paginate():
            pipelines.extend(page["PipelineSummaries"])

        for pipeline in pipelines:
            pipeline["region"] = region
            pipeline["consolelink"] = aws_console_link.get_console_link(arn=pipeline["PipelineArn"])

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker pipelines. skipping. - {e}",
        )
    return pipelines


@timeit
def load_pipelines(
    neo4j_session: neo4j.Session,
    pipelines: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_pipelines_tx, pipelines, current_aws_account_id, aws_update_tag)


@timeit
def _load_pipelines_tx(
    tx: neo4j.Transaction,
    pipelines: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_pipelines = """
    UNWIND $pipelines AS pipeline
    MERGE (i:AWSSagemakerPipeline{arn:pipeline.PipelineArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = pipeline.PipelineArn,
    i.creationtime = pipeline.CreationTime
    SET i.name = pipeline.PipelineName,
    i.displayname = pipeline.PipelineDisplayName,
    i.rolearn = pipeline.PipelineExecutionRoleArn,
    i.lastmodifiedtime = pipeline.LastModifiedTime,
    i.lastexecutiontime = pipeline.LastExecutionTime,
    i.lastupdated = $aws_update_tag,
    i.region = pipeline.region,
    i.consolelink = pipeline.consolelink
    WITH i, pipeline
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    FOREACH (_ IN CASE WHEN pipeline.PipelineExecutionRoleArn IS NULL THEN [] ELSE [1] END |
        MERGE (p:AWSPrincipal{arn: pipeline.PipelineExecutionRoleArn})
        ON CREATE SET p.firstseen = timestamp()
        SET p.lastupdated = $aws_update_tag
        MERGE (i)-[ar:SAGEMAKER_ASSUMEROLE_ALLOW]->(p)
        ON CREATE SET ar.firstseen = timestamp()
        SET ar.lastupdated = $aws_update_tag
    )
    """

    tx.run(
        ingest_pipelines,
        pipelines=pipelines,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def get_endpoint_configs_list(
    boto3_session: boto3.session.Session, current_aws_account_id: str, region: str,
) -> List[Dict]:
    endpoint_configs: List[Dict] = []
    try:
        client = get_boto3_client(boto3_session, "sagemaker", region)

        endpoint_configs = cap_with_warning(
            list_up_to(
                client, "list_endpoint_configs", "EndpointConfigs", MAX_ENDPOINT_CONFIGS_PER_REGION + 1,
                LIST_PAGE_SIZE, SortBy='CreationTime', SortOrder='Descending',
            ),
            MAX_ENDPOINT_CONFIGS_PER_REGION, "SageMaker endpoint configs", current_aws_account_id, region,
        )

        # One describe per config (capped above): the summary has no variants, which HOSTS needs.
        for config in endpoint_configs:
            config["region"] = region
            config["consolelink"] = aws_console_link.get_console_link(arn=config["EndpointConfigArn"])
            # The list summary omits variants / KMS; enrich with describe so we
            # can link the config to the models it hosts.
            try:
                detail = client.describe_endpoint_config(
                    EndpointConfigName=config["EndpointConfigName"],
                )
                variants = detail.get("ProductionVariants", []) or []
                config["ModelNames"] = [
                    v["ModelName"] for v in variants if v.get("ModelName")
                ]
                config["KmsKeyId"] = detail.get("KmsKeyId")
            except Exception as e:
                config.setdefault("ModelNames", [])
                logger.warning(
                    f"Could not describe sagemaker endpoint config {config.get('EndpointConfigName')}. "
                    f"skipping enrichment. - {e}",
                )

    except Exception as e:
        logger.warning(
            f"Could not list sagemaker endpoint configs. skipping. - {e}",
        )
    return endpoint_configs


@timeit
def load_endpoint_configs(
    neo4j_session: neo4j.Session,
    endpoint_configs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    neo4j_session.execute_write(_load_endpoint_configs_tx, endpoint_configs, current_aws_account_id, aws_update_tag)


@timeit
def _load_endpoint_configs_tx(
    tx: neo4j.Transaction,
    endpoint_configs: List[Dict],
    current_aws_account_id: str,
    aws_update_tag: int,
) -> None:
    ingest_endpoint_configs = """
    UNWIND $endpoint_configs AS config
    MERGE (i:AWSSagemakerEndpointConfig{arn:config.EndpointConfigArn})
    ON CREATE SET i.firstseen = timestamp(),
    i.arn = config.EndpointConfigArn,
    i.creationtime = config.CreationTime
    SET i.name = config.EndpointConfigName,
    i.kmskeyid = config.KmsKeyId,
    i.lastupdated = $aws_update_tag,
    i.region = config.region,
    i.consolelink = config.consolelink
    WITH i, config
    MATCH (aa:AWSAccount{id: $AWS_ACCOUNT_ID})
    MERGE (aa)-[r:RESOURCE]->(i)
    ON CREATE SET r.firstseen = timestamp()
    SET r.lastupdated = $aws_update_tag
    // KmsKeyId is whatever the user passed: key id, key ARN, alias name or alias ARN. Link the account's
    // own key when it is a key id or ARN; an alias stays only in the kmskeyid property.
    WITH i, config, aa,
        [(aa)-[:RESOURCE]->(k:KMSKey) WHERE k.id = config.KmsKeyId OR k.arn = config.KmsKeyId | k] AS keys
    FOREACH (k IN keys |
        MERGE (i)-[enc:ENCRYPTED_BY]->(k)
        ON CREATE SET enc.firstseen = timestamp()
        SET enc.lastupdated = $aws_update_tag
    )
    WITH i, config, aa
    UNWIND config.ModelNames AS model_name
    MATCH (aa)-[:RESOURCE]->(m:AWSSagemakerModel{name: model_name, region: config.region})
    MERGE (i)-[h:HOSTS]->(m)
    ON CREATE SET h.firstseen = timestamp()
    SET h.lastupdated = $aws_update_tag
    """

    tx.run(
        ingest_endpoint_configs,
        endpoint_configs=endpoint_configs,
        AWS_ACCOUNT_ID=current_aws_account_id,
        aws_update_tag=aws_update_tag,
    )


@timeit
def cleanup_sagemaker(neo4j_session: neo4j.Session, common_job_parameters: Dict) -> None:
    run_cleanup_job('aws_import_sagemaker_cleanup.json', neo4j_session, common_job_parameters)


@timeit
def sync_sagemaker(
    neo4j_session: neo4j.Session, boto3_session: boto3.session.Session, regions: List[str], current_aws_account_id: str,
    aws_update_tag: int, common_job_parameters: Dict,
) -> None:
    partition = get_partition_from_params(common_job_parameters)
    notebook_instances_list = []
    for region in regions:
        notebook_instances_list.extend(get_notebook_instances_list(boto3_session, region))

    logger.info(f"Total notebook instances: {len(notebook_instances_list)}")

    load_notebook_instances(neo4j_session, notebook_instances_list, current_aws_account_id, aws_update_tag)

    # Models must load before endpoint configs (HOSTS), and endpoint configs
    # before endpoints (USES_CONFIG), so load this chain in dependency order.
    models_list = []
    for region in regions:
        models_list.extend(get_models_list(boto3_session, current_aws_account_id, region))

    logger.info(f"Total models: {len(models_list)}")

    load_models(neo4j_session, models_list, current_aws_account_id, aws_update_tag)

    endpoint_configs_list = []
    for region in regions:
        endpoint_configs_list.extend(get_endpoint_configs_list(boto3_session, current_aws_account_id, region))

    logger.info(f"Total endpoint configs: {len(endpoint_configs_list)}")

    load_endpoint_configs(neo4j_session, endpoint_configs_list, current_aws_account_id, aws_update_tag)

    endpoints_list = []
    for region in regions:
        endpoints_list.extend(get_endpoints_list(boto3_session, region))

    logger.info(f"Total endpoints: {len(endpoints_list)}")

    load_endpoints(neo4j_session, endpoints_list, current_aws_account_id, aws_update_tag)

    training_jobs_list = []
    for region in regions:
        training_jobs_list.extend(get_training_jobs_list(boto3_session, current_aws_account_id, region))

    logger.info(f"Total training jobs: {len(training_jobs_list)}")

    load_training_jobs(neo4j_session, training_jobs_list, current_aws_account_id, aws_update_tag)

    processing_jobs_list = []
    for region in regions:
        processing_jobs_list.extend(get_processing_jobs_list(boto3_session, current_aws_account_id, region))

    logger.info(f"Total processing jobs: {len(processing_jobs_list)}")

    load_processing_jobs(neo4j_session, processing_jobs_list, current_aws_account_id, aws_update_tag)

    domains_list = []
    for region in regions:
        domains_list.extend(get_domains_list(boto3_session, region))

    logger.info(f"Total domains: {len(domains_list)}")

    load_domains(neo4j_session, domains_list, current_aws_account_id, aws_update_tag)

    clusters_list = []
    for region in regions:
        clusters_list.extend(get_clusters_list(boto3_session, region))

    logger.info(f"Total clusters: {len(clusters_list)}")

    load_clusters(neo4j_session, clusters_list, current_aws_account_id, aws_update_tag)

    # Model package groups must load before model packages (MEMBER_OF).
    model_package_groups_list = []
    for region in regions:
        model_package_groups_list.extend(get_model_package_groups_list(boto3_session, region))

    logger.info(f"Total model package groups: {len(model_package_groups_list)}")

    load_model_package_groups(neo4j_session, model_package_groups_list, current_aws_account_id, aws_update_tag)

    model_packages_list = []
    for region in regions:
        region_groups = [g for g in model_package_groups_list if g['region'] == region]
        model_packages_list.extend(
            get_model_packages_list(boto3_session, current_aws_account_id, region, region_groups),
        )

    logger.info(f"Total model packages: {len(model_packages_list)}")

    load_model_packages(neo4j_session, model_packages_list, current_aws_account_id, aws_update_tag)

    pipelines_list = []
    for region in regions:
        pipelines_list.extend(get_pipelines_list(boto3_session, region))

    logger.info(f"Total pipelines: {len(pipelines_list)}")

    load_pipelines(neo4j_session, pipelines_list, current_aws_account_id, aws_update_tag)

    # Studio footprint: user profiles / apps / spaces link to domains (loaded above).
    user_profiles_list = []
    for region in regions:
        user_profiles_list.extend(get_user_profiles_list(boto3_session, current_aws_account_id, region, partition))

    logger.info(f"Total user profiles: {len(user_profiles_list)}")

    load_user_profiles(neo4j_session, user_profiles_list, current_aws_account_id, aws_update_tag)

    apps_list = []
    for region in regions:
        apps_list.extend(get_apps_list(boto3_session, current_aws_account_id, region, partition))

    logger.info(f"Total apps: {len(apps_list)}")

    load_apps(neo4j_session, apps_list, current_aws_account_id, aws_update_tag)

    spaces_list = []
    for region in regions:
        spaces_list.extend(get_spaces_list(boto3_session, current_aws_account_id, region, partition))

    logger.info(f"Total spaces: {len(spaces_list)}")

    load_spaces(neo4j_session, spaces_list, current_aws_account_id, aws_update_tag)

    feature_groups_list = []
    for region in regions:
        feature_groups_list.extend(get_feature_groups_list(boto3_session, region))

    logger.info(f"Total feature groups: {len(feature_groups_list)}")

    load_feature_groups(neo4j_session, feature_groups_list, current_aws_account_id, aws_update_tag)

    code_repositories_list = []
    for region in regions:
        code_repositories_list.extend(get_code_repositories_list(boto3_session, region))

    logger.info(f"Total code repositories: {len(code_repositories_list)}")

    load_code_repositories(neo4j_session, code_repositories_list, current_aws_account_id, aws_update_tag)

    images_list = []
    for region in regions:
        images_list.extend(get_images_list(boto3_session, region))

    logger.info(f"Total images: {len(images_list)}")

    load_images(neo4j_session, images_list, current_aws_account_id, aws_update_tag)

    # Monitoring schedules link to endpoints (loaded above).
    monitoring_schedules_list = []
    for region in regions:
        monitoring_schedules_list.extend(get_monitoring_schedules_list(boto3_session, region))

    logger.info(f"Total monitoring schedules: {len(monitoring_schedules_list)}")

    load_monitoring_schedules(neo4j_session, monitoring_schedules_list, current_aws_account_id, aws_update_tag)


@timeit
def sync(
    neo4j_session: neo4j.Session, boto3_session: boto3.session.Session, regions: List[str], current_aws_account_id: str,
    update_tag: int, common_job_parameters: Dict,
) -> None:
    tic = time.perf_counter()

    logger.info("Syncing Sagemaker for account '%s', at %s.", current_aws_account_id, tic)
    sync_sagemaker(neo4j_session, boto3_session, regions, current_aws_account_id, update_tag, common_job_parameters)

    cleanup_sagemaker(neo4j_session, common_job_parameters)

    toc = time.perf_counter()
    logger.info(f"Time to process Sagemaker: {toc - tic:0.4f} seconds")
