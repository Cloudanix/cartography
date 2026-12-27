import importlib
import logging
import threading
from datetime import datetime
from datetime import timezone
from unittest import mock
from unittest.mock import Mock
from unittest.mock import patch

import botocore
import pytest

import cartography.util
from cartography import util
from cartography.util import aws_handle_regions
from cartography.util import batch
from cartography.util import run_analysis_and_ensure_deps


def test_cleanup_is_skipped_after_aws_credential_refresh_failure(mocker):
    from cartography.intel.aws.credentials import reset_refresh_failure
    from cartography.intel.aws import credentials as aws_credentials
    from cartography.graph.job import GraphJob
    from cartography.models.aws.ec2.networkinterfaces import EC2NetworkInterfaceSchema

    reset_refresh_failure()
    aws_credentials._mark_refresh_failed({})
    statement_run = mocker.patch("cartography.graph.statement.GraphStatement.run")
    params = {
        "UPDATE_TAG": 1,
        "AWS_ID": "1",
        "ORGANIZATION_ID": "o-1",
        "WORKSPACE_ID": "ws-1",
        "LIMIT_SIZE": 100,
    }

    GraphJob.from_node_schema(EC2NetworkInterfaceSchema(), params).run(mocker.Mock())
    util.run_cleanup_job("aws_import_principals_cleanup.json", mocker.Mock(), params)

    statement_run.assert_not_called()
    reset_refresh_failure()


def test_run_analysis_job_default_package(mocker):
    mocker.patch('cartography.util.GraphJob')
    read_text_mock = mocker.patch('cartography.util.read_text')
    util.run_analysis_job('test.json', mocker.Mock(), mocker.Mock())
    read_text_mock.assert_called_once_with('cartography.data.jobs.analysis', 'test.json')


def test_run_analysis_job_custom_package(mocker):
    mocker.patch('cartography.util.GraphJob')
    read_text_mock = mocker.patch('cartography.util.read_text')
    util.run_analysis_job('test.json', mocker.Mock(), mocker.Mock(), package='a.b.c')
    read_text_mock.assert_called_once_with('a.b.c', 'test.json')


def test_run_analysis_job_raises_on_failure(mocker):
    # The strict runner stays strict: integration tests call it directly and must see job errors.
    mocker.patch('cartography.util.GraphJob.run_from_json', side_effect=RuntimeError('boom'))
    mocker.patch('cartography.util.read_text')
    with pytest.raises(RuntimeError):
        util.run_analysis_job('bad_job.json', mocker.Mock(), {})


def test_run_analysis_job_logged_continues_after_failure(mocker, caplog):
    run_from_json = mocker.patch(
        'cartography.util.GraphJob.run_from_json',
        side_effect=[RuntimeError('boom'), None],
    )
    mocker.patch('cartography.util.read_text', side_effect=lambda package, filename: filename)
    params = {'WORKSPACE_ID': 'ws-1', 'AWS_ID': '123456789012', 'UPDATE_TAG': 1}

    with caplog.at_level(logging.ERROR, logger='cartography.util'):
        util.run_analysis_job_logged('bad_job.json', mocker.Mock(), params)
        util.run_analysis_job_logged('good_job.json', mocker.Mock(), params)

    # The job after the failing one still ran.
    assert [c.args[1] for c in run_from_json.call_args_list] == ['bad_job.json', 'good_job.json']
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert 'bad_job.json' in errors[0].getMessage()
    assert '123456789012' in errors[0].getMessage()
    assert 'ws-1' in errors[0].getMessage()
    assert 'UPDATE_TAG' not in errors[0].getMessage()
    assert errors[0].exc_info is not None


def test_collect_failed_analysis_jobs_records_failures_with_scope(mocker):
    mocker.patch('cartography.util.GraphJob.run_from_json', side_effect=[RuntimeError('boom'), None])
    mocker.patch('cartography.util.read_text')
    params = {'WORKSPACE_ID': 'ws-1', 'AWS_ID': '123456789012', 'UPDATE_TAG': 1}

    with util.collect_failed_analysis_jobs() as failed:
        util.run_analysis_job_logged('bad_job.json', mocker.Mock(), params)
        util.run_analysis_job_logged('good_job.json', mocker.Mock(), params)

    assert failed == [{'job': 'bad_job.json', 'scope': {'WORKSPACE_ID': 'ws-1', 'AWS_ID': '123456789012'}}]


def test_failed_oci_analysis_job_scope_names_the_compartment(mocker):
    # OCI runs its analysis jobs once per compartment; the tenancy id alone does not say which run failed.
    mocker.patch('cartography.util.GraphJob.run_from_json', side_effect=RuntimeError('boom'))
    mocker.patch('cartography.util.read_text')
    params = {'WORKSPACE_ID': 'ws-1', 'OCI_TENANCY_ID': 'ocid1.tenancy', 'OCI_COMPARTMENT_ID': 'ocid1.compartment'}

    with util.collect_failed_analysis_jobs() as failed:
        util.run_analysis_job_logged('oci_job.json', mocker.Mock(), params)

    assert failed[0]['scope'] == params


def test_collect_failed_analysis_jobs_stops_after_the_block(mocker):
    mocker.patch('cartography.util.GraphJob.run_from_json', side_effect=RuntimeError('boom'))
    mocker.patch('cartography.util.read_text')

    with util.collect_failed_analysis_jobs() as failed:
        pass
    util.run_analysis_job_logged('late_job.json', mocker.Mock(), {})

    # Outside a collecting block the failure is only logged; nothing leaks into the finished sync's list.
    assert failed == []


def test_collect_failed_analysis_jobs_isolated_between_concurrent_syncs(mocker):
    # One process serves concurrent sync requests on separate threads; each must report only its own failures.
    mocker.patch('cartography.util.GraphJob.run_from_json', side_effect=RuntimeError('boom'))
    mocker.patch('cartography.util.read_text')
    both_collecting = threading.Barrier(2)
    results = {}

    def sync(name):
        with util.collect_failed_analysis_jobs() as failed:
            both_collecting.wait()
            util.run_analysis_job_logged(f'{name}_job.json', mocker.Mock(), {'AWS_ID': name})
            both_collecting.wait()
        results[name] = failed

    threads = [threading.Thread(target=sync, args=(name,)) for name in ('a', 'b')]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results == {
        'a': [{'job': 'a_job.json', 'scope': {'AWS_ID': 'a'}}],
        'b': [{'job': 'b_job.json', 'scope': {'AWS_ID': 'b'}}],
    }


def test_post_sync_uses_logged_analysis_runner():
    # Every provider runs its analysis jobs through post_sync, which calls run_analysis_job by name; the import alias
    # is what makes a provider continue past a failing job.
    module = importlib.import_module('cartography.intel.post_sync')
    assert module.run_analysis_job is util.run_analysis_job_logged


def test_run_scoped_analysis_job_default_package(mocker):
    mocker.patch('cartography.util.GraphJob')
    read_text_mock = mocker.patch('cartography.util.read_text')
    util.run_scoped_analysis_job('test.json', mocker.Mock(), mocker.Mock())
    read_text_mock.assert_called_once_with('cartography.data.jobs.scoped_analysis', 'test.json')


@patch(
    'cartography.util.backoff', Mock(
        on_exception=lambda *args, **kwargs: lambda func: func,
    ),
)
def test_aws_handle_regions(mocker):
    # no exception
    @aws_handle_regions
    def happy_path(a, b):
        return a + b

    assert happy_path(1, 2) == 3

    # returns the default on_exception_return_value=[]
    @aws_handle_regions
    def raises_supported_client_error(a, b):
        e = botocore.exceptions.ClientError(
            {
                'Error': {
                    'Code': 'AccessDenied',
                    'Message': 'aws_handle_regions is not working',
                },
            },
            'FakeOperation',
        )
        raise e

    assert raises_supported_client_error(1, 2) == []

    # unhandled type of ClientError
    @aws_handle_regions
    def raises_unsupported_client_error(a, b):
        e = botocore.exceptions.ClientError(
            {
                'Error': {
                    'Code': '>9000',
                    'Message': 'aws_handle_regions is not working',
                },
            },
            'FakeOperation',
        )
        raise e

    with pytest.raises(botocore.exceptions.ClientError):
        raises_unsupported_client_error(1, 2)

    # other type of error besides ClientError
    @aws_handle_regions
    def raises_unsupported_error(a, b):
        return a / 0

    with pytest.raises(ZeroDivisionError):
        raises_unsupported_error(1, 2)


# Regression for https://cloudanix.sentry.io/issues/CDX-CARTOGRAPHY-INVENTORY-6RE: denials missing from
# the decorator's own code list were retried and then logged as "Giving up" errors.
@pytest.mark.parametrize(
    'code, message',
    [
        ('OptInRequired', 'The AWS Access Key Id needs a subscription for the service'),
        ('AuthorizationError', 'not authorized'),
        ('SomeNewCode', 'is not authorized to perform: x with an explicit deny in a service control policy'),
    ],
)
def test_aws_handle_regions_skips_every_access_denial(code, message):
    calls = []

    @aws_handle_regions
    def denied():
        calls.append(1)
        raise botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': message}}, 'FakeOperation')

    assert denied() == []
    assert len(calls) == 1


def test_batch(mocker):
    # Arrange
    x = range(12)
    expected = [
        [0, 1, 2, 3, 4],
        [5, 6, 7, 8, 9],
        [10, 11],
    ]
    # Act
    actual = batch(x, 5)
    # Assert
    assert actual == expected
    # Also check for empty input
    assert batch([], 3) == []


@mock.patch.object(cartography.util, 'run_analysis_job', return_value=None)
def test_run_analysis_and_ensure_deps(mock_run_analysis_job: mock.MagicMock):
    # Arrange
    neo4j_session = mock.MagicMock()
    common_job_parameters = mock.MagicMock()

    # This arg doesn't matter for this test
    requested_syncs = {
        'ec2:instance',
        'iam',
        'resourcegroupstaggingapi',
    }

    # Act
    ec2_asset_exposure_requirements = {
        'ec2:instance',
        'ec2:security_group',
        'ec2:load_balancer',
        'ec2:load_balancer_v2',
    }
    run_analysis_and_ensure_deps(
        'aws_ec2_asset_exposure.json',
        ec2_asset_exposure_requirements,
        requested_syncs,
        common_job_parameters,
        neo4j_session,
    )

    # Assert that the analysis job was not called because the requested sync reqs aren't met
    mock_run_analysis_job.assert_not_called()


@mock.patch.object(cartography.util, 'run_analysis_job', return_value=None)
def test_run_analysis_and_ensure_deps_no_requirements(mock_run_analysis_job: mock.MagicMock):
    # Arrange
    neo4j_session = mock.MagicMock()
    common_job_parameters = mock.MagicMock()

    # This arg doesn't matter for this test
    requested_syncs = {
        'ec2:instance',
        'iam',
        'resourcegroupstaggingapi',
    }

    # Act
    run_analysis_and_ensure_deps(
        'aws_foreign_accounts.json',
        {'iam'},
        requested_syncs,
        common_job_parameters,
        neo4j_session,
    )

    # Assert
    mock_run_analysis_job.assert_called_once_with(
        'aws_foreign_accounts.json',
        neo4j_session,
        common_job_parameters,
    )


def test_dict_value_to_iso():
    when = datetime(2026, 10, 30, 5, 0, 0, 123456, tzinfo=timezone.utc)
    assert util.dict_value_to_iso({'t': when}, 't') == '2026-10-30T05:00:00+00:00'
    assert util.dict_value_to_iso({'t': '2026-10-30'}, 't') == '2026-10-30'
    assert util.dict_value_to_iso({}, 't') is None
