from cartography.intel.gcp.dataflow import DATAFLOW_JOB_FILTER


def test_dataflow_job_filter_lists_every_job():
    assert DATAFLOW_JOB_FILTER == 'ALL'
