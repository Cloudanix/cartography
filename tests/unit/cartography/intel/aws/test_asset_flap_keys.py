from cartography.intel.aws.cloudwatch import transform_flow_logs
from cartography.intel.aws.iam import _root_user
from cartography.intel.aws.route53 import transform_domains


def test_root_user_arn_matches_the_scanner():
    user = _root_user("111111111111", "aws")
    assert user["Arn"] == "arn:aws:iam::111111111111:root"
    assert user["UserName"] == "root"


def test_route53_domain_arn_matches_the_scanner(mocker):
    session = mocker.MagicMock()
    session.client.return_value.get_domain_detail.return_value = {}
    mocker.patch("cartography.intel.aws.route53.aws_console_link.get_console_link", return_value="link")
    domains = transform_domains(session, [{"DomainName": "example.com"}], "us-east-1", "111111111111")
    assert domains[0]["arn"] == "arn:aws:route53:::domains/example.com"


def test_flow_log_arn_matches_the_scanner():
    logs = transform_flow_logs([{"FlowLogId": "fl-1"}], "111111111111", "us-east-1")
    assert logs[0]["arn"] == "arn:aws:ec2:us-east-1:111111111111:vpc-flow-log/fl-1"
