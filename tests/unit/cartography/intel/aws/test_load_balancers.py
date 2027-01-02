"""
Unit tests for the batched classic ELB loaders (perf plan Phase 3.4).
"""
from unittest.mock import MagicMock

from cartography.intel.aws.ec2 import load_balancer_v2s
from cartography.intel.aws.ec2 import load_balancers

TEST_UPDATE_TAG = 123456789
TEST_ACCOUNT_ID = "1234"

ELB = {
    "DNSName": "web-elb.us-east-1.elb.amazonaws.com",
    "LoadBalancerName": "web-elb",
    "CreatedTime": "2024-01-01",
    "CanonicalHostedZoneName": "web-elb.us-east-1.elb.amazonaws.com",
    "CanonicalHostedZoneNameID": "Z123",
    "Scheme": "internet-facing",
    "region": "us-east-1",
    "Subnets": ["subnet-1", "subnet-2"],
    "SecurityGroups": ["sg-1"],
    "VPCId": "vpc-1",
    "SourceSecurityGroup": {"GroupName": "default"},
    "Instances": [{"InstanceId": "i-1"}, {"InstanceId": "i-2"}],
    "ListenerDescriptions": [{"Listener": {"LoadBalancerPort": 80, "Protocol": "HTTP"}}],
}


class TestLoadLoadBalancers:
    def test_batched_writes(self):
        session = MagicMock()

        load_balancers.load_load_balancers(session, [ELB, ELB], TEST_ACCOUNT_ID, TEST_UPDATE_TAG, "ws-1")

        # lbs + subnets + security groups + source security groups + instances +
        # listeners = 6 writes total (was ~7+ writes PER load balancer).
        assert session.execute_write.call_count == 6
        lb_call, subnet_call, sg_call, source_sg_call, instance_call, listener_call = \
            session.execute_write.call_args_list

        assert len(lb_call.kwargs["DictList"]) == 2
        # Real classic ELB ARN (by name), the key evaluator findings use; the node id stays the DNS name.
        assert lb_call.kwargs["DictList"][0]["arn"] == (
            f"arn:aws:elasticloadbalancing:us-east-1:{TEST_ACCOUNT_ID}:loadbalancer/{ELB['LoadBalancerName']}"
        )
        assert lb_call.kwargs["DictList"][0]["id"] == ELB["DNSName"]
        assert lb_call.kwargs["DictList"][0]["consolelink"].startswith("https://us-east-1.console.aws.amazon.com/ec2/")
        assert "elb.consolelink = item.consolelink" in lb_call.args[1]
        assert len(subnet_call.kwargs["DictList"]) == 4  # 2 subnets x 2 lbs
        assert len(sg_call.kwargs["DictList"]) == 2
        assert subnet_call.kwargs["WORKSPACE_ID"] == sg_call.kwargs["WORKSPACE_ID"] == "ws-1"
        assert all(c.kwargs["AWS_ACCOUNT_ID"] == TEST_ACCOUNT_ID for c in session.execute_write.call_args_list)
        assert source_sg_call.kwargs["DictList"][0]["group_name"] == "default"
        assert len(instance_call.kwargs["DictList"]) == 4
        listener_rows = listener_call.kwargs["DictList"]
        assert listener_rows[0]["listeners"] == ELB["ListenerDescriptions"]
        assert all("UNWIND $DictList" in c.args[1] for c in session.execute_write.call_args_list)

    def test_empty_data_writes_nothing(self):
        session = MagicMock()
        load_balancers.load_load_balancers(session, [], TEST_ACCOUNT_ID, TEST_UPDATE_TAG, "ws-1")
        session.execute_write.assert_not_called()

    def test_missing_optional_fields_produce_no_rows(self):
        session = MagicMock()
        bare = {
            **ELB,
            "Subnets": [],
            "SecurityGroups": [],
            "SourceSecurityGroup": None,
            "Instances": [],
            "ListenerDescriptions": [],
        }

        load_balancers.load_load_balancers(session, [bare], TEST_ACCOUNT_ID, TEST_UPDATE_TAG, "ws-1")

        # only the lb node batch writes; empty row lists short-circuit
        assert session.execute_write.call_count == 1


ELBV2 = {
    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1234:loadbalancer/app/web/abc",
    "DNSName": "web-alb.us-east-1.elb.amazonaws.com",
    "LoadBalancerName": "web-alb",
    "CreatedTime": "2024-01-01",
    "CanonicalHostedZoneNameID": "Z123",
    "Type": "application",
    "Scheme": "internet-facing",
    "region": "us-east-1",
    "AvailabilityZones": [{"SubnetId": "subnet-1"}, {"SubnetId": "subnet-2"}],
    "SecurityGroups": ["sg-1"],
    "Listeners": [{"ListenerArn": "arn:listener/1", "Port": 443, "Protocol": "HTTPS"}],
    "TargetGroups": [
        {
            "TargetType": "instance", "TargetGroupArn": "arn:tg/1", "Port": 8080, "Protocol": "HTTP",
            "Targets": ["i-1", "i-2"],
        },
        {"TargetType": "ip", "TargetGroupArn": "arn:tg/2", "Targets": ["10.0.0.1"]},
    ],
}


class TestLoadLoadBalancerV2s:
    def test_batched_writes(self):
        session = MagicMock()

        load_balancer_v2s.load_load_balancer_v2s(
            session, [ELBV2, ELBV2], TEST_ACCOUNT_ID, TEST_UPDATE_TAG, "us-east-1", "ws",
        )

        # lbs + subnets + security groups + listeners + target instances = 5 writes total
        assert session.execute_write.call_count == 5
        lb_call, subnet_call, sg_call, listener_call, instance_call = session.execute_write.call_args_list
        assert len(lb_call.kwargs["DictList"]) == 2
        # all target groups, not only instance ones: Lambda exposure resolves ALB triggers by them
        assert lb_call.kwargs["DictList"][0]["target_group_arns"] == ["arn:tg/1", "arn:tg/2"]
        assert "elbv2.target_group_arns = item.target_group_arns" in lb_call.args[1]
        assert len(subnet_call.kwargs["DictList"]) == 4
        assert len(sg_call.kwargs["DictList"]) == 2
        assert len(listener_call.kwargs["DictList"]) == 2
        # listeners have no console page; they reuse their load balancer's link
        assert "l.consolelink = elbv2.consolelink" in listener_call.args[1]
        assert "l.certificate_arns = data.certificate_arns" in listener_call.args[1]
        # an HTTPS listener with no certificate in the response stores none
        assert listener_call.kwargs["DictList"][0]["listeners"][0]["certificate_arns"] is None
        # non-instance target groups are skipped, exactly as before
        instance_rows = instance_call.kwargs["DictList"]
        assert len(instance_rows) == 4
        assert {r["instance_id"] for r in instance_rows} == {"i-1", "i-2"}
        assert instance_rows[0]["target_group_arn"] == "arn:tg/1"

    def test_per_lb_helpers_still_work(self):
        session = MagicMock()

        load_balancer_v2s.load_load_balancer_v2_listeners(
            session, "lb-1", ELBV2["Listeners"], TEST_ACCOUNT_ID, TEST_UPDATE_TAG,
        )

        assert session.execute_write.call_count == 1
        rows = session.execute_write.call_args.kwargs["DictList"]
        assert rows == [{"load_balancer_id": "lb-1", "listeners": ELBV2["Listeners"]}]

    def test_empty_data_writes_nothing(self):
        session = MagicMock()
        load_balancer_v2s.load_load_balancer_v2s(session, [], TEST_ACCOUNT_ID, TEST_UPDATE_TAG, "us-east-1", "ws")
        session.execute_write.assert_not_called()


class TestListenerCertificateArns:
    def test_https_listener_keeps_its_certificate_arns_sorted(self):
        listener = {
            "ListenerArn": "arn:listener/1", "Protocol": "HTTPS",
            "Certificates": [
                {"CertificateArn": "arn:aws:acm:us-east-1:1234:certificate/b"},
                {"CertificateArn": "arn:aws:acm:us-east-1:1234:certificate/a"},
            ],
        }

        assert load_balancer_v2s.listener_certificate_arns(listener) == [
            "arn:aws:acm:us-east-1:1234:certificate/a", "arn:aws:acm:us-east-1:1234:certificate/b",
        ]

    def test_listener_without_a_certificate_has_none(self):
        assert load_balancer_v2s.listener_certificate_arns({"Protocol": "HTTP"}) is None
        assert load_balancer_v2s.listener_certificate_arns({"Protocol": "HTTPS", "Certificates": []}) is None
        assert load_balancer_v2s.listener_certificate_arns({"Certificates": [{"IsDefault": True}]}) is None

    def test_transform_listeners_adds_the_arns_and_keeps_the_listener(self):
        listener = {
            "ListenerArn": "arn:listener/1", "Protocol": "TLS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
            "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1234:certificate/a"}],
        }

        (row,) = load_balancer_v2s.transform_listeners([listener])

        assert row["certificate_arns"] == ["arn:aws:acm:us-east-1:1234:certificate/a"]
        assert row["SslPolicy"] == "ELBSecurityPolicy-TLS13-1-2-2021-06"
