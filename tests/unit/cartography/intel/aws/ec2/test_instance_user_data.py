"""
EC2 user data can carry secrets (bootstrap scripts, keys, passwords), so it must never be fetched
or written to the graph. These tests keep the removed wiring from coming back.
"""
import dataclasses
import json
from unittest.mock import MagicMock
from unittest.mock import patch

import cartography.intel.aws.ec2.instances as instances_module
from cartography.intel.aws.ec2.instances import transform_ec2_instances
from cartography.models.aws.ec2.instances import EC2InstanceNodeProperties

PLANTED_SECRET = "planted-user-data-secret-value"
USER_DATA_NAMES = {"userdata", "user_data"}


def _normalize(name: str) -> str:
    return name.lower().replace("_", "")


def test_instance_node_schema_has_no_user_data_property():
    props = EC2InstanceNodeProperties()

    for field in dataclasses.fields(props):
        assert _normalize(field.name) not in {_normalize(n) for n in USER_DATA_NAMES}
        assert _normalize(getattr(props, field.name).name) != "userdata"


def test_module_has_no_user_data_fetch():
    assert not hasattr(instances_module, "get_instance_user_data")


def test_transform_never_carries_user_data():
    instance = {
        "InstanceId": "i-test01",
        "ImageId": "ami-12345",
        "InstanceType": "t3.micro",
        "State": {"Name": "running"},
        "LaunchTime": None,
        "NetworkInterfaces": [],
        "BlockDeviceMappings": [],
        "Tags": [],
        # DescribeInstances never returns this; planted to prove the transform does not copy it.
        "UserData": {"Value": PLANTED_SECRET},
    }
    reservation = {"ReservationId": "r-test01", "OwnerId": "123456789012", "Instances": [instance]}
    session = MagicMock()

    with patch(
        "cartography.intel.aws.ec2.instances.get_roles_from_instance_profile",
        return_value=[],
    ):
        ec2_data = transform_ec2_instances(session, [reservation], "us-east-1", "123456789012")

    transformed = ec2_data.instance_list[0]
    assert "UserData" not in transformed
    assert PLANTED_SECRET not in json.dumps(ec2_data._asdict(), default=str)
    session.client.return_value.describe_instance_attribute.assert_not_called()
