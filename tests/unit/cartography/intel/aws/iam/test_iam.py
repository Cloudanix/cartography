from cartography.intel.aws import iam
from cartography.intel.aws.iam import PolicyType
from cartography.intel.aws.iam import transform_policy_data

SINGLE_STATEMENT = {
    "Resource": "*",
    "Action": "*",
}

# Example principal field in an AWS policy statement
# see: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
SINGLE_PRINCIPAL = {
    "AWS": "test-role-1",
    "Service": ["test-service-1", "test-service-2"],
    "Federated": "test-provider-1",
}


def test__generate_policy_statements():
    statements = iam._transform_policy_statements(SINGLE_STATEMENT, "test_policy_id")
    assert isinstance(statements, list)
    assert isinstance(statements[0]["Action"], list)
    assert isinstance(statements[0]["Resource"], list)
    assert statements[0]["id"] == "test_policy_id/statement/1"


def test__parse_principal_entries():
    principal_entries = iam._parse_principal_entries(SINGLE_PRINCIPAL)
    assert isinstance(principal_entries, list)
    assert len(principal_entries) == 4
    assert principal_entries[0] == ("AWS", "test-role-1")
    assert principal_entries[1] == ("Service", "test-service-1")
    assert principal_entries[2] == ("Service", "test-service-2")
    assert principal_entries[3] == ("Federated", "test-provider-1")


def test_get_account_from_arn():
    result = iam.get_account_from_arn("arn:aws:iam::081157660428:role/TestRole")
    assert result == "081157660428"


def test__get_role_tags_valid_tags(mocker):
    mocker.patch(
        'cartography.intel.aws.iam.get_role_list_data', return_value={
            'Roles': [
                {
                    'RoleName': 'test-role',
                    'Arn': 'test-arn',
                },
            ],
        },
    )
    mocker.patch('boto3.session.Session')
    mock_session = mocker.Mock()
    mock_client = mocker.Mock()
    mock_role = mocker.Mock()
    mock_role.tags = [
        {
            'Key': 'k1', 'Value': 'v1',
        },
    ]
    mock_client.Role.return_value = mock_role
    mock_session.resource.return_value = mock_client
    result = iam.get_role_tags(mock_session)

    assert result == [{
        'ResourceARN': 'test-arn',
        'Tags': [
            {
                'Key': 'k1',
                'Value': 'v1',
            },
        ],
    }]


def test__get_role_tags_no_tags(mocker):
    mocker.patch(
        'cartography.intel.aws.iam.get_role_list_data', return_value={
            'Roles': [
                {
                    'RoleName': 'test-role',
                    'Arn': 'test-arn',
                },
            ],
        },
    )
    mocker.patch('boto3.session.Session')
    mock_session = mocker.Mock()
    mock_client = mocker.Mock()
    mock_role = mocker.Mock()
    mock_role.tags = [
    ]
    mock_client.Role.return_value = mock_role
    mock_session.resource.return_value = mock_client
    result = iam.get_role_tags(mock_session)

    assert result == []


def test_get_external_access_roles_filters_active_findings(mocker):
    session = mocker.Mock()
    client = session.client.return_value
    client.list_analyzers.return_value = {"analyzers": [{"arn": "analyzer-arn"}]}
    paginator = client.get_paginator.return_value
    paginator.paginate.return_value = [{"findings": [{"resource": "role-arn"}]}]

    result = iam.get_external_access_roles(session, {"DEFAULT_REGION": "us-east-1"})

    assert result == [{"resource": "role-arn"}]
    paginator.paginate.assert_called_once_with(
        analyzerArn="analyzer-arn",
        filter={
            "resourceType": {"eq": ["AWS::IAM::Role"]},
            "status": {"eq": ["ACTIVE"]},
        },
    )


def test_transform_roles_paginates_organization_accounts(mocker):
    session = mocker.Mock()
    paginator = session.client.return_value.get_paginator.return_value
    paginator.paginate.return_value = [
        {"Accounts": [{"Id": "111111111111"}]},
        {"Accounts": [{"Id": "222222222222"}]},
    ]
    roles = [
        {
            "Arn": "arn:aws:iam::000000000000:role/example",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Principal": {
                            "AWS": [
                                "arn:aws:iam::222222222222:root",
                                "arn:aws:iam::333333333333:root",
                            ],
                        },
                    },
                ],
            },
        },
    ]

    result = iam.transform_roles(
        session,
        roles,
        [{"resource": roles[0]["Arn"]}],
        {"AWS_ACCOUNT_ID": "000000000000", "AWS_INTERNAL_ACCOUNTS": []},
    )

    assert result["Roles"][0]["ExternalAccountPrincipals"] == [
        {
            "access_type": "CrossAccount",
            "account_id": "222222222222",
            "principal": "arn:aws:iam::222222222222:root",
        },
        {
            "access_type": "ThirdParty",
            "account_id": "333333333333",
            "principal": "arn:aws:iam::333333333333:root",
        },
    ]
    session.client.return_value.get_paginator.assert_called_once_with("list_accounts")


def test_transform_policy_data_correctly_creates_lists_of_statements():
    # "pol-name" is a policy containing a single statement
    # See https://github.com/lyft/cartography/issues/1102
    pol_statement_map = {
        'some-arn': {
            'pol-name': {
                'Effect': 'Allow',
                'Action': 'secretsmanager:GetSecretValue',
                'Resource': 'arn:aws:secretsmanager:XXXXX:XXXXXXXX',
            },
        },
    }

    # Act: call transform on the object
    transform_policy_data(pol_statement_map, PolicyType.inline.value)

    # Assert that we correctly converted the statement to a list
    assert type(pol_statement_map['some-arn']['pol-name']) == list


def _management_account_role():
    return {
        "Arn": "arn:aws:iam::000000000000:role/OrganizationAccountAccessRole",
        "AssumeRolePolicyDocument": {
            "Statement": [{"Principal": {"AWS": ["arn:aws:iam::444444444444:root", "arn:aws:iam::333333333333:root"]}}],
        },
    }


def test_transform_roles_treats_management_account_as_internal_from_a_member_account(mocker):
    # From a member account ListAccounts is denied, but DescribeOrganization still names the management account.
    session = mocker.Mock()
    client = session.client.return_value
    client.get_paginator.return_value.paginate.side_effect = Exception("AccessDeniedException")
    client.describe_organization.return_value = {"Organization": {"MasterAccountId": "444444444444"}}
    roles = [_management_account_role()]

    result = iam.transform_roles(
        session,
        roles,
        [{"resource": roles[0]["Arn"]}],
        {"AWS_ACCOUNT_ID": "000000000000", "AWS_INTERNAL_ACCOUNTS": []},
    )

    assert [(p["account_id"], p["access_type"]) for p in result["Roles"][0]["ExternalAccountPrincipals"]] == [
        ("444444444444", "CrossAccount"),
        ("333333333333", "ThirdParty"),
    ]


def test_get_organization_account_ids_without_an_organization(mocker):
    session = mocker.Mock()
    client = session.client.return_value
    client.get_paginator.return_value.paginate.side_effect = Exception("AWSOrganizationsNotInUseException")
    client.describe_organization.side_effect = Exception("AWSOrganizationsNotInUseException")

    assert iam._get_organization_account_ids(session) == []


def test_get_organization_account_ids_does_not_duplicate_the_management_account(mocker):
    session = mocker.Mock()
    client = session.client.return_value
    client.get_paginator.return_value.paginate.return_value = [{"Accounts": [{"Id": "444444444444"}]}]
    client.describe_organization.return_value = {"Organization": {"MasterAccountId": "444444444444"}}

    assert iam._get_organization_account_ids(session) == ["444444444444"]


def test_get_organization_account_ids_when_the_client_cannot_be_built(mocker):
    session = mocker.Mock()
    session.client.side_effect = Exception("EndpointConnectionError")
    warning = mocker.patch.object(iam.logger, "warning")

    assert iam._get_organization_account_ids(session) == []
    warning.assert_called_once()


def test_transform_roles_falls_back_to_internal_accounts_when_the_client_cannot_be_built(mocker):
    # A client() failure must not stop the role batch; AWS_INTERNAL_ACCOUNTS still marks accounts internal.
    session = mocker.Mock()
    session.client.side_effect = Exception("EndpointConnectionError")
    roles = [_management_account_role()]

    result = iam.transform_roles(
        session,
        roles,
        [{"resource": roles[0]["Arn"]}],
        {"AWS_ACCOUNT_ID": "000000000000", "AWS_INTERNAL_ACCOUNTS": ["444444444444"]},
    )

    assert [(p["account_id"], p["access_type"]) for p in result["Roles"][0]["ExternalAccountPrincipals"]] == [
        ("444444444444", "CrossAccount"),
        ("333333333333", "ThirdParty"),
    ]


def test_get_organization_account_ids_keeps_the_list_when_describe_fails(mocker):
    session = mocker.Mock()
    client = session.client.return_value
    client.get_paginator.return_value.paginate.return_value = [{"Accounts": [{"Id": "444444444444"}]}]
    client.describe_organization.side_effect = Exception("AccessDeniedException")

    assert iam._get_organization_account_ids(session) == ["444444444444"]
