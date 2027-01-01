"""
Unit tests for the batched (UNWIND $DictList) IAM loaders (perf plan Phase 3.2).
A MagicMock session records the execute_write calls issued by load_graph_data.
"""
from unittest.mock import MagicMock

from cartography.intel.aws import iam

TEST_UPDATE_TAG = 123456789
TEST_ACCOUNT_ID = "1234"

USER = {
    "Arn": "arn:aws:iam::1234:user/alice",
    "UserId": "AIDA1",
    "CreateDate": "2024-01-01",
    "UserName": "alice",
    "Path": "/",
    "PasswordLastUsed": "2024-02-01",
}

GROUP = {
    "Arn": "arn:aws:iam::1234:group/admins",
    "GroupId": "AGPA1",
    "CreateDate": "2024-01-01",
    "GroupName": "admins",
    "Path": "/",
}


class TestLoadUsers:
    def test_single_batched_write(self):
        session = MagicMock()

        iam.load_users(
            session, [USER, {**USER, "Arn": "arn:aws:iam::1234:user/bob", "UserName": "bob"}],
            TEST_ACCOUNT_ID, TEST_UPDATE_TAG,
        )

        assert session.execute_write.call_count == 1
        call = session.execute_write.call_args
        assert "UNWIND $DictList AS item" in call.args[1]
        rows = call.kwargs["DictList"]
        assert len(rows) == 2
        assert rows[0]["arn"] == USER["Arn"]
        assert rows[0]["username"] == "alice"
        assert rows[0]["passwordlastused"] == "2024-02-01"
        assert call.kwargs["AWS_ACCOUNT_ID"] == TEST_ACCOUNT_ID
        assert call.kwargs["aws_update_tag"] == TEST_UPDATE_TAG

    def test_empty_list_writes_nothing(self):
        session = MagicMock()
        iam.load_users(session, [], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)
        session.execute_write.assert_not_called()


class TestLoadServiceAccounts:
    def test_single_batched_write(self):
        session = MagicMock()

        iam.load_service_accounts(session, [USER], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        assert session.execute_write.call_count == 1
        call = session.execute_write.call_args
        assert "AWSServiceAccount" in call.args[1]
        assert call.kwargs["DictList"][0]["arn"] == USER["Arn"]


ROLE = {
    "Arn": "arn:aws:iam::1234:role/app-role",
    "RoleId": "AROA1",
    "CreateDate": "2024-01-01",
    "RoleName": "app-role",
    "Path": "/",
    "RoleLastUsed": {"LastUsedDate": "2024-03-01", "Region": "us-east-1"},
    "ExternalAccountPrincipals": [
        {
            "principal": "arn:aws:iam::9999:root", "access_type": "cross-account", "account_id": "9999",
            "principal_type": "AWS",
        },
    ],
    "AssumeRolePolicyDocument": {
        "Statement": [
            {"Principal": {"Service": "ec2.amazonaws.com", "AWS": ["arn:aws:iam::1234:root"]}},
        ],
    },
}


class TestLoadRoles:
    def test_three_batched_writes(self):
        session = MagicMock()

        iam.load_roles(session, [ROLE, ROLE], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        # roles + external principals + trust principals = 3 writes total,
        # regardless of role count (was 1 + 1 + 2 writes PER role).
        assert session.execute_write.call_count == 3
        role_call, external_call, trust_call = session.execute_write.call_args_list

        assert "AWSRole" in role_call.args[1]
        assert len(role_call.kwargs["DictList"]) == 2
        assert role_call.kwargs["DictList"][0]["lastuseddate"] == "2024-03-01"

        assert "AWSExternalPrincipal" in external_call.args[1]
        assert "r.principal_type = item.principal_type" in external_call.args[1]
        assert "r.trust_external_id = item.trust_external_id" in external_call.args[1]
        assert external_call.kwargs["DictList"] == [
            {
                "principal": "arn:aws:iam::9999:root", "access_type": "cross-account",
                "account_id": "9999", "principal_type": "AWS", "org_management_account": False,
                "role_arn": ROLE["Arn"],
                "trust_effect": None, "trust_external_id": None, "trust_principal_org_id": None,
                "trust_source_account": None, "trust_oidc_audience": None, "trust_oidc_subject": None,
                "trust_condition_keys": None,
            },
        ] * 2
        assert "r.org_management_account = item.org_management_account" in external_call.args[1]

        # 2 principal entries per role (Service + AWS list entry) x 2 roles
        assert "TRUSTS_AWS_PRINCIPAL" in trust_call.args[1]
        trust_rows = trust_call.kwargs["DictList"]
        assert len(trust_rows) == 4
        assert {(r["spn_type"], r["spn_arn"]) for r in trust_rows} == {
            ("Service", "ec2.amazonaws.com"),
            ("AWS", "arn:aws:iam::1234:root"),
        }

    def test_empty_list_writes_nothing(self):
        session = MagicMock()
        iam.load_roles(session, [], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)
        session.execute_write.assert_not_called()

    def test_scalar_wildcard_principal_is_loaded_as_aws_wildcard(self):
        # "Principal": "*" is IAM shorthand for {"AWS": "*"}; it used to raise TypeError and stop the batch.
        wildcard_role = {
            **ROLE, "Arn": "arn:aws:iam::1234:role/open-role", "ExternalAccountPrincipals": [],
            "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": "*"}]},
        }
        session = MagicMock()

        iam.load_roles(session, [ROLE, wildcard_role], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        trust_rows = session.execute_write.call_args_list[2].kwargs["DictList"]
        assert {"spn_arn": "*", "spn_type": "AWS", "role_arn": wildcard_role["Arn"]} in trust_rows
        assert len([row for row in trust_rows if row["role_arn"] == ROLE["Arn"]]) == 2

    def test_single_statement_without_a_list_does_not_stop_the_other_roles(self):
        # IAM accepts one statement without a list around it. It used to raise and stop the account's role sync.
        single = {
            **ROLE, "Arn": "arn:aws:iam::1234:role/single", "ExternalAccountPrincipals": [],
            "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Principal": {"AWS": "9999"}}},
        }
        session = MagicMock()

        iam.load_roles(session, [single, ROLE], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        trust_rows = session.execute_write.call_args_list[2].kwargs["DictList"]
        assert [(row["role_arn"], row["spn_arn"]) for row in trust_rows] == [
            (single["Arn"], "9999"),
            (ROLE["Arn"], "ec2.amazonaws.com"),
            (ROLE["Arn"], "arn:aws:iam::1234:root"),
        ]


class TestLoadGroups:
    def test_single_batched_write(self):
        session = MagicMock()

        iam.load_groups(session, [GROUP], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        assert session.execute_write.call_count == 1
        call = session.execute_write.call_args
        assert "UNWIND $DictList AS item" in call.args[1]
        assert call.kwargs["DictList"] == [{
            "arn": GROUP["Arn"],
            "consolelink": call.kwargs["DictList"][0]["consolelink"],
            "groupid": "AGPA1",
            "createdate": "2024-01-01",
            "groupname": "admins",
            "path": "/",
        }]

    def test_empty_list_writes_nothing(self):
        session = MagicMock()
        iam.load_groups(session, [], TEST_ACCOUNT_ID, TEST_UPDATE_TAG)
        session.execute_write.assert_not_called()


class TestLoadGroupMemberships:
    def test_single_batched_write(self):
        session = MagicMock()
        memberships = {
            "arn:aws:iam::1234:group/admins": {"Users": [{"Arn": "arn:aws:iam::1234:user/alice"}]},
            "arn:aws:iam::1234:group/devs": {
                "Users": [{"Arn": "arn:aws:iam::1234:user/alice"}, {"Arn": "arn:aws:iam::1234:user/bob"}],
            },
        }

        iam.load_group_memberships(session, memberships, TEST_ACCOUNT_ID, TEST_UPDATE_TAG)

        assert session.execute_write.call_count == 1
        rows = session.execute_write.call_args.kwargs["DictList"]
        assert len(rows) == 3
        assert {"group_arn": "arn:aws:iam::1234:group/devs", "principal_arn": "arn:aws:iam::1234:user/bob"} in rows

    def test_empty_memberships_write_nothing(self):
        session = MagicMock()
        iam.load_group_memberships(session, {}, TEST_ACCOUNT_ID, TEST_UPDATE_TAG)
        session.execute_write.assert_not_called()


class TestLoadUserAccessKeys:
    def test_single_batched_write_skips_keyless_entries(self):
        session = MagicMock()
        access_keys = {
            "arn:aws:iam::1234:user/alice": {
                "AccessKeyMetadata": [
                    {"AccessKeyId": "AKIA1", "Status": "Active", "CreateDate": "2024-01-01"},
                    {"Status": "Inactive"},  # no AccessKeyId -> skipped, as before
                ],
            },
        }

        iam.load_user_access_keys(session, access_keys, TEST_UPDATE_TAG, "https://console")

        assert session.execute_write.call_count == 1
        call = session.execute_write.call_args
        assert call.kwargs["DictList"] == [{
            "arn": "arn:aws:iam::1234:user/alice",
            "accesskeyid": "AKIA1",
            "lastuseddate": "",
            "createdate": "2024-01-01",
            "keyage": "",
            "status": "Active",
        }]
        assert call.kwargs["consolelink"] == "https://console"

    def test_empty_keys_write_nothing(self):
        session = MagicMock()
        iam.load_user_access_keys(session, {}, TEST_UPDATE_TAG, "https://console")
        session.execute_write.assert_not_called()
