import pytest
from botocore.exceptions import ClientError

from cartography.intel.aws import iam

ACCOUNT_ID = "000000000000"
ISSUER = "token.actions.githubusercontent.com"
GITHUB = f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/{ISSUER}"
AUD = {f"{ISSUER}:aud": "sts.amazonaws.com"}
ANY_GITHUB = ["any_github_repository"]


def _github(condition, principal=GITHUB, **statement):
    return {
        "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": principal},
        "Condition": condition, **statement,
    }


def _sub(pattern, operator="StringLike"):
    condition = {"StringEquals": dict(AUD)}
    condition.setdefault(operator, {})[f"{ISSUER}:sub"] = pattern
    return condition


def _open_to(*statements, audiences=("sts.amazonaws.com",)):
    return iam._trust_open_to(
        {"Statement": list(statements)}, ACCOUNT_ID, lambda arn: None if audiences is None else list(audiences),
    )


@pytest.mark.parametrize(
    "condition", [
        {"StringEquals": AUD},
        {"StringLike": AUD},
        {},
        _sub("*"),
        _sub("repo:*"),
        _sub("repo:*/*:*"),
        _sub("repo:*:ref:refs/heads/main"),
        _sub("repo:*:environment:production"),
        _sub(["repo:acme/app:*", "repo:*"]),
        {"ForAnyValue:StringLike": {f"{ISSUER}:sub": "repo:*"}},
        {"StringEquals": {"Token.Actions.GitHubUserContent.com:AUD": "sts.amazonaws.com"}},
    ],
)
def test_role_is_open_to_any_github_repository(condition):
    assert _open_to(_github(condition)) == ANY_GITHUB


@pytest.mark.parametrize(
    "condition", [
        _sub("repo:acme/app:*"),
        _sub("repo:acme/*"),
        _sub("repo:acme*"),
        _sub("repo:*/app:*"),
        _sub(["repo:acme/app:*", "repo:acme/web:*"]),
        # Exact match: the star is an ordinary character, so nobody gets in.
        _sub("repo:*", operator="StringEquals"),
        # No token looks like this, so nobody gets in.
        _sub("repo:*:ref"),
        _sub("repo:*:environment:"),
        # Another limit, or one not understood.
        _sub("repo:*:job_workflow_ref:acme/ci/.github/workflows/deploy.yml@main"),
        _sub("repo:*:ref:refs/heads/main:actor:octocat"),
        {"StringEquals": {**AUD, f"{ISSUER}:repository_owner": "acme"}},
        {"StringEquals": AUD, "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
        {"StringEquals": AUD, "StringNotLike": {f"{ISSUER}:sub": "repo:other/*"}},
        {"StringEquals": AUD, "StringLike": AUD},
    ],
)
def test_limited_github_trust_is_not_open(condition):
    assert _open_to(_github(condition)) == []


def test_other_providers_and_actions_are_not_open_to_github():
    condition = {"StringEquals": AUD}
    other_account = GITHUB.replace(ACCOUNT_ID, "111111111111")

    assert _open_to(_github(condition, principal=other_account)) == []
    assert _open_to(_github(condition, principal=f"{GITHUB}/acme-enterprise")) == []
    assert _open_to(_github({}, principal=f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/gitlab.com")) == []
    assert _open_to(_github(condition, Action="sts:TagSession")) == []


def test_provider_must_exist_and_accept_the_audience():
    statement = _github({"StringEquals": AUD})

    assert _open_to(statement, audiences=[]) == []
    assert _open_to(statement, audiences=["another-audience"]) == []
    assert _open_to(statement, audiences=None) is None


def test_any_deny_means_no_proof():
    deny = {"Effect": "Deny", "Action": "sts:*", "Principal": "*", "Condition": {"Bool": {"aws:SecureTransport": "x"}}}

    assert _open_to(_github({"StringEquals": AUD}), deny) == []


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["arn:aws:iam::111111111111:root", "*"]}])
def test_role_is_open_to_any_aws_account(principal):
    assert _open_to({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal}) == ["any_aws_account"]


def test_star_principal_with_a_condition_is_not_open():
    assert _open_to({
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "*"},
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
    }) == []


def test_ordinary_roles_never_ask_aws_about_a_provider():
    def fail(arn):
        raise AssertionError("no lookup expected")

    trusts = [
        {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}},
        {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "NotPrincipal": {"AWS": "*"}}]},
        {"Statement": [_github(_sub("repo:acme/app:*"))]},
        {},
    ]

    assert [iam._trust_open_to(trust, ACCOUNT_ID, fail) for trust in trusts] == [[], [], [], []]
    assert iam._trust_open_to(None, ACCOUNT_ID, fail) is None


@pytest.mark.parametrize("code, expected", [("NoSuchEntity", []), ("AccessDenied", None)])
def test_provider_lookup_errors(mocker, code, expected):
    session = mocker.Mock()
    session.client.return_value.get_open_id_connect_provider.side_effect = ClientError({"Error": {"Code": code}}, "Get")

    assert iam._oidc_provider_audiences(session, GITHUB) == expected


def test_transform_roles_finds_open_roles_access_analyzer_did_not_list(mocker):
    session = mocker.Mock()
    client = session.client.return_value
    client.get_paginator.return_value.paginate.return_value = []
    client.get_open_id_connect_provider.return_value = {"ClientIDList": ["sts.amazonaws.com"]}
    roles = [
        {
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/deploy-{i}",
            "AssumeRolePolicyDocument": {"Statement": [_github({"StringEquals": AUD})]},
        } for i in range(2)
    ]

    result = iam.transform_roles(session, roles, [], {"AWS_ACCOUNT_ID": ACCOUNT_ID, "AWS_INTERNAL_ACCOUNTS": []})

    assert [role["TrustOpenTo"] for role in result["Roles"]] == [ANY_GITHUB, ANY_GITHUB]
    # Third-party classification is a separate fact and stays as it was.
    assert [role["ExternalAccountPrincipals"] for role in result["Roles"]] == [[], []]
    client.get_open_id_connect_provider.assert_called_once_with(OpenIDConnectProviderArn=GITHUB)
