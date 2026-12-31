"""
A failed or partial read from an SCM must not delete graph data. inventory-sync lists a repository by walking
CloudanixWorkspace -> group/organization/workspace -> repository, and the console switches off every asset that
walk does not return. Each test runs the real sync functions with a faked API and repeats that walk.
"""
import json
from types import SimpleNamespace
from unittest.mock import patch

import requests

from cartography.intel import gitlab
from cartography.intel.bitbucket import members as bitbucket_members
from cartography.intel.bitbucket import projects as bitbucket_projects
from cartography.intel.bitbucket import repositories as bitbucket_repositories
from cartography.intel.bitbucket import workspace as bitbucket_workspace
from cartography.intel.github import organization as github_organization
from cartography.intel.github import repos as github_repos
from cartography.intel.gitlab import group as gitlab_group
from cartography.intel.gitlab import members as gitlab_members
from cartography.intel.gitlab import pagination as gitlab_pagination
from cartography.intel.gitlab import projects as gitlab_projects

GITHUB_WS = 'ws-flap-github'
GITLAB_WS = 'ws-flap-gitlab'
BITBUCKET_WS = 'ws-flap-bitbucket'


def _names(neo4j_session, query, **params):
    return sorted(row['name'] for row in neo4j_session.run(query, **params))


# GitHub

def _github_listed(neo4j_session):
    return _names(
        neo4j_session,
        'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:GitHubOrganization{id: $org})'
        '-[:RESOURCE]->(r:GitHubRepository) RETURN r.name AS name',
        ws=GITHUB_WS, org='flaporg',
    )


def _github_org():
    return {
        'url': 'https://github.com/flaporg', 'login': 'flaporg', 'email': '', 'id': 'O_1', 'name': 'Flap Org',
        'description': '', 'createdAt': '2020-01-01T00:00:00Z', 'isVerified': False, 'location': '',
        'websiteUrl': None, 'requiresTwoFactorAuthentication': False,
    }


def _github_repo(name):
    return github_repos._normalize_rest_repo({
        'name': name, 'full_name': f'flaporg/{name}', 'html_url': f'https://github.com/flaporg/{name}',
        'created_at': '2020-01-01T00:00:00Z', 'updated_at': '2020-01-01T00:00:00Z',
        'pushed_at': '2020-01-01T00:00:00Z', 'private': True,
        'owner': {'login': 'flaporg', 'type': 'Organization', 'html_url': 'https://github.com/flaporg'},
    })


def _sync_github(neo4j_session, update_tag, org, repo_names):
    params = {'WORKSPACE_ID': GITHUB_WS, 'ORGANIZATION_ID': 'flaporg', 'UPDATE_TAG': update_tag}
    with patch.object(github_organization, 'get_organization', return_value=org):
        github_organization.sync(neo4j_session, 'token', 'flaporg', 'https://api.github.com/graphql', params)
    with patch.object(github_repos, 'get', return_value=[_github_repo(n) for n in repo_names]):
        github_repos.sync(neo4j_session, params, 'token', 'https://api.github.com/graphql', 'flaporg')


def test_github_unread_organization_keeps_repositories(neo4j_session):
    neo4j_session.run('MERGE (:CloudanixWorkspace{id: $ws})', ws=GITHUB_WS)
    _sync_github(neo4j_session, 1, _github_org(), ['api', 'web'])
    assert _github_listed(neo4j_session) == ['api', 'web']

    # GraphQL answers a rate limit with HTTP 200 and no organization.
    _sync_github(neo4j_session, 2, None, ['api', 'web'])
    assert _github_listed(neo4j_session) == ['api', 'web']

    # A complete read still removes a repository that is really gone.
    _sync_github(neo4j_session, 3, _github_org(), ['api'])
    assert _github_listed(neo4j_session) == ['api']


# GitLab

def _gitlab_listed(neo4j_session):
    return _names(
        neo4j_session,
        'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:GitLabGroup{full_path: $group})'
        '-[:RESOURCE]->(p:GitLabProject) RETURN p.path_with_namespace AS name',
        ws=GITLAB_WS, group='flapgroup',
    )


def _gitlab_project(project_id, path):
    return {
        'id': project_id, 'path': path, 'name': path, 'path_with_namespace': f'flapgroup/{path}',
        'namespace': {'path': 'flapgroup'}, 'visibility': 'private', 'default_branch': 'main',
    }


def _page(items, next_url=None):
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(items).encode()
    if next_url:
        response.headers['Link'] = f'<{next_url}>; rel="next"'
    return response


def _gitlab_params(update_tag):
    return {
        'WORKSPACE_ID': GITLAB_WS, 'UPDATE_TAG': update_tag,
        'GITLAB_GROUP_ID': 'flapgroup', 'GITLAB_GROUP_NODE_ID': 'flapgroup',
    }


def _sync_gitlab_projects(neo4j_session, update_tag, pages):
    with patch.object(gitlab_pagination, 'make_requests_url', side_effect=pages), patch.object(
        gitlab_projects, 'get_project_languages', return_value={},
    ), patch.object(gitlab_projects, 'get_project_branches', return_value=[]):
        gitlab_projects.sync(
            neo4j_session, 'flapgroup', 'https://gitlab.com', 'token', _gitlab_params(update_tag), 'flapgroup',
        )


def _load_gitlab_group(neo4j_session):
    neo4j_session.run('MERGE (:CloudanixWorkspace{id: $ws})', ws=GITLAB_WS)
    gitlab_group.sync(
        neo4j_session, [{'id': 1, 'name': 'flapgroup', 'full_path': 'flapgroup'}], 'https://gitlab.com', 'token',
        _gitlab_params(1),
    )
    _sync_gitlab_projects(
        neo4j_session, 1, [_page([_gitlab_project(1, 'api'), _gitlab_project(2, 'web')])],
    )


def test_gitlab_failed_project_page_keeps_projects(neo4j_session):
    _load_gitlab_group(neo4j_session)
    both = ['flapgroup/api', 'flapgroup/web']
    assert _gitlab_listed(neo4j_session) == both

    # First page fails: make_requests_url answers a non-200 with {}.
    _sync_gitlab_projects(neo4j_session, 2, [{}])
    assert _gitlab_listed(neo4j_session) == both

    # A later page fails.
    _sync_gitlab_projects(neo4j_session, 3, [_page([_gitlab_project(1, 'api')], next_url='page-2'), {}])
    assert _gitlab_listed(neo4j_session) == both

    # A complete read still removes a project that is really gone.
    _sync_gitlab_projects(neo4j_session, 4, [_page([_gitlab_project(1, 'api')])])
    assert _gitlab_listed(neo4j_session) == ['flapgroup/api']


def test_gitlab_unread_group_is_not_published_and_keeps_projects(neo4j_session):
    _load_gitlab_group(neo4j_session)
    config = SimpleNamespace(
        gitlab_access_token='token', gitlab_hosted_domain='https://gitlab.com', update_tag=9,
        params={'workspace': {'id_string': GITLAB_WS, 'account_id': 'flapgroup'}},
    )

    # The group cannot be read, but the namespace call answers.
    with patch.object(gitlab_group, 'get_group', return_value={}), patch.object(
        gitlab_group, 'get_groups', return_value=[],
    ), patch.object(gitlab_group, 'get_namespace', return_value={'plan': 'premium'}):
        result = gitlab.start_gitlab_ingestion(neo4j_session, config)

    assert _gitlab_listed(neo4j_session) == ['flapgroup/api', 'flapgroup/web']
    # Nothing is published for a group that was not read.
    assert result['authFailed'] is True


# Bitbucket

def test_gitlab_failed_member_page_keeps_members(neo4j_session):
    _load_gitlab_group(neo4j_session)
    alice, bob = ({'id': i, 'username': name, 'name': name} for i, name in ((1, 'alice'), (2, 'bob')))

    def listed_after(update_tag, pages):
        with patch.object(gitlab_pagination, 'make_requests_url', side_effect=pages):
            gitlab_members.sync(
                neo4j_session, 'flapgroup', 'https://gitlab.com', 'token', _gitlab_params(update_tag), 'flapgroup',
            )
        return _names(
            neo4j_session,
            'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:GitLabGroup{full_path: $group})'
            '-[:MEMBER]->(m:GitLabMember) RETURN m.username AS name',
            ws=GITLAB_WS, group='flapgroup',
        )

    assert listed_after(1, [_page([alice, bob])]) == ['alice', 'bob']
    assert listed_after(2, [{}]) == ['alice', 'bob']
    assert listed_after(3, [_page([alice], next_url='page-2'), {}]) == ['alice', 'bob']
    assert listed_after(4, [_page([alice])]) == ['alice']


def _bitbucket_listed(neo4j_session):
    return _names(
        neo4j_session,
        'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:BitbucketWorkspace{slug: $slug})'
        '-[:RESOURCE]->(:BitbucketProject)-[:RESOURCE]->(r:BitbucketRepository) RETURN r.slug AS name',
        ws=BITBUCKET_WS, slug='flapws',
    )


def _bitbucket_project(key):
    return {'uuid': f'{{p-{key}}}', 'key': key, 'name': key, 'owner': {}, 'workspace': {'uuid': '{w-1}'}}


def _bitbucket_repo(slug, key):
    return {
        'uuid': f'{{r-{slug}}}', 'slug': slug, 'name': slug, 'language': '', 'is_private': True, 'owner': {},
        'project': {'uuid': f'{{p-{key}}}', 'key': key, 'name': f'{key} from repo'}, 'workspace': {'uuid': '{w-1}'},
    }


def _fake_api(pages):
    """make_requests_url answering (body, status) pages; the status is returned only when asked for."""
    remaining = iter(pages)

    def request(url, access_token, return_status=False):
        body, status = next(remaining)
        return (body, status) if return_status else body

    return request


def _sync_bitbucket(neo4j_session, update_tag, project_pages, repos):
    params = {'WORKSPACE_ID': BITBUCKET_WS, 'WORKSPACE_UUID': 'w-1', 'UPDATE_TAG': update_tag}
    with patch.object(bitbucket_projects, 'make_requests_url', _fake_api(project_pages)):
        bitbucket_projects.sync(neo4j_session, 'flapws', 'token', params)
    with patch.object(
        bitbucket_repositories, 'make_requests_url',
        return_value=({'values': [_bitbucket_repo(slug, key) for slug, key in repos]}, 200),
    ), patch.object(bitbucket_repositories, 'get_branches', return_value=[]):
        bitbucket_repositories.sync(neo4j_session, 'flapws', 'token', params)


def _load_bitbucket_workspace(neo4j_session):
    # The module shares one database; each Bitbucket test starts from an empty graph.
    neo4j_session.run('MATCH (n) DETACH DELETE n')
    neo4j_session.run('MERGE (:CloudanixWorkspace{id: $ws})', ws=BITBUCKET_WS)
    bitbucket_workspace.sync(
        neo4j_session, [{'uuid': '{w-1}', 'slug': 'flapws', 'name': 'flapws'}],
        {'WORKSPACE_ID': BITBUCKET_WS, 'UPDATE_TAG': 1},
    )


def _bitbucket_projects_listed(neo4j_session):
    return [
        dict(row) for row in neo4j_session.run(
            'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:BitbucketWorkspace)-[:RESOURCE]->(p:BitbucketProject) '
            'RETURN p.key AS key, p.name AS name, p.unique_id AS unique_id ORDER BY key',
            ws=BITBUCKET_WS,
        )
    ]


def test_bitbucket_failed_project_page_keeps_repositories(neo4j_session):
    _load_bitbucket_workspace(neo4j_session)
    both_projects = [({'values': [_bitbucket_project('A'), _bitbucket_project('B')]}, 200)]
    both_repos = [('api', 'A'), ('web', 'B')]
    _sync_bitbucket(neo4j_session, 1, both_projects, both_repos)
    assert _bitbucket_listed(neo4j_session) == ['api', 'web']

    # First page fails.
    _sync_bitbucket(neo4j_session, 2, [({}, 429)], both_repos)
    assert _bitbucket_listed(neo4j_session) == ['api', 'web']

    # A later page fails.
    first_page = ({'values': [_bitbucket_project('A')], 'next': 'page-2'}, 200)
    _sync_bitbucket(neo4j_session, 3, [first_page, ({}, 500)], both_repos)
    assert _bitbucket_listed(neo4j_session) == ['api', 'web']

    # A complete read still removes a project and repository that are really gone.
    _sync_bitbucket(neo4j_session, 4, [({'values': [_bitbucket_project('A')]}, 200)], [('api', 'A')])
    assert _bitbucket_listed(neo4j_session) == ['api']


def test_bitbucket_project_list_failing_from_the_first_run_still_lists_repositories(neo4j_session):
    _load_bitbucket_workspace(neo4j_session)
    _sync_bitbucket(neo4j_session, 1, [({}, 403)], [('api', 'A'), ('web', 'B')])
    assert _bitbucket_listed(neo4j_session) == ['api', 'web']

    # The projects are published under the same ids the project sync gives them.
    expected = bitbucket_projects.transform_projects([_bitbucket_project('A'), _bitbucket_project('B')], 'flapws')
    assert [p['unique_id'] for p in _bitbucket_projects_listed(neo4j_session)] == [p['uniqueId'] for p in expected]


def test_bitbucket_repository_of_an_unlisted_project_is_still_listed(neo4j_session):
    _load_bitbucket_workspace(neo4j_session)
    only_a = [({'values': [_bitbucket_project('A')]}, 200)]
    for update_tag in (1, 2):
        _sync_bitbucket(neo4j_session, update_tag, only_a, [('api', 'A'), ('web', 'B')])
        assert _bitbucket_listed(neo4j_session) == ['api', 'web']

    # What the project sync wrote is kept; only the unlisted project takes its name from the repository.
    assert [p['name'] for p in _bitbucket_projects_listed(neo4j_session)] == ['A', 'B from repo']

    # Once the repository is gone, so is the project only it named.
    _sync_bitbucket(neo4j_session, 3, only_a, [('api', 'A')])
    assert _bitbucket_listed(neo4j_session) == ['api']
    assert [p['key'] for p in _bitbucket_projects_listed(neo4j_session)] == ['A']


def test_bitbucket_repository_project_is_not_created_for_another_customer(neo4j_session):
    _load_bitbucket_workspace(neo4j_session)
    repos = bitbucket_repositories.transform_repos([_bitbucket_repo('api', 'A')], 'flapws')['repos']
    bitbucket_repositories.load_repository_projects(
        neo4j_session, repos, 'flapws', {'WORKSPACE_ID': 'ws-other-customer', 'UPDATE_TAG': 1},
    )
    assert neo4j_session.run('MATCH (p:BitbucketProject) RETURN count(p) AS n').single()['n'] == 0


def test_bitbucket_failed_member_page_keeps_members(neo4j_session):
    _load_bitbucket_workspace(neo4j_session)

    def member(name):
        return {'workspace': {'uuid': '{w-1}'}, 'user': {'uuid': f'{{u-{name}}}', 'display_name': name}}

    def listed_after(update_tag, pages):
        params = {'WORKSPACE_ID': BITBUCKET_WS, 'WORKSPACE_UUID': 'w-1', 'UPDATE_TAG': update_tag}
        with patch.object(bitbucket_members, 'make_requests_url', _fake_api(pages)):
            bitbucket_members.sync(neo4j_session, 'flapws', 'token', params)
        return _names(
            neo4j_session,
            'MATCH (:CloudanixWorkspace{id: $ws})-[:OWNER]->(:BitbucketWorkspace)-[:MEMBER]->(m:BitbucketMember) '
            'RETURN m.name AS name',
            ws=BITBUCKET_WS,
        )

    assert listed_after(1, [({'values': [member('alice'), member('bob')]}, 200)]) == ['alice', 'bob']
    assert listed_after(2, [({}, 429)]) == ['alice', 'bob']
    assert listed_after(3, [({'values': [member('alice')], 'next': 'page-2'}, 200), ({}, 500)]) == ['alice', 'bob']
    assert listed_after(4, [({'values': [member('alice')]}, 200)]) == ['alice']
