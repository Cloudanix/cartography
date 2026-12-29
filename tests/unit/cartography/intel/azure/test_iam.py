import asyncio
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from azure.core.exceptions import HttpResponseError
from azure.core.exceptions import ServiceRequestError

from cartography.intel.azure import iam
from cartography.intel.azure.util import console_link


def test_azure_role_managed_type():
    # Every role definition has the same resource type, custom roles too. Only role_type tells them apart.
    resource_type = "Microsoft.Authorization/roleDefinitions"
    assert iam._azure_role_managed_type({"type": resource_type, "role_type": "BuiltInRole"}) == "predefined"
    assert iam._azure_role_managed_type({"type": resource_type, "role_type": "CustomRole"}) == "custom"
    assert iam._azure_role_managed_type({"type": resource_type}) == "custom"
    assert iam._azure_role_managed_type({}) == "custom"


def test_azure_service_principal_managed_type():
    # Service principals owned by Microsoft's first-party tenant are provider-managed.
    assert iam._azure_service_principal_managed_type(iam.AZURE_MICROSOFT_TENANT_ID) == "predefined"
    assert iam._azure_service_principal_managed_type(iam.AZURE_MICROSOFT_TENANT_ID.upper()) == "predefined"
    # Customer-owned service principals belong to the customer's own tenant.
    assert iam._azure_service_principal_managed_type("00000000-1111-2222-3333-444444444444") == "custom"
    assert iam._azure_service_principal_managed_type(None) == "custom"


CUSTOMER_TENANT = "00000000-1111-2222-3333-444444444444"
FOREIGN_TENANT = "99999999-8888-7777-6666-555555555555"


def test_azure_external_access_type_service_principals():
    # Same-tenant SP is internal.
    assert iam.azure_external_access_type(CUSTOMER_TENANT, None, CUSTOMER_TENANT) is None
    # Microsoft first-party tenant is a provider service -> CrossAccount.
    assert iam.azure_external_access_type(iam.AZURE_MICROSOFT_TENANT_ID, None, CUSTOMER_TENANT) == "CrossAccount"
    # Any other foreign tenant -> ThirdParty (case-insensitive).
    assert iam.azure_external_access_type(FOREIGN_TENANT.upper(), None, CUSTOMER_TENANT) == "ThirdParty"


def test_azure_external_access_type_guest_users():
    # Guest user with no home-tenant signal is still external.
    assert iam.azure_external_access_type(None, "Guest", CUSTOMER_TENANT) == "ThirdParty"
    # Member user in-tenant is internal.
    assert iam.azure_external_access_type(None, "Member", CUSTOMER_TENANT) is None
    assert iam.azure_external_access_type("", "", CUSTOMER_TENANT) is None


def test_is_graph_auth_expired_error_detects_invalid_authentication_token():
    err = Exception(
        "APIError Code: 401 error: MainError(code='InvalidAuthenticationToken', "
        "message='Access token validation failed, the token is expired.')",
    )
    assert iam._is_graph_auth_expired_error(err) is True


def test_is_graph_auth_expired_error_ignores_throttle_and_other_failures():
    assert iam._is_graph_auth_expired_error(Exception("429 Too Many Requests")) is False
    assert iam._is_graph_auth_expired_error(Exception("Connection reset")) is False


def test_get_group_members_raises_on_expired_graph_token():
    client = MagicMock()
    members = MagicMock()
    members.get = AsyncMock(
        side_effect=Exception(
            "APIError Code: 401 code='InvalidAuthenticationToken' "
            "message='Access token validation failed, the token is expired.'",
        ),
    )
    client.groups.by_group_id.return_value.members = members

    with pytest.raises(iam.GraphAuthenticationExpiredError):
        asyncio.run(iam.get_group_members(MagicMock(), "tenants/t/Groups/g1", client=client))


def test_gather_group_members_fail_fast_skips_remaining_groups_after_auth_expiry():
    call_count = {"n": 0}

    async def fake_get_group_members(credentials, group_id, client=None):
        call_count["n"] += 1
        # First in-flight call expires; later callers should observe the circuit and skip.
        if group_id == "g-expire":
            await asyncio.sleep(0.01)
            raise iam.GraphAuthenticationExpiredError("expired")
        await asyncio.sleep(0.05)
        return [{"id": "u1", "group_id": group_id}]

    async def _run():
        with patch.object(iam, "get_group_members", side_effect=fake_get_group_members):
            results, expired = await iam._gather_group_members_fail_fast(
                MagicMock(),
                ["g-expire"] + [f"g-{i}" for i in range(20)],
                MagicMock(),
                "tenant-1",
            )
        return results, expired

    results, expired = asyncio.run(_run())
    assert expired is True
    assert any(isinstance(r, iam.GraphAuthenticationExpiredError) for r in results)
    # Circuit breaker must prevent calling Graph for every remaining group.
    assert call_count["n"] < 21


def test_get_tenant_service_accounts_list_stringifies_graph_uuid_fields():
    # https://cloudanix.sentry.io/issues/7784616181/
    # msgraph-sdk types appOwnerOrganizationId / tokenEncryptionKeyId as uuid.UUID; they must
    # leave as strings so managed_type can compare them and neo4j can store them.
    # conftest stubs msgraph, so stand in for the SDK model (plain attributes, no as_dict).
    from neo4j._codec.hydration.v1 import HydrationHandler
    from neo4j._codec.packstream.v1 import Packer

    first_party = SimpleNamespace(
        id="sp-1",
        app_owner_organization_id=uuid.UUID(iam.AZURE_MICROSOFT_TENANT_ID),
        token_encryption_key_id=uuid.UUID(FOREIGN_TENANT),
    )
    customer_owned = SimpleNamespace(id="sp-2", app_owner_organization_id=uuid.UUID(CUSTOMER_TENANT))
    unowned = SimpleNamespace(id="sp-3", app_owner_organization_id=None, token_encryption_key_id=None)
    client = MagicMock()
    client.service_principals.get = AsyncMock(
        return_value=MagicMock(value=[first_party, customer_owned, unowned], odata_next_link=None),
    )

    with patch.object(console_link.azure_console_link, "get_console_link", return_value="link"):
        sps = asyncio.run(iam.get_tenant_service_accounts_list(client, CUSTOMER_TENANT))

    assert [sp["managed_type"] for sp in sps] == ["predefined", "custom", "custom"]
    assert sps[0]["app_owner_organization_id"] == iam.AZURE_MICROSOFT_TENANT_ID
    assert sps[0]["token_encryption_key_id"] == FOREIGN_TENANT
    assert sps[2]["app_owner_organization_id"] is None
    # Same packer the neo4j driver uses for query parameters; raises on uuid.UUID.
    Packer(MagicMock()).pack(sps, dehydration_hooks=HydrationHandler().new_hydration_scope().dehydration_hooks)


def test_load_roles_tx_retains_principal_type_and_emits_external_merge():
    tx = MagicMock()
    role_assignments = [
        {
            "role_definition_id": "role-1",
            "principal_id": "oid-1",
            "principal_type": "ServicePrincipal",
        },
    ]

    iam._load_roles_tx(tx, CUSTOMER_TENANT, [], role_assignments, 123, "sub-1")

    run_calls = [c for c in tx.run.call_args_list if c.kwargs.get("role_assignments") is not None]
    # The attach_role + attach_external_principals passes carry principal_type now.
    prepared = run_calls[0].kwargs["role_assignments"][0]
    assert prepared["principal_type"] == "ServicePrincipal"
    assert prepared["role_id"] == "role-1"
    # An external-principal MERGE pass runs with the customer + Microsoft tenant ids.
    external_calls = [c for c in tx.run.call_args_list if "AzureExternalPrincipal" in c.args[0]]
    assert len(external_calls) == 1
    assert external_calls[0].kwargs["tenant_id"] == CUSTOMER_TENANT.lower()
    assert external_calls[0].kwargs["ms_tenant_id"] == iam.AZURE_MICROSOFT_TENANT_ID


def _role_definition(role_name, actions, data_actions, not_data_actions, role_type="BuiltInRole"):
    from azure.mgmt.authorization.v2018_01_01_preview.models import RoleDefinition

    return RoleDefinition.deserialize({
        "id": f"/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/{role_name}",
        "name": role_name,
        "type": "Microsoft.Authorization/roleDefinitions",
        "properties": {
            "roleName": role_name,
            "type": role_type,
            "permissions": [{
                "actions": actions,
                "notActions": [],
                "dataActions": data_actions,
                "notDataActions": not_data_actions,
            }],
        },
    })


def _roles_by_name(*role_definitions):
    client = MagicMock()
    client.role_definitions.list.return_value = list(role_definitions)
    return {role["role_name"]: role for role in iam.get_roles_list("sub-1", client, {})}


def test_get_roles_list_tells_custom_roles_from_built_in_ones():
    roles = _roles_by_name(
        _role_definition("Owner", ["*"], [], []),
        _role_definition("Everything But Delete", ["*"], [], [], role_type="CustomRole"),
    )

    assert {name: (role["managed_type"], role["role_owner_type"]) for name, role in roles.items()} == {
        "Owner": ("predefined", "predefined"),
        "Everything But Delete": ("custom", "custom"),
    }


def test_get_roles_list_keeps_data_actions_out_of_the_flat_permissions():
    # Key Vault Secrets Officer's secret access is a DataAction. It is stored on its own property; the flat
    # permissions list stays control-plane only, as its readers expect.
    roles = _roles_by_name(
        _role_definition(
            "Key Vault Secrets Officer",
            ["Microsoft.Authorization/*/read"],
            ["Microsoft.KeyVault/vaults/secrets/*"],
            [],
        ),
    )

    role = roles["Key Vault Secrets Officer"]
    assert role["permissions"] == ["Microsoft.Authorization/*/read"]
    assert role["data_actions"] == ["Microsoft.KeyVault/vaults/secrets/*"]
    assert role["not_data_actions"] == []


def test_get_roles_list_data_only_role_has_no_flat_permissions():
    # Blob read alone must not reach the flat list, where a Microsoft.Storage prefix match reads as role assumption.
    roles = _roles_by_name(
        _role_definition(
            "Blob Reader",
            [],
            ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
            [],
        ),
        _role_definition("Storage Contributor", ["Microsoft.Storage/*"], [], []),
    )

    assert roles["Blob Reader"]["permissions"] == []
    assert roles["Blob Reader"]["data_actions"] == [
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
    ]
    assert roles["Storage Contributor"]["permissions"] == ["Microsoft.Storage/*"]
    assert roles["Storage Contributor"]["data_actions"] == []


def test_get_roles_list_keeps_not_data_actions_beside_the_data_actions():
    # A custom role granting vault data except secret reads: the exclusion travels with the grant.
    roles = _roles_by_name(
        _role_definition(
            "Vault Data Except Secret Reads",
            ["Microsoft.KeyVault/vaults/read"],
            ["Microsoft.KeyVault/vaults/*"],
            ["Microsoft.KeyVault/vaults/secrets/getSecret/action"],
            role_type="CustomRole",
        ),
    )

    role = roles["Vault Data Except Secret Reads"]
    assert role["permissions"] == ["Microsoft.KeyVault/vaults/read"]
    assert role["data_actions"] == ["Microsoft.KeyVault/vaults/*"]
    assert role["not_data_actions"] == ["Microsoft.KeyVault/vaults/secrets/getSecret/action"]


def test_load_roles_tx_writes_data_actions_on_their_own_properties():
    tx = MagicMock()

    iam._load_roles_tx(tx, "tenant-1", [], [], 123, "sub-1")

    ingest_role = tx.run.call_args_list[0].args[0]
    assert "i.permissions = role.permissions," in ingest_role
    assert "i.data_actions = role.data_actions," in ingest_role
    assert "i.not_data_actions = role.not_data_actions," in ingest_role


def test_role_definitions_client_uses_an_api_version_with_data_actions():
    client = iam.get_role_definitions_client(MagicMock(), "sub-1")

    assert client._get_api_version("role_definitions") == iam.ROLE_DEFINITIONS_API_VERSION
    permission_model = client.models(iam.ROLE_DEFINITIONS_API_VERSION).Permission
    assert "data_actions" in permission_model._attribute_map


def _http_error(status_code):
    return HttpResponseError(response=MagicMock(status_code=status_code, reason="error"))


def _paged(items, error=None):
    """A lazy Azure pager: yields the items, then fails on the next page when an error is given."""
    yield from items
    if error:
        raise error


def _sync_roles(monkeypatch, role_definitions, role_assignments):
    """Run sync_roles against fake Azure clients. Returns the mock holding the ordered Neo4j steps."""
    definitions_client, assignments_client, steps = MagicMock(), MagicMock(), MagicMock()
    definitions_client.role_definitions.list.return_value = role_definitions
    assignments_client.role_assignments.list.return_value = role_assignments
    monkeypatch.setattr(iam, "get_role_definitions_client", lambda *_: definitions_client)
    monkeypatch.setattr(iam, "get_authorization_client", lambda *_: assignments_client)
    monkeypatch.setattr(iam, "load_roles", steps.load_roles)
    monkeypatch.setattr(iam, "run_cleanup_job", steps.run_cleanup_job)
    credentials = SimpleNamespace(arm_credentials=MagicMock(), subscription_id="sub-1")

    def run():
        iam.sync_roles(MagicMock(), credentials, CUSTOMER_TENANT, 123, {"UPDATE_TAG": 123})

    return run, steps


# 403: a refused read is not proof that the roles are gone. ServiceRequestError is not an HttpResponseError.
@pytest.mark.parametrize("error", [_http_error(403), _http_error(429), _http_error(503), ServiceRequestError("reset")])
@pytest.mark.parametrize("failing", ["role_definitions", "role_assignments"])
def test_sync_roles_failed_fetch_neither_loads_nor_cleans_up(monkeypatch, failing, error):
    # The first page succeeds and the second fails: a partial list must not reach the cleanup either.
    role = _role_definition("Reader", ["*/read"], [], [])
    assignment = MagicMock()
    assignment.as_dict.return_value = {"principal_id": "p-1", "role_definition_id": "role-1"}
    run, steps = _sync_roles(
        monkeypatch,
        _paged([role], error if failing == "role_definitions" else None),
        _paged([assignment], error if failing == "role_assignments" else None),
    )

    with pytest.raises(type(error)):
        run()

    assert steps.mock_calls == []


@pytest.mark.parametrize("role_names", [[], ["Reader"]])
def test_sync_roles_successful_fetch_loads_then_cleans_up(monkeypatch, role_names):
    # An empty answer from a successful call is real: the cleanup still removes outdated roles.
    roles = [_role_definition(name, ["*/read"], [], []) for name in role_names]
    run, steps = _sync_roles(monkeypatch, _paged(roles), _paged([]))

    run()

    load, cleanup = steps.mock_calls
    assert load[0] == "load_roles"
    assert [role["role_name"] for role in load[1][2]] == role_names
    assert cleanup[0] == "run_cleanup_job"
    assert cleanup[1][0] == "azure_import_tenant_roles_cleanup.json"


def test_async_sync_logs_a_failed_role_fetch_and_skips_used_state(monkeypatch, caplog):
    set_used_state = MagicMock()
    monkeypatch.setattr(iam, "sync_roles", MagicMock(side_effect=_http_error(403)))
    monkeypatch.setattr(iam, "set_used_state", set_used_state)
    credentials = SimpleNamespace(subscription_id="sub-1")
    params = {"DEFAULT_SUBSCRIPTION": "another-subscription"}

    asyncio.run(iam.async_sync(MagicMock(), credentials, CUSTOMER_TENANT, 123, params))

    set_used_state.assert_not_called()
    assert "exception from IAM" in caplog.text
