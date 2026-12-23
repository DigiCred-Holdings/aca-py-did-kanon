from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.keys.provider import (
    AwsSecretsManagerKeyProvider,
    AzureKeyVaultKeyProvider,
    EnvKeyProvider,
    KanonKeyError,
    KanonKeyExistsError,
    address_of,
    build_key_provider,
    normalize_private_key,
)

KEY = "0x" + "22" * 32
BASE: dict[str, Any] = {
    "chain_id": 31337,
    "rpc_urls": ["http://127.0.0.1:8545"],
    "resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "vdr": "wyedu",
}


async def test_env_provider() -> None:
    p = EnvKeyProvider(KanonV2Config.from_settings({**BASE, "operator_key": KEY}))
    assert p.shared
    assert await p.get_private_key("tenant-a") == KEY
    assert await p.get_address(None) == address_of(KEY)
    with pytest.raises(KanonKeyError):
        await p.create_key("tenant-a")


async def test_env_provider_read_only() -> None:
    p = EnvKeyProvider(KanonV2Config.from_settings(BASE))
    assert await p.get_address(None) is None
    with pytest.raises(KanonKeyError):
        await p.get_private_key(None)


class FakeSecrets:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.tags: dict[str, dict[str, str]] = {}
        self.puts = 0

    def create_secret(self, Name: str, SecretString: str) -> None:
        if Name in self.values:
            err = Exception("exists")
            err.response = {"Error": {"Code": "ResourceExistsException"}}  # type: ignore[attr-defined]
            raise err
        self.values[Name] = SecretString

    def put_secret_value(self, SecretId: str, SecretString: str) -> None:
        self.values[SecretId] = SecretString
        self.puts += 1

    def get_secret_value(self, SecretId: str) -> dict[str, str]:
        return {"SecretString": self.values[SecretId]}

    def describe_secret(self, SecretId: str) -> dict[str, Any]:
        if SecretId not in self.values:
            err = Exception("missing")
            err.response = {"Error": {"Code": "ResourceNotFoundException"}}  # type: ignore[attr-defined]
            raise err
        return {"Tags": [{"Key": k, "Value": v} for k, v in self.tags.get(SecretId, {}).items()]}

    def tag_resource(self, SecretId: str, Tags: list[dict[str, str]]) -> None:
        self.tags.setdefault(SecretId, {}).update({t["Key"]: t["Value"] for t in Tags})


@pytest.mark.parametrize(
    "keys,expected",
    [
        ({}, {}),
        (
            {"KANON_KEY_AWS_ACCESS_KEY_ID": "id", "KANON_KEY_AWS_SECRET_ACCESS_KEY": "secret"},
            {"aws_access_key_id": "id", "aws_secret_access_key": "secret"},
        ),
    ],
)
async def test_aws_client_gets_its_own_credentials(
    monkeypatch: pytest.MonkeyPatch, keys: dict[str, str], expected: dict[str, str]
) -> None:
    calls: list[dict[str, str]] = []

    def client(name: str, **kwargs: str) -> FakeSecrets:
        assert name == "secretsmanager"
        calls.append(kwargs)
        return FakeSecrets()

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=client))
    config = KanonV2Config.from_environment(
        {
            "KANON_CHAIN_ID": "31337",
            "KANON_RPC_URLS": "http://127.0.0.1:8545",
            "KANON_RESOLVER_REGISTRY": BASE["resolver_registry"],
            "KANON_VDR": "wyedu",
            "KANON_KEY_BACKEND": "aws",
            **keys,
        }
    )
    assert "secret" not in repr(config).replace("aws_secret", "")
    await build_key_provider(config).has_key("tenant-a")
    assert calls == [expected]


async def test_aws_provider_per_tenant() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)
    assert not p.shared
    assert not await p.has_key("wallet-1")
    address = await p.create_key("wallet-1")
    assert await p.has_key("wallet-1")
    assert await p.get_address("wallet-1") == address
    assert address_of(await p.get_private_key("wallet-1")) == address
    imported = await p.set_key("wallet-1", KEY[2:], replace=True)
    assert imported == address_of(KEY)
    assert await p.get_private_key("wallet-1") == KEY
    with pytest.raises(KanonKeyError):
        await p.get_private_key("wallet 1")
    with pytest.raises(KanonKeyError):
        await p.get_private_key(None)


def test_normalize_private_key() -> None:
    assert normalize_private_key(KEY[2:]) == KEY
    with pytest.raises(KanonKeyError):
        normalize_private_key("0x1234")


def test_build_key_provider() -> None:
    assert isinstance(build_key_provider(KanonV2Config.from_settings(BASE)), EnvKeyProvider)
    assert isinstance(
        build_key_provider(KanonV2Config.from_settings({**BASE, "key_backend": "aws"})), AwsSecretsManagerKeyProvider
    )
    assert isinstance(
        build_key_provider(KanonV2Config.from_settings({**BASE, "key_backend": "azure", "vault_url": "https://v.example"})),
        AzureKeyVaultKeyProvider,
    )


class ResourceNotFoundError(Exception):
    status_code = 404


class HttpResponseError(Exception):
    def __init__(self, status_code: int) -> None:
        super().__init__(f"status {status_code}")
        self.status_code = status_code


class FakeVault:
    """Key Vault secrets: set_secret adds a version, a missing name raises ResourceNotFoundError."""

    def __init__(self) -> None:
        self.versions: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.fail_next: list[Exception] = []
        self.list_allowed = True

    def _maybe_fail(self) -> None:
        if self.fail_next:
            raise self.fail_next.pop(0)

    def get_secret(self, name: str) -> Any:
        self._maybe_fail()
        if name not in self.versions:
            raise ResourceNotFoundError(name)
        return type("S", (), {"value": self.versions[name][-1][0]})()

    def list_properties_of_secret_versions(self, name: str) -> Any:
        if not self.list_allowed:
            raise HttpResponseError(403)
        self._maybe_fail()
        if name not in self.versions:
            raise ResourceNotFoundError(name)
        return [type("P", (), {"enabled": True, "created_on": i, "tags": t})() for i, (_, t) in enumerate(self.versions[name])]

    def set_secret(self, name: str, value: str, tags: dict[str, str]) -> None:
        self.versions.setdefault(name, []).append((value, tags))


@pytest.mark.parametrize("status", [403, 429, 503])
async def test_f45_azure_has_key_raises_instead_of_reading_an_error_as_no_key(status: int) -> None:
    vault = FakeVault()
    p = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    first = await p.create_key("wallet-1")
    vault.fail_next.append(HttpResponseError(status))
    with pytest.raises(KanonKeyError):
        await p.has_key("wallet-1")
    assert len(vault.versions["kanon-operator-wallet-1"]) == 1
    assert address_of(await p.get_private_key("wallet-1")) == first


async def test_f45_azure_create_key_never_overwrites_and_set_key_still_imports() -> None:
    vault = FakeVault()
    p = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    assert not await p.has_key("wallet-1")
    first = await p.create_key("wallet-1")
    with pytest.raises(KanonKeyError):
        await p.create_key("wallet-1")
    assert len(vault.versions["kanon-operator-wallet-1"]) == 1
    assert await p.set_key("wallet-1", KEY, replace=True) == address_of(KEY) != first
    assert address_of(await p.get_private_key("wallet-1")) == address_of(KEY)


async def test_f45_azure_put_key_without_list_permission_does_not_rotate() -> None:
    from acapy_agent.utils.testing import create_test_profile

    from did_kanon.v2_0 import routes
    from did_kanon.v2_0.service import KanonService
    from tests.v2.unit.test_routes import FakeRequest, body

    vault = FakeVault()
    vault.list_allowed = False
    provider = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    service = KanonService(KanonV2Config.from_settings({**BASE, "key_backend": "azure", "vault_url": "https://v.example"}), provider)
    profile = await create_test_profile(settings={"admin.admin_insecure_mode": True, "wallet.id": "wallet-1"})
    profile.settings["admin.admin_insecure_mode"] = True
    profile.context.injector.bind_instance(KanonService, service)
    from acapy_agent.admin.request_context import AdminRequestContext

    context = AdminRequestContext(profile)
    addresses = [body(await routes.put_key(FakeRequest(context, {})))["address"] for _ in range(3)]
    assert len(set(addresses)) == 1 and len(vault.versions["kanon-operator-wallet-1"]) == 1
    vault.fail_next.append(HttpResponseError(429))
    resp = await routes.put_key(FakeRequest(context, {}))
    assert resp.status == 400 and len(vault.versions["kanon-operator-wallet-1"]) == 1


async def test_f45_aws_has_key_raises_on_access_denied() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)

    def denied(SecretId: str) -> Any:
        err = Exception("denied")
        err.response = {"Error": {"Code": "AccessDeniedException"}}  # type: ignore[attr-defined]
        raise err

    fake.describe_secret = denied  # type: ignore[method-assign]
    with pytest.raises(KanonKeyError):
        await p.has_key("wallet-1")


async def test_aws_set_key_refuses_to_overwrite_without_replace() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)
    first = await p.create_key("wallet-1")
    with pytest.raises(KanonKeyExistsError):
        await p.set_key("wallet-1", KEY)
    assert address_of(await p.get_private_key("wallet-1")) == first
    assert await p.set_key("wallet-2", KEY) == address_of(KEY)


async def test_azure_set_key_refuses_to_overwrite_without_replace() -> None:
    vault = FakeVault()
    p = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    first = await p.create_key("wallet-1")
    with pytest.raises(KanonKeyExistsError):
        await p.set_key("wallet-1", KEY)
    assert len(vault.versions["kanon-operator-wallet-1"]) == 1
    assert address_of(await p.get_private_key("wallet-1")) == first
    assert await p.set_key("wallet-2", KEY) == address_of(KEY)


async def test_aws_set_key_same_key_twice_is_idempotent() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)
    assert await p.set_key("wallet-1", KEY) == address_of(KEY)
    assert await p.set_key("wallet-1", KEY[2:]) == address_of(KEY)
    assert fake.puts == 0 and fake.values["kanon/operator/wallet-1"] == KEY


async def test_aws_set_key_refuses_when_stored_key_cannot_be_read() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)
    await p.set_key("wallet-1", KEY)

    def denied(SecretId: str) -> Any:
        raise Exception("denied")

    fake.get_secret_value = denied  # type: ignore[method-assign]
    with pytest.raises(KanonKeyExistsError):
        await p.set_key("wallet-1", KEY)
    assert fake.puts == 0


async def test_azure_set_key_same_key_twice_is_idempotent() -> None:
    vault = FakeVault()
    p = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    assert await p.set_key("wallet-1", KEY) == address_of(KEY)
    assert await p.set_key("wallet-1", KEY[2:]) == address_of(KEY)
    assert len(vault.versions["kanon-operator-wallet-1"]) == 1


async def test_azure_set_key_does_not_overwrite_when_existence_is_unknown() -> None:
    vault = FakeVault()
    p = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=vault)
    await p.create_key("wallet-1")
    vault.fail_next.append(HttpResponseError(429))
    with pytest.raises(KanonKeyError):
        await p.set_key("wallet-1", KEY)
    assert len(vault.versions["kanon-operator-wallet-1"]) == 1


async def _put_key_context(provider: Any, backend: dict[str, Any]) -> Any:
    from acapy_agent.admin.request_context import AdminRequestContext
    from acapy_agent.utils.testing import create_test_profile

    from did_kanon.v2_0.service import KanonService

    service = KanonService(KanonV2Config.from_settings({**BASE, **backend}), provider)
    profile = await create_test_profile(settings={"admin.admin_insecure_mode": True, "wallet.id": "wallet-1"})
    profile.settings["admin.admin_insecure_mode"] = True
    profile.context.injector.bind_instance(KanonService, service)
    return AdminRequestContext(profile)


@pytest.mark.parametrize("backend", ["aws", "azure"])
async def test_put_key_import_needs_replace_to_overwrite(backend: str) -> None:
    from did_kanon.v2_0 import routes
    from tests.v2.unit.test_routes import FakeRequest, body

    provider: Any
    if backend == "aws":
        provider = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=FakeSecrets())
        context = await _put_key_context(provider, {"key_backend": "aws"})
    else:
        provider = AzureKeyVaultKeyProvider(vault_url="https://v.example", client=FakeVault())
        context = await _put_key_context(provider, {"key_backend": "azure", "vault_url": "https://v.example"})
    first = body(await routes.put_key(FakeRequest(context, {})))["address"]
    assert body(await routes.put_key(FakeRequest(context, {"replace": True})))["address"] == first
    refused = await routes.put_key(FakeRequest(context, {"private_key": KEY}))
    assert refused.status == 409 and body(refused)["error"] == "keyExists"
    assert await provider.get_address("wallet-1") == first
    bad = await routes.put_key(FakeRequest(context, {"private_key": KEY, "replace": "yes"}))
    assert bad.status == 400 and await provider.get_address("wallet-1") == first
    replaced = await routes.put_key(FakeRequest(context, {"private_key": KEY, "replace": True}))
    assert body(replaced)["address"] == address_of(KEY) == await provider.get_address("wallet-1")
    retried = await routes.put_key(FakeRequest(context, {"private_key": KEY}))
    assert retried.status == 200 and body(retried)["address"] == address_of(KEY)


async def test_aws_replace_never_leaves_the_old_address_tag_on_a_new_key() -> None:
    fake = FakeSecrets()
    p = AwsSecretsManagerKeyProvider(prefix="kanon/operator/", client=fake)
    old = await p.create_key("wallet-1")
    healthy_tag = fake.tag_resource

    def tag_denied(SecretId: str, Tags: list[dict[str, str]]) -> None:
        err = Exception("denied")
        err.response = {"Error": {"Code": "AccessDeniedException"}}  # type: ignore[attr-defined]
        raise err

    fake.tag_resource = tag_denied  # type: ignore[method-assign]
    with pytest.raises(KanonKeyError, match="not replaced"):
        await p.set_key("wallet-1", KEY, replace=True)
    assert fake.puts == 0 and await p.get_address("wallet-1") == old
    assert address_of(await p.get_private_key("wallet-1")) == old

    fake.tag_resource = healthy_tag  # type: ignore[method-assign]

    def put_fails(SecretId: str, SecretString: str) -> None:
        raise RuntimeError("throttled")

    fake.put_secret_value = put_fails  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await p.set_key("wallet-1", KEY, replace=True)
    assert await p.get_address("wallet-1") == old

    del fake.put_secret_value
    assert await p.set_key("wallet-1", KEY, replace=True) == address_of(KEY)
    assert await p.get_address("wallet-1") == address_of(KEY) == address_of(await p.get_private_key("wallet-1"))
