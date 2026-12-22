from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from acapy_agent.anoncreds.models.schema import AnonCredsSchema
from acapy_agent.anoncreds.base import AnonCredsRegistrationError
from acapy_agent.anoncreds.registry import AnonCredsRegistry
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.resolver.did_resolver import DIDResolver
from acapy_agent.wallet.did_method import DIDMethods

import did_kanon
from did_kanon import definition
from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.client import KanonSigner
from did_kanon.v2_0.config import KanonConfigError
from did_kanon.v2_0.did.resolver import KanonDIDResolver, KanonResolverError
from did_kanon.v2_0.service import KanonService
from tests.v2.pq import MLDSA_MODULE, requires_mldsa

SETTINGS: dict[str, Any] = {
    "chain_id": 31337,
    "rpc_urls": ["http://127.0.0.1:1"],
    "resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "vdr": "wyedu",
    "org_id": "17c4485e-033f-42db-8a1d-2c8934f1b07d",
    "operator_key": "0x" + "33" * 32,
}
ORG_DID = "did:kanon:wyedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
OTHER_DID = "did:kanon:wyedu:org:62c1c4a9-b4d8-4060-a878-181bbc9382d2"

LOAD_LIKE_ACAPY = """
import asyncio, json, sys
sys.modules[sys.argv[1]] = None
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.plugin_registry import PluginRegistry
from aiohttp import web

registry = PluginRegistry()
assert registry.register_plugin("did_kanon")
asyncio.run(registry.init_context(InjectionContext(settings={"plugin_config": {"did_kanon": json.loads(sys.argv[2])}})))
app = web.Application()
asyncio.run(registry.register_admin_routes(app))
assert "/did-kanon/v2/did/key-pq" in {r.resource.canonical for r in app.router.routes() if r.resource}
"""


def test_definition_registers_v2_only() -> None:
    assert [v["path"] for v in definition.versions] == ["v2_0"]


async def test_setup_binds_v2_handlers() -> None:
    context = InjectionContext(settings={"plugin_config": {"did_kanon": SETTINGS}})
    resolver = DIDResolver()
    registry = AnonCredsRegistry()
    methods = DIDMethods()
    context.injector.bind_instance(DIDResolver, resolver)
    context.injector.bind_instance(AnonCredsRegistry, registry)
    context.injector.bind_instance(DIDMethods, methods)
    await did_kanon.setup(context)
    assert context.inject(KanonService).config.vdr == "wyedu"
    assert any(isinstance(r, KanonDIDResolver) for r in resolver.resolvers)
    assert any(isinstance(r, KanonAnonCredsRegistry) for r in registry.resolvers)
    assert any(isinstance(r, KanonAnonCredsRegistry) for r in registry.registrars)
    assert methods.registered("kanon")


async def test_setup_fails_closed_on_bad_config() -> None:
    context = InjectionContext(settings={"plugin_config": {"did_kanon": {**SETTINGS, "address_book": "0x1"}}})
    with pytest.raises(KanonConfigError):
        await did_kanon.setup(context)


@pytest.mark.parametrize("version", ["1.5.1", "1.9.0", "1.10.0rc0", "2.0.0"])
async def test_setup_refuses_an_untested_acapy(monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    monkeypatch.setattr("did_kanon.v2_0.ACAPY_VERSION", version)
    context = InjectionContext(settings={"plugin_config": {"did_kanon": SETTINGS}})
    with pytest.raises(KanonConfigError, match=f"ACA-Py {version} is not one of the tested versions"):
        await did_kanon.setup(context)
    assert context.inject_or(KanonService) is None


async def test_setup_refuses_shared_operator_key_on_multitenant_agent() -> None:
    context = InjectionContext(settings={"multitenant.enabled": True, "plugin_config": {"did_kanon": SETTINGS}})
    with pytest.raises(KanonConfigError, match="multitenant"):
        await did_kanon.setup(context)
    assert context.inject_or(KanonService) is None


@pytest.mark.parametrize("multitenant", [True, False])
async def test_setup_from_environment_refuses_shared_key_only_on_multitenant(
    monkeypatch: pytest.MonkeyPatch, multitenant: bool
) -> None:
    env = {
        "KANON_CHAIN_ID": str(SETTINGS["chain_id"]),
        "KANON_RPC_URLS": SETTINGS["rpc_urls"][0],
        "KANON_RESOLVER_REGISTRY": SETTINGS["resolver_registry"],
        "KANON_VDR": SETTINGS["vdr"],
        "KANON_ORG_ID": SETTINGS["org_id"],
        "KANON_OPERATOR_KEY": SETTINGS["operator_key"],
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    context = InjectionContext(settings={"multitenant.enabled": multitenant})
    if multitenant:
        with pytest.raises(KanonConfigError, match="multitenant"):
            await did_kanon.setup(context)
        assert context.inject_or(KanonService) is None
    else:
        await did_kanon.setup(context)
        assert context.inject(KanonService).config.operator_key is not None


def test_acapy_loads_the_plugin_and_its_routes_without_mldsa() -> None:
    run = subprocess.run(
        [sys.executable, "-c", LOAD_LIKE_ACAPY, MLDSA_MODULE, json.dumps(SETTINGS)],
        cwd=Path(__file__).parents[3],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert run.returncode == 0, run.stderr


@pytest.mark.usefixtures("no_mldsa")
async def test_setup_without_mldsa_loads_with_pq_key_off_and_refuses_it_on() -> None:
    context = InjectionContext(settings={"plugin_config": {"did_kanon": SETTINGS}})
    await did_kanon.setup(context)
    assert context.inject(KanonService).config.pq_key is False
    context = InjectionContext(settings={"plugin_config": {"did_kanon": {**SETTINGS, "pq_key": True}}})
    with pytest.raises(KanonConfigError, match="pq_key is on.*did_kanon\\[pq\\]"):
        await did_kanon.setup(context)
    assert context.inject_or(KanonService) is None


@requires_mldsa
async def test_setup_with_mldsa_turns_pq_key_on() -> None:
    context = InjectionContext(settings={"plugin_config": {"did_kanon": {**SETTINGS, "pq_key": True}}})
    await did_kanon.setup(context)
    assert context.inject(KanonService).config.pq_key is True


@pytest.mark.parametrize(
    "overrides",
    [{"operator_key": None}, {"operator_key": None, "key_backend": "aws"}],
)
async def test_setup_allows_multitenant_without_a_shared_key(overrides: dict[str, Any]) -> None:
    context = InjectionContext(settings={"multitenant.enabled": True, "plugin_config": {"did_kanon": {**SETTINGS, **overrides}}})
    await did_kanon.setup(context)
    assert context.inject(KanonService).config.operator_key is None


async def test_resolver_maps_invalid_did() -> None:
    from did_kanon.v2_0.config import KanonV2Config

    resolver = KanonDIDResolver(KanonService(KanonV2Config.from_settings(SETTINGS)))
    with pytest.raises(KanonResolverError) as info:
        await resolver.resolve(None, "did:kanon:org:0x" + "ab" * 32)  # type: ignore[arg-type]
    assert info.value.code == "invalidDid"


async def test_resolver_reports_rpc_failure_as_internal_error() -> None:
    from did_kanon.v2_0.config import KanonV2Config

    resolver = KanonDIDResolver(KanonService(KanonV2Config.from_settings(SETTINGS)))
    with pytest.raises(KanonResolverError) as info:
        await resolver.resolve(None, ORG_DID)  # type: ignore[arg-type]
    assert info.value.code == "internalError"


class StubService:
    async def signer(self, profile: Any) -> KanonSigner:
        from eth_account import Account

        return KanonSigner(account=Account.from_key(SETTINGS["operator_key"]), vdr="wyedu", org_uuid=SETTINGS["org_id"])


async def test_register_schema_rejects_other_issuer() -> None:
    registry = KanonAnonCredsRegistry(StubService())  # type: ignore[arg-type]
    schema = AnonCredsSchema(issuer_id=OTHER_DID, attr_names=["a"], name="n", version="1.0")
    with pytest.raises(AnonCredsRegistrationError, match="issuerId"):
        await registry.register_schema(None, schema)  # type: ignore[arg-type]


async def test_register_schema_rejects_governed() -> None:
    registry = KanonAnonCredsRegistry(StubService())  # type: ignore[arg-type]
    schema = AnonCredsSchema(issuer_id=ORG_DID, attr_names=["a"], name="n", version="1.0")
    with pytest.raises(AnonCredsRegistrationError, match="governance"):
        await registry.register_schema(None, schema, {"governed": True})  # type: ignore[arg-type]


async def test_registry_supports_only_kanon() -> None:
    registry = KanonAnonCredsRegistry(StubService())  # type: ignore[arg-type]
    assert await registry.supports(ORG_DID)
    assert not await registry.supports("did:indy:sovrin:abc")
    assert not await registry.supports("WgWxqztrNooG92RXvxSTWv:2:schema:1.0")


async def test_f77_warn_mode_startup_log_says_revocation_is_not_enforced(caplog: pytest.LogCaptureFixture) -> None:
    context = InjectionContext(settings={"plugin_config": {"did_kanon": {**SETTINGS, "ver001": "warn"}}})
    with caplog.at_level("WARNING", logger="did_kanon.v2_0"):
        await did_kanon.setup(context)
    assert any("VER-001 and VER-002" in r.getMessage() and "revoked" in r.getMessage() for r in caplog.records)


async def test_f44_startup_event_resumes_the_root_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    from acapy_agent.core.event_bus import EventBus
    from acapy_agent.core.util import STARTUP_EVENT_TOPIC
    from acapy_agent.utils.testing import create_test_profile

    from did_kanon.v2_0 import routes
    from did_kanon.v2_0.config import KanonV2Config

    service = KanonService(KanonV2Config.from_settings(SETTINGS))
    resumed: list[str] = []

    async def resume(profile: Any) -> dict[str, int]:
        resumed.append(profile.name)
        return {}

    monkeypatch.setattr(service.listener, "resume", resume)
    profile = await create_test_profile()
    bus = EventBus()
    profile.context.injector.bind_instance(EventBus, bus)
    profile.context.injector.bind_instance(KanonService, service)
    routes.register_events(bus)
    await profile.notify(STARTUP_EVENT_TOPIC, {})
    for _ in range(5):
        if resumed:
            break
        await asyncio.sleep(0)
    assert resumed == [profile.name]
