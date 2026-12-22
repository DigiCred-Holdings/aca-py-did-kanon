from __future__ import annotations

import logging
from typing import Any, Optional

from acapy_agent.anoncreds.registry import AnonCredsRegistry
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.resolver.did_resolver import DIDResolver
from acapy_agent.version import __version__ as ACAPY_VERSION
from acapy_agent.wallet.did_method import DIDMethods

from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.anoncreds.verifier import install_verifier_hook
from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.config import KanonConfigError, KanonV2Config
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.did.pq_key import PQ_UNAVAILABLE, mldsa_available
from did_kanon.v2_0.did.resolver import KanonDIDResolver
from did_kanon.v2_0.revocation.listener import KanonRevocationListener, install_issuer_hooks
from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

PLUGIN_CONFIG_KEY = "did_kanon"
# The hooks patch ACA-Py internals, so add a minor here and to pyproject.toml and CI only once the tests pass on it.
TESTED_ACAPY = ("1.6", "1.7", "1.8")


def load_config(settings: Any) -> KanonV2Config:
    plugin_config = (settings.get("plugin_config") or {}).get(PLUGIN_CONFIG_KEY) if settings else None
    if plugin_config:
        return KanonV2Config.from_settings(plugin_config)
    return KanonV2Config.from_environment()


def _client_of(profile: Any) -> Optional[tuple[KanonClient, str]]:
    service = profile.inject_or(KanonService)
    return (service.client, service.config.ver001) if service else None


def _listener_of(profile: Any) -> Optional[KanonRevocationListener]:
    service = profile.inject_or(KanonService)
    return service.listener if service and not service.config.read_only else None


def _refuse_shared_key_on_multitenant(settings: Any, config: KanonV2Config) -> None:
    if settings and settings.get("multitenant.enabled") and config.key_backend == "env" and config.operator_key is not None:
        raise KanonConfigError(
            "the env key backend signs every tenant with one operator key, so it cannot run on a multitenant agent. "
            "Use the aws or azure key backend, or drop operator_key for read only mode"
        )


def _refuse_pq_key_without_mldsa(config: KanonV2Config) -> None:
    if config.pq_key and not mldsa_available():
        raise KanonConfigError(f"pq_key is on, but {PQ_UNAVAILABLE}")


def _refuse_untested_acapy() -> None:
    if ".".join(ACAPY_VERSION.split(".")[:2]) not in TESTED_ACAPY:
        raise KanonConfigError(
            f"ACA-Py {ACAPY_VERSION} is not one of the tested versions ({', '.join(TESTED_ACAPY)}), so the did:kanon "
            "presentation checks may not run on it"
        )


async def setup(context: InjectionContext) -> None:
    try:
        _refuse_untested_acapy()
        config = load_config(context.settings)
        _refuse_shared_key_on_multitenant(context.settings, config)
        _refuse_pq_key_without_mldsa(config)
    except KanonConfigError:
        LOGGER.exception("did:kanon v2: invalid configuration, refusing to start")
        raise
    service = KanonService(config)
    context.injector.bind_instance(KanonService, service)

    did_methods = context.inject_or(DIDMethods)
    if did_methods is not None and not did_methods.registered(KANON.method_name):
        did_methods.register(KANON)

    resolver = context.inject_or(DIDResolver)
    if resolver is not None:
        resolver.register_resolver(KanonDIDResolver(service))

    registry = context.inject_or(AnonCredsRegistry)
    if registry is not None:
        registry.register(KanonAnonCredsRegistry(service))
    else:
        LOGGER.warning("did:kanon v2: no AnonCredsRegistry bound, AnonCreds objects will not resolve")

    install_verifier_hook(_client_of)
    install_issuer_hooks(_listener_of)
    if config.ver001 == "warn":
        LOGGER.warning(
            "did:kanon v2: VER-001 and VER-002 are relaxed to warnings, so unauthorized and revoked did:kanon "
            "credentials verify. Use this only in tests"
        )
    if config.insecure_rpc_urls:
        LOGGER.warning("did:kanon v2: plain http RPC allowed for %s, use it only on a private network", config.insecure_rpc_urls)
    LOGGER.info("did:kanon v2 ready: %s", config.redacted())
