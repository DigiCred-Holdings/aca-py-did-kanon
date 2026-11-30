from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator, Optional

import pytest
from acapy_agent.askar.profile_anon import AskarAnonCredsProfile
from eth_account.signers.local import LocalAccount

from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.errors import KanonNotFound
from did_kanon.v2_0.service import KanonService
from tests.v2.integration.harness import APPROVED, Harness, new_profile

HARNESS = Harness.from_env()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if HARNESS is not None:
        return
    skip = pytest.mark.skip(reason="set KANON_V2_RPC and KANON_V2_DEPLOYMENT to run the chain tests")
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(skip)


@dataclass
class Org:
    uuid: str
    did: str
    admin: LocalAccount
    service: KanonService
    profile: AskarAnonCredsProfile


@pytest.fixture(scope="session")
def harness() -> Harness:
    assert HARNESS is not None
    return HARNESS


async def new_org(h: Harness, name: str, org_uuid: Optional[str] = None) -> Org:
    admin = h.new_account()
    org_uuid = h.register_org(admin, name, org_uuid=org_uuid)
    return Org(org_uuid, h.did(org_uuid), admin, h.service(org_uuid, admin), await new_profile())


async def approved_did(h: Harness, org: Org) -> None:
    """Registers the org DID (PENDING) and approves it through VDR governance, once."""
    try:
        state = (await org.service.client.resolve_did(org.did)).metadata["kanon"]["didStatus"]
    except KanonNotFound:
        created = await KanonOrgDidRegistrar(org.service).register(org.profile)
        assert created.did_status == "PENDING"
        state = created.did_status
    if state != "APPROVED":
        h.set_did_status(org.uuid, APPROVED)


@pytest.fixture(scope="session")
async def org_a(harness: Harness) -> AsyncIterator[Org]:
    org = await new_org(harness, "Issuer A")
    yield org
    await org.service.close()


@pytest.fixture(scope="session")
async def org_b(harness: Harness) -> AsyncIterator[Org]:
    org = await new_org(harness, "Issuer B")
    yield org
    await org.service.close()


@pytest.fixture(scope="session")
async def reader(harness: Harness) -> AsyncIterator[KanonService]:
    service = harness.service(None, None)
    yield service
    await service.close()
