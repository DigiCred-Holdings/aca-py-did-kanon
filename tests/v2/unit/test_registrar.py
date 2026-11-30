from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

import pytest
from acapy_agent.core.profile import Profile
from acapy_agent.utils.testing import create_test_profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_method import DIDMethods
from acapy_agent.wallet.key_type import ED25519, KeyTypes

from did_kanon.v2_0.client import Resolved
from did_kanon.v2_0.contracts.chain import TxResult
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar, initial_document
from did_kanon.v2_0.errors import KanonContractError, KanonNotFound

VDR = "wyedu"
ORG = "17c4485e-033f-42db-8a1d-2c8934f1b07d"
DID = f"did:kanon:{VDR}:org:{ORG}"


@dataclass
class _Signer:
    vdr: str = VDR
    org_uuid: str = ORG

    @property
    def org_did(self) -> str:
        return DID


class _Client:
    def __init__(self) -> None:
        self.document: Optional[dict[str, Any]] = None
        self.writes: list[str] = []

    def put(self, verkey: str) -> None:
        self.document = {"id": DID, **initial_document(verkey, None)}

    async def resolve_did(self, did: str) -> Resolved:
        if self.document is None and not self.writes:
            raise KanonNotFound(f"DID not found: {did}")
        return Resolved(self.document or {"id": DID}, {"kanon": {"didStatus": "PENDING"}})

    async def register_did(self, signer: Any, document: Any) -> TxResult:
        if self.document is not None:
            raise KanonContractError(None, "DidExists")
        self.writes.append(DID)
        return TxResult("0xabc", 7, 1)


class _Service:
    def __init__(self) -> None:
        self.client = _Client()

    async def signer(self, profile: Profile) -> _Signer:
        return _Signer()


async def _profile() -> Profile:
    profile = await create_test_profile()
    methods = DIDMethods()
    methods.register(KANON)
    profile.context.injector.bind_instance(DIDMethods, methods)
    profile.context.injector.bind_instance(KeyTypes, KeyTypes())
    return profile


@pytest.fixture
async def profile() -> Profile:
    return await _profile()


async def _new_key(profile: Profile) -> str:
    async with profile.session() as session:
        return (await session.inject(BaseWallet).create_key(ED25519)).verkey


async def _local_did(profile: Profile) -> Any:
    async with profile.session() as session:
        return await session.inject(BaseWallet).get_local_did(DID)


async def test_register_writes_and_stores_a_new_did(profile: Profile) -> None:
    service = _Service()
    result = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert service.client.writes == [DID]
    assert result.tx_hash == "0xabc"
    assert (await _local_did(profile)).verkey == result.verkey


async def test_register_adopts_an_on_chain_did_whose_key_the_wallet_holds(profile: Profile) -> None:
    service = _Service()
    verkey = await _new_key(profile)
    service.client.put(verkey)
    result = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert service.client.writes == []
    assert (result.did, result.verkey, result.did_status, result.tx_hash) == (DID, verkey, "PENDING", None)
    stored = await _local_did(profile)
    assert stored.verkey == verkey and stored.metadata["org_id"] == ORG


async def test_register_returns_a_did_already_stored_and_on_chain(profile: Profile) -> None:
    service = _Service()
    first = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert first.verkey is not None
    service.client.put(first.verkey)
    again = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert service.client.writes == [DID] and again.verkey == first.verkey and again.tx_hash is None


async def test_register_does_not_adopt_a_did_with_a_foreign_key(profile: Profile) -> None:
    service = _Service()
    other = await _profile()
    service.client.put(await _new_key(other))
    with pytest.raises(KanonContractError):
        await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
