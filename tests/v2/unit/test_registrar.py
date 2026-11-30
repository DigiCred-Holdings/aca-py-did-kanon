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
from did_kanon.v2_0.did.registrar import NEXT_VERKEY, KanonOrgDidRegistrar, _ed25519_verkeys, initial_document
from did_kanon.v2_0.converters import build_did_document
from did_kanon.v2_0.errors import KanonContractError, KanonNotFound, KanonTxUnconfirmed, KanonWriteRejected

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
        self.updates: list[Any] = []
        self.fail_update: Optional[Exception] = None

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

    async def update_did(self, signer: Any, struct: Any) -> TxResult:
        if self.fail_update is not None:
            err, self.fail_update = self.fail_update, None
            if not isinstance(err, KanonTxUnconfirmed):
                raise err
            self.document = _from_struct(struct)
            raise err
        self.updates.append(struct)
        self.document = _from_struct(struct)
        return TxResult("0xdef", 8, 2)


def _from_struct(struct: Any) -> dict[str, Any]:
    vms, auth, assertion, agreement, invocation, delegation, services = struct
    return build_did_document(
        DID,
        {
            "verificationMethods": [{"id": i, "vmType": t, "publicKey": k} for i, t, k in vms],
            "authentication": auth,
            "assertionMethod": assertion,
            "keyAgreement": agreement,
            "capabilityInvocation": invocation,
            "capabilityDelegation": delegation,
            "services": [{"id": i, "serviceType": t, "endpoint": e} for i, t, e in services],
        },
    )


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


async def _registered(profile: Profile) -> tuple[_Service, str]:
    service = _Service()
    result = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert result.verkey is not None
    service.client.put(result.verkey)
    return service, result.verkey


async def _kid_key(profile: Profile) -> str:
    async with profile.session() as session:
        return str((await session.inject(BaseWallet).get_key_by_kid(f"{DID}#key-1")).verkey)


async def test_rotate_key_moves_the_chain_key_the_wallet_did_and_the_kid(profile: Profile) -> None:
    service, old = await _registered(profile)
    result = await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    new = result.verkey
    assert new is not None and new != old and result.tx_hash == "0xdef"
    assert service.client.document is not None and _ed25519_verkeys(service.client.document) == [new]
    local = await _local_did(profile)
    assert local.verkey == new and NEXT_VERKEY not in local.metadata
    assert await _kid_key(profile) == new
    async with profile.session() as session:
        wallet = session.inject(BaseWallet)
        signature = await wallet.sign_message(b"rotated", local.verkey)
        assert await wallet.verify_message(b"rotated", signature, _ed25519_verkeys(service.client.document)[0], ED25519)


async def test_rotate_key_after_a_lost_receipt_finishes_without_a_second_write(profile: Profile) -> None:
    service, old = await _registered(profile)
    service.client.fail_update = KanonTxUnconfirmed("not mined in time", "0x" + "ee" * 32)
    with pytest.raises(KanonTxUnconfirmed):
        await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    local = await _local_did(profile)
    pending = local.metadata[NEXT_VERKEY]
    assert local.verkey == old and service.client.document is not None
    assert _ed25519_verkeys(service.client.document) == [pending]

    result = await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    assert (result.verkey, result.tx_hash) == (pending, None) and service.client.updates == []
    assert (await _local_did(profile)).verkey == pending and await _kid_key(profile) == pending


async def test_rotate_key_after_a_refused_write_reuses_the_new_key(profile: Profile) -> None:
    service, old = await _registered(profile)
    service.client.fail_update = KanonContractError(None, "DidNotActive")
    with pytest.raises(KanonContractError):
        await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    pending = (await _local_did(profile)).metadata[NEXT_VERKEY]
    assert (await _local_did(profile)).verkey == old and await _kid_key(profile) == old
    result = await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    assert result.verkey == pending and len(service.client.updates) == 1


async def test_register_after_an_interrupted_rotation_adopts_the_new_key(profile: Profile) -> None:
    service, _old = await _registered(profile)
    service.client.fail_update = KanonTxUnconfirmed("not mined in time", "0x" + "ee" * 32)
    with pytest.raises(KanonTxUnconfirmed):
        await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    pending = (await _local_did(profile)).metadata[NEXT_VERKEY]
    result = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    assert result.verkey == pending and (await _local_did(profile)).verkey == pending


async def test_rotate_key_refuses_a_chain_key_the_wallet_does_not_hold(profile: Profile) -> None:
    service, _old = await _registered(profile)
    service.client.put(await _new_key(await _profile()))
    with pytest.raises(KanonWriteRejected, match="cannot be rotated here"):
        await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    assert service.client.updates == []


async def test_put_did_cannot_swap_key_1_to_a_key_the_wallet_did_does_not_use(profile: Profile) -> None:
    service, old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    for verkey in (await _new_key(await _profile()), await _new_key(profile)):
        with pytest.raises(KanonWriteRejected, match="rotate-key"):
            await registrar.update(profile, document=initial_document(verkey, None))
    assert service.client.updates == []
    services = [{"id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://agent.example"}]
    await registrar.update(profile, document=initial_document(old, services))
    assert len(service.client.updates) == 1
