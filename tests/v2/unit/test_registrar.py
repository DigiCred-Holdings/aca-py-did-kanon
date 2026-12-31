from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Optional

import pytest
from acapy_agent.core.profile import Profile
from acapy_agent.utils.testing import create_test_profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_method import DIDMethods
from acapy_agent.wallet.key_type import ED25519, KeyTypes
from acapy_agent.wallet.util import b58_to_bytes

from did_kanon.v2_0.client import Resolved
from did_kanon.v2_0.contracts.chain import TxResult
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.did.pq_key import KanonPqKeyRecord, seed_multibase
from did_kanon.v2_0.did.registrar import NEXT_VERKEY, KanonOrgDidRegistrar, _ed25519_verkeys, initial_document
from did_kanon.v2_0.did.resolver import KanonDIDResolver
from did_kanon.v2_0.converters import RELATIONSHIPS, build_did_document, did_document_to_struct
from did_kanon.v2_0.errors import KanonContractError, KanonNotFound, KanonTxUnconfirmed, KanonWriteRejected
from did_kanon.v2_0.identifiers import fragment_to_bytes32
from tests.v2.pq import requires_mldsa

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
        self.raw: Any = None
        self.writes: list[str] = []
        self.updates: list[Any] = []
        self.also_known_as: list[str] = []
        self.link_writes: list[list[str]] = []
        self.fail_update: Optional[Exception] = None

    def put(self, verkey: str) -> None:
        self.document = {"id": DID, **initial_document(verkey, None)}
        self.raw = did_document_to_struct(DID, self.document)

    async def resolve_did(self, did: str) -> Resolved:
        if self.document is None and not self.writes:
            raise KanonNotFound(f"DID not found: {did}")
        await asyncio.sleep(0)
        links = {"alsoKnownAs": self.also_known_as} if self.also_known_as else {}
        return Resolved({**(self.document or {"id": DID}), **links}, {"kanon": {"didStatus": "PENDING"}})

    async def register_did(self, signer: Any, document: Any) -> TxResult:
        if self.document is not None:
            raise KanonContractError(None, "DidExists")
        self.writes.append(DID)
        self.raw, self.document = document, _from_struct(document)
        return TxResult("0xabc", 7, 1)

    async def get_did_record(self, did: str) -> Any:
        return SimpleNamespace(doc=_chain_doc(self.raw))

    async def set_also_known_as(self, signer: Any, uris: list[str]) -> TxResult:
        await asyncio.sleep(0)
        self.link_writes.append(uris)
        self.also_known_as = uris
        return TxResult("0xaca", 9, 3)

    async def update_did(self, signer: Any, struct: Any) -> TxResult:
        if self.fail_update is not None:
            err, self.fail_update = self.fail_update, None
            if not isinstance(err, KanonTxUnconfirmed):
                raise err
            self.raw, self.document = struct, _from_struct(struct)
            raise err
        self.updates.append(struct)
        self.raw, self.document = struct, _from_struct(struct)
        return TxResult("0xdef", 8, 2)


def _chain_doc(struct: Any) -> SimpleNamespace:
    vms, auth, assertion, agreement, invocation, delegation, services = struct
    return SimpleNamespace(
        verificationMethods=[SimpleNamespace(id=i, vmType=t, publicKey=k) for i, t, k in vms],
        authentication=auth,
        assertionMethod=assertion,
        keyAgreement=agreement,
        capabilityInvocation=invocation,
        capabilityDelegation=delegation,
        services=[SimpleNamespace(id=i, serviceType=t, endpoint=e) for i, t, e in services],
    )


def _from_struct(struct: Any) -> dict[str, Any]:
    return build_did_document(DID, _chain_doc(struct))


class _Service:
    def __init__(self, pq_key: bool = False) -> None:
        self.client = _Client()
        self.config = SimpleNamespace(pq_key=pq_key)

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


@pytest.mark.parametrize("removed", [False, True])
async def test_rotate_key_refuses_when_key_1_changes_after_the_check(profile: Profile, removed: bool) -> None:
    service, _old = await _registered(profile)
    vms, *rest = service.client.raw
    key_id, vm_type, _key = vms[0]
    other = b58_to_bytes(await _new_key(await _profile()))
    service.client.raw = ([] if removed else [(key_id, vm_type, other)], *rest)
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


async def test_set_also_known_as_replaces_and_clears_the_list(profile: Profile) -> None:
    service, _old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    links = ["did:web:a.example", "did:web:b.example%3A8443:org"]
    result = await registrar.set_also_known_as(profile, links)
    assert result.tx_hash == "0xaca" and result.did_document["alsoKnownAs"] == links
    cleared = await registrar.set_also_known_as(profile, [])
    assert "alsoKnownAs" not in cleared.did_document and service.client.updates == []


@pytest.mark.parametrize("uris", [None, "did:web:a.example", ["did:web:a.example", "https://a.example"], [1]])
async def test_set_also_known_as_refuses_anything_but_a_list_of_dids(profile: Profile, uris: Any) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = ["did:web:a.example"]
    with pytest.raises(KanonWriteRejected, match="also_known_as"):
        await KanonOrgDidRegistrar(service).set_also_known_as(profile, uris)  # type: ignore[arg-type]
    assert service.client.also_known_as == ["did:web:a.example"]


async def test_other_did_writes_work_and_keep_the_list_while_also_known_as_is_set(profile: Profile) -> None:
    service, _old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.set_also_known_as(profile, ["did:web:a.example"])
    for result in (await registrar.rotate_key(profile), await registrar.update(profile, services=[])):
        assert result.did_document["alsoKnownAs"] == ["did:web:a.example"]
    document = {k: v for k, v in result.did_document.items() if k != "alsoKnownAs"}
    assert (await registrar.update(profile, document=document)).did_document == result.did_document


@pytest.mark.parametrize("on_chain", [["did:web:a.example", "https://a.example"], []])
async def test_a_document_with_the_also_known_as_on_chain_is_accepted(profile: Profile, on_chain: list[str]) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = on_chain
    resolved = {**(await service.client.resolve_did(DID)).value, "alsoKnownAs": on_chain}
    services = [{"id": f"{DID}#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://agent.example"}]
    result = await KanonOrgDidRegistrar(service).update(profile, document={**resolved, "service": services})  # type: ignore[arg-type]
    assert result.did_document["service"] == services and result.did_document.get("alsoKnownAs", []) == on_chain
    assert len(service.client.updates) == 1 and service.client.link_writes == []


@pytest.mark.parametrize("links", [["did:web:b.example"], ["did:web:a.example", "did:web:b.example"], [], None])
async def test_a_document_with_another_also_known_as_is_refused(profile: Profile, links: Any) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = ["did:web:a.example"]
    document = {**(await service.client.resolve_did(DID)).value, "alsoKnownAs": links}
    with pytest.raises(KanonWriteRejected, match="POST /did-kanon/v2/did/also-known-as"):
        await KanonOrgDidRegistrar(service).update(profile, document=document)  # type: ignore[arg-type]
    assert service.client.updates == [] and service.client.link_writes == []


async def test_the_document_list_is_compared_after_a_pending_link_write(profile: Profile) -> None:
    service, _old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    before = {**(await service.client.resolve_did(DID)).value, "alsoKnownAs": []}
    linked, stale = await asyncio.gather(
        registrar.change_also_known_as(profile, ["did:web:a.example"], []),
        registrar.update(profile, document=before),
        return_exceptions=True,
    )
    assert linked.added == ["did:web:a.example"]  # type: ignore[union-attr]
    assert isinstance(stale, KanonWriteRejected) and service.client.updates == []


async def test_change_also_known_as_adds_and_removes_only_what_is_named(profile: Profile) -> None:
    service, _old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    service.client.also_known_as = ["https://a.example", "did:web:old.example", "did:web:a.example"]
    result = await registrar.change_also_known_as(
        profile, ["did:web:a.example", "did:web:b.example"], ["did:web:old.example", "did:web:unlisted.example"]
    )
    assert result.did_document["alsoKnownAs"] == ["https://a.example", "did:web:a.example", "did:web:b.example"]
    assert (result.added, result.removed, result.tx_hash) == (["did:web:b.example"], ["did:web:old.example"], "0xaca")

    result = await registrar.change_also_known_as(profile, [], ["https://a.example"])
    assert result.removed == ["https://a.example"] and "https://a.example" not in result.did_document["alsoKnownAs"]


async def test_change_also_known_as_writes_nothing_when_nothing_changes(profile: Profile) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = ["did:web:a.example"]
    result = await KanonOrgDidRegistrar(service).change_also_known_as(  # type: ignore[arg-type]
        profile, ["did:web:a.example"], ["did:web:unlisted.example"]
    )
    out = result.serialize()
    assert (out["tx_hash"], out["added"], out["removed"]) == (None, [], [])
    assert out["did_document"]["alsoKnownAs"] == ["did:web:a.example"] and service.client.link_writes == []


async def test_changes_at_the_same_time_keep_every_entry(profile: Profile) -> None:
    service, _old = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    dids = [f"did:web:{i}.example" for i in range(5)]
    await asyncio.gather(*(registrar.change_also_known_as(profile, [did], []) for did in dids))
    assert sorted(service.client.also_known_as) == dids


@pytest.mark.parametrize(
    ("add", "remove"),
    [
        ([], []),
        (None, ["did:web:0.example"]),
        (["did:web:new.example"], None),
        (["did:web:new.example"], [1]),
        (["https://a.example"], []),
        (["did:web:new.example", "did:web:new.example"], []),
        (["did:web:new.example"], ["did:web:new.example"]),
        (["did:web:new.example"], []),
    ],
    ids=["empty", "add-null", "remove-null", "remove-not-a-string", "not-a-did", "duplicate", "in-both", "too-many"],
)
async def test_change_also_known_as_refuses_a_bad_change(profile: Profile, add: Any, remove: Any) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = [f"did:web:{i}.example" for i in range(16)]
    with pytest.raises(KanonWriteRejected):
        await KanonOrgDidRegistrar(service).change_also_known_as(profile, add, remove)  # type: ignore[arg-type]
    assert service.client.link_writes == []


async def test_a_full_list_takes_a_new_entry_in_place_of_a_removed_one(profile: Profile) -> None:
    service, _old = await _registered(profile)
    service.client.also_known_as = [f"did:web:{i}.example" for i in range(16)]
    result = await KanonOrgDidRegistrar(service).change_also_known_as(  # type: ignore[arg-type]
        profile, ["did:web:new.example"], ["did:web:0.example"]
    )
    assert len(result.did_document["alsoKnownAs"]) == 16


async def test_rotate_key_keeps_the_bytes_of_every_other_entry(profile: Profile) -> None:
    service, _old = await _registered(profile)
    vms, *rest, _services = service.client.raw
    jwk = (fragment_to_bytes32("jwk-1"), 3, json.dumps({"kty": "OKP", "crv": "Ed25519", "x": "a", "x5u": "https://x"}, indent=2).encode())
    not_a_uri = (fragment_to_bytes32("oca"), "LinkedDomains", "a.example")
    service.client.raw = ([*vms, jwk], *rest, [not_a_uri])
    service.client.document = _from_struct(service.client.raw)
    result = await KanonOrgDidRegistrar(service).rotate_key(profile)  # type: ignore[arg-type]
    assert result.verkey is not None
    key_1 = (fragment_to_bytes32("key-1"), 0, b58_to_bytes(result.verkey))
    assert service.client.updates == [([key_1, jwk], *rest, [not_a_uri])]


async def test_put_did_refuses_key_pq_in_a_relationship(profile: Profile) -> None:
    service, verkey = await _registered(profile)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    document = initial_document(verkey, None, "ukCpq")
    for relationship, refs in (("assertionMethod", ["#key-1", f"{DID}#key-pq"]), ("capabilityInvocation", ["#key-pq"])):
        with pytest.raises(KanonWriteRejected, match=f"take it out of {relationship}$"):
            await registrar.update(profile, document={**document, relationship: refs})
    assert service.client.updates == []
    await registrar.update(profile, document=document)
    assert len(service.client.updates) == 1


def _pq_vm(document: dict[str, Any]) -> dict[str, Any]:
    (vm,) = [vm for vm in document["verificationMethod"] if vm["id"] == f"{DID}#key-pq"]
    return vm


def _referenced(document: dict[str, Any]) -> list[str]:
    return [ref for _chain_key, w3c_key in RELATIONSHIPS for ref in document.get(w3c_key, [])]


def _mldsa44_public_key(document: dict[str, Any]) -> bytes:
    value = _pq_vm(document)["publicKeyMultibase"]
    assert value.startswith("u")
    raw = base64.urlsafe_b64decode(value[1:] + "=" * (-len(value[1:]) % 4))
    assert raw[:2] == b"\x90\x24"
    return raw[2:]


async def _stored(profile: Profile) -> KanonPqKeyRecord:
    async with profile.session() as session:
        record = await KanonPqKeyRecord.retrieve(session, DID)
    assert record is not None
    return record


@requires_mldsa
async def test_register_publishes_key_pq_in_verification_method_only(profile: Profile) -> None:
    result = await KanonOrgDidRegistrar(_Service(pq_key=True)).register(profile)  # type: ignore[arg-type]
    doc = result.did_document
    assert [vm["id"] for vm in doc["verificationMethod"]] == [f"{DID}#key-1", f"{DID}#key-pq"]
    assert _pq_vm(doc)["type"] == "Multikey" and _pq_vm(doc)["controller"] == DID
    assert doc["authentication"] == doc["assertionMethod"] == [f"{DID}#key-1"]
    assert _referenced(doc) == [f"{DID}#key-1", f"{DID}#key-1"]
    assert "https://w3id.org/security/multikey/v1" in doc["@context"]


@requires_mldsa
async def test_the_stored_pq_seed_signs_for_the_key_in_the_resolved_document(profile: Profile) -> None:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey

    service = _Service(pq_key=True)
    result = await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    resolved = await KanonDIDResolver(service).resolve(profile, DID)  # type: ignore[arg-type]
    assert f"{DID}#key-pq" not in _referenced(resolved)
    record = await _stored(profile)
    assert record.seed is not None and record.next_seed is None
    message = b"did:kanon key-pq round trip"
    signature = MLDSA44PrivateKey.from_seed_bytes(bytes.fromhex(record.seed)).sign(message)
    MLDSA44PublicKey.from_public_bytes(_mldsa44_public_key(resolved)).verify(signature, message)
    assert record.seed not in json.dumps(result.serialize()) and record.seed not in json.dumps(resolved)
    assert record.seed not in repr(record)


async def test_pq_key_off_registers_key_1_only_and_stores_no_seed(profile: Profile) -> None:
    result = await KanonOrgDidRegistrar(_Service(pq_key=False)).register(profile)  # type: ignore[arg-type]
    assert [vm["id"] for vm in result.did_document["verificationMethod"]] == [f"{DID}#key-1"]
    assert result.did_document["assertionMethod"] == [f"{DID}#key-1"]
    async with profile.session() as session:
        assert await KanonPqKeyRecord.retrieve(session, DID) is None


@requires_mldsa
async def test_register_retry_after_a_refused_write_reuses_the_pq_seed(
    profile: Profile, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _Service(pq_key=True)
    sent: list[Any] = []
    write = service.client.register_did

    async def refuse_once(signer: Any, document: Any) -> TxResult:
        sent.append(document)
        if len(sent) == 1:
            raise KanonContractError(None, "MissingCapability")
        return await write(signer, document)

    monkeypatch.setattr(service.client, "register_did", refuse_once)
    with pytest.raises(KanonContractError):
        await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    pq = [[vm for vm in vms if vm[0] == fragment_to_bytes32("key-pq")] for vms, *_rest in sent]
    assert len(pq[0]) == 1 and pq[0] == pq[1]


@requires_mldsa
async def test_set_pq_key_adds_key_pq_whatever_the_setting(profile: Profile) -> None:
    registrar = KanonOrgDidRegistrar(_Service(pq_key=False))  # type: ignore[arg-type]
    created = await registrar.register(profile)
    result = await registrar.set_pq_key(profile)
    doc = result.did_document
    assert result.tx_hash == "0xdef" and doc["authentication"] == doc["assertionMethod"] == [f"{DID}#key-1"]
    assert f"{DID}#key-pq" not in _referenced(doc)
    assert doc["verificationMethod"][0] == created.did_document["verificationMethod"][0]
    record = await _stored(profile)
    assert record.next_seed is None and seed_multibase(str(record.seed)) == _pq_vm(doc)["publicKeyMultibase"]


@requires_mldsa
async def test_set_pq_key_replaces_the_key_and_the_stored_seed(profile: Profile) -> None:
    registrar = KanonOrgDidRegistrar(_Service(pq_key=True))  # type: ignore[arg-type]
    created = await registrar.register(profile)
    old = (await _stored(profile)).seed
    result = await registrar.set_pq_key(profile)
    record = await _stored(profile)
    assert record.seed != old and record.next_seed is None
    assert _pq_vm(result.did_document)["publicKeyMultibase"] == seed_multibase(str(record.seed))
    assert _pq_vm(result.did_document) != _pq_vm(created.did_document)
    assert [vm["id"] for vm in result.did_document["verificationMethod"]] == [f"{DID}#key-1", f"{DID}#key-pq"]
    assert result.did_document["assertionMethod"] == [f"{DID}#key-1"]
    assert f"{DID}#key-pq" not in _referenced(result.did_document)


@requires_mldsa
async def test_set_pq_key_takes_key_pq_out_of_every_relationship(profile: Profile) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    created = await registrar.register(profile)
    document = {k: v for k, v in created.did_document.items() if k not in ("@context", "id", "controller")}
    listed = {**document, "assertionMethod": [f"{DID}#key-1", f"{DID}#key-pq"], "capabilityInvocation": [f"{DID}#key-pq"]}
    service.client.raw = did_document_to_struct(DID, listed)
    service.client.document = _from_struct(service.client.raw)
    result = await registrar.set_pq_key(profile)
    assert f"{DID}#key-pq" not in _referenced(result.did_document)
    assert result.did_document["assertionMethod"] == [f"{DID}#key-1"] and "capabilityInvocation" not in result.did_document


@requires_mldsa
async def test_set_pq_key_after_a_lost_receipt_finishes_without_a_second_write(profile: Profile) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.register(profile)
    service.client.fail_update = KanonTxUnconfirmed("not mined in time", "0x" + "ee" * 32)
    with pytest.raises(KanonTxUnconfirmed):
        await registrar.set_pq_key(profile)
    pending = (await _stored(profile)).next_seed
    assert pending is not None
    result = await registrar.set_pq_key(profile)
    assert result.tx_hash is None and service.client.updates == []
    record = await _stored(profile)
    assert (record.seed, record.next_seed) == (pending, None)
    assert _pq_vm(result.did_document)["publicKeyMultibase"] == seed_multibase(pending)


@requires_mldsa
async def test_set_pq_key_after_a_refused_write_reuses_the_new_seed(profile: Profile) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.register(profile)
    current = (await _stored(profile)).seed
    service.client.fail_update = KanonContractError(None, "DidNotActive")
    with pytest.raises(KanonContractError):
        await registrar.set_pq_key(profile)
    record = await _stored(profile)
    pending = record.next_seed
    assert record.seed == current and pending is not None
    await registrar.set_pq_key(profile)
    record = await _stored(profile)
    assert (record.seed, record.next_seed) == (pending, None) and len(service.client.updates) == 1


@requires_mldsa
async def test_rotate_key_and_did_puts_keep_key_pq(profile: Profile) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    created = await registrar.register(profile)
    pq = _pq_vm(created.did_document)
    rotated = await registrar.rotate_key(profile)
    assert rotated.verkey is not None and _pq_vm(rotated.did_document) == pq
    assert rotated.did_document["assertionMethod"] == [f"{DID}#key-1"]
    services = [{"id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://agent.example"}]
    services_only = await registrar.update(profile, services=services)
    assert _pq_vm(services_only.did_document) == pq and f"{DID}#key-pq" not in _referenced(services_only.did_document)
    document = {k: v for k, v in rotated.did_document.items() if k not in ("@context", "id", "controller")}
    updated = await registrar.update(profile, document={**document, "service": services})
    assert _pq_vm(updated.did_document) == pq and updated.did_document["service"][0]["id"] == f"{DID}#didcomm"


@requires_mldsa
async def test_pq_seeds_are_wallet_keys_never_storage_records(profile: Profile) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.register(profile)
    service.client.fail_update = KanonContractError(None, "DidNotActive")
    with pytest.raises(KanonContractError):
        await registrar.set_pq_key(profile)
    record = await _stored(profile)
    assert record.seed is not None and record.next_seed is not None
    async with profile.session() as session:
        entries = await session.handle.fetch_all()
        stored = b"".join(
            entries[i].name.encode() + bytes(entries[i].value) + json.dumps(entries[i].tags).encode() for i in range(len(entries))
        )
    for seed in (record.seed, record.next_seed):
        assert seed.encode() not in stored and bytes.fromhex(seed) not in stored


async def test_set_pq_key_needs_the_wallet_that_holds_the_did(profile: Profile) -> None:
    service = _Service(pq_key=False)
    await KanonOrgDidRegistrar(service).register(profile)  # type: ignore[arg-type]
    other = await _profile()
    with pytest.raises(KanonWriteRejected, match="not in this wallet"):
        await KanonOrgDidRegistrar(service).set_pq_key(other)  # type: ignore[arg-type]
    service.client.put(await _new_key(other))
    with pytest.raises(KanonWriteRejected, match="#key-1 on chain is not the key this wallet holds"):
        await KanonOrgDidRegistrar(service).set_pq_key(profile)  # type: ignore[arg-type]
    assert service.client.updates == []
    for wallet in (profile, other):
        async with wallet.session() as session:
            assert await KanonPqKeyRecord.retrieve(session, DID) is None


@requires_mldsa
async def test_concurrent_set_pq_key_calls_leave_the_stored_seed_on_the_chain_key(
    profile: Profile, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _Service(pq_key=True)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.register(profile)
    write = service.client.update_did

    async def first_receipt_arrives_last(signer: Any, struct: Any) -> TxResult:
        result = await write(signer, struct)
        if len(service.client.updates) == 1:
            await asyncio.sleep(0.05)
        return result

    monkeypatch.setattr(service.client, "update_did", first_receipt_arrives_last)
    await asyncio.gather(registrar.set_pq_key(profile), registrar.set_pq_key(profile))
    record = await _stored(profile)
    assert len(service.client.updates) == 2 and record.next_seed is None
    assert seed_multibase(str(record.seed)) == _pq_vm(service.client.document)["publicKeyMultibase"]


@requires_mldsa
async def test_set_pq_key_keeps_the_bytes_of_every_other_entry(profile: Profile) -> None:
    service = _Service(pq_key=False)
    registrar = KanonOrgDidRegistrar(service)  # type: ignore[arg-type]
    await registrar.register(profile)
    vms, auth, assertion, *rest, services = service.client.raw
    jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}, indent=2).encode()
    vms = [*vms, (fragment_to_bytes32("jwk-1"), 3, jwk)]
    service.client.raw = (vms, auth, assertion, *rest, services)
    service.client.document = _from_struct(service.client.raw)
    await registrar.set_pq_key(profile)
    pq_vm = (fragment_to_bytes32("key-pq"), 4, seed_multibase(str((await _stored(profile)).seed)).encode())
    assert service.client.updates == [([*vms, pq_vm], auth, assertion, *rest, services)]
