from __future__ import annotations

import base64
from typing import Any

import pytest
from acapy_agent.resolver.did_resolver import DIDResolver
from cryptography.exceptions import InvalidSignature

from did_kanon.v2_0.did.pq_key import KanonPqKeyRecord
from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.did.resolver import KanonDIDResolver
from did_kanon.v2_0.errors import KanonWriteRejected
from tests.v2.integration.conftest import Org
from tests.v2.integration.harness import Harness, new_profile
from tests.v2.pq import requires_mldsa

pytestmark = requires_mldsa


def _pq_vm(org: Org, document: dict[str, Any]) -> dict[str, Any]:
    (vm,) = [vm for vm in document["verificationMethod"] if vm["id"] == f"{org.did}#key-pq"]
    return vm


def _only_key_1_is_referenced(org: Org, document: dict[str, Any]) -> None:
    assert document["authentication"] == document["assertionMethod"] == [f"{org.did}#key-1"]
    assert not {"keyAgreement", "capabilityInvocation", "capabilityDelegation"} & document.keys()


def _public_key(vm: dict[str, Any]) -> bytes:
    value = vm["publicKeyMultibase"]
    assert vm["type"] == "Multikey" and value.startswith("ukC") and len(value) == 1753
    raw = base64.urlsafe_b64decode(value[1:])
    assert raw[:2] == b"\x90\x24" and len(raw) == 2 + 1312
    return raw[2:]


async def _resolve(org: Org) -> dict[str, Any]:
    resolver = DIDResolver()
    resolver.register_resolver(KanonDIDResolver(org.service))
    document: dict[str, Any] = (await resolver.resolve_with_metadata(org.profile, org.did)).did_document
    return document


async def _seed(org: Org) -> str:
    async with org.profile.session() as session:
        record = await KanonPqKeyRecord.retrieve(session, org.did)
    assert record is not None and record.seed is not None and record.next_seed is None
    return record.seed


def _verifies(seed: str, vm: dict[str, Any]) -> None:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey

    message = b"did:kanon key-pq on chain"
    signature = MLDSA44PrivateKey.from_seed_bytes(bytes.fromhex(seed)).sign(message)
    MLDSA44PublicKey.from_public_bytes(_public_key(vm)).verify(signature, message)


async def _org(harness: Harness, name: str, *, pq_key: bool) -> Org:
    admin = harness.new_account()
    org_uuid = harness.register_org(admin, name)
    return Org(org_uuid, harness.did(org_uuid), admin, harness.service(org_uuid, admin, pq_key=pq_key), await new_profile())


async def test_key_pq_round_trips_through_the_chain(harness: Harness) -> None:
    org = await _org(harness, "PQ Issuer", pq_key=True)
    try:
        registrar = KanonOrgDidRegistrar(org.service)
        await registrar.register(org.profile)
        doc = await _resolve(org)
        vm = _pq_vm(org, doc)
        _only_key_1_is_referenced(org, doc)
        assert "https://w3id.org/security/multikey/v1" in doc["@context"]
        _verifies(await _seed(org), vm)

        await registrar.update(org.profile, services=[{"id": "#oca", "type": "LinkedDomains", "serviceEndpoint": "https://pq.example"}])
        updated = await _resolve(org)
        assert _pq_vm(org, updated) == vm and updated["service"][0]["id"] == f"{org.did}#oca"
        _only_key_1_is_referenced(org, updated)
        await registrar.rotate_key(org.profile)
        rotated = await _resolve(org)
        assert _pq_vm(org, rotated) == vm and rotated["verificationMethod"][0] != doc["verificationMethod"][0]
        _only_key_1_is_referenced(org, rotated)

        replaced = await registrar.set_pq_key(org.profile)
        new_doc = await _resolve(org)
        new_vm = _pq_vm(org, new_doc)
        assert replaced.did_document == new_doc and new_vm != vm
        assert new_doc["verificationMethod"][0] == rotated["verificationMethod"][0]
        _only_key_1_is_referenced(org, new_doc)
        _verifies(await _seed(org), new_vm)
        with pytest.raises(InvalidSignature):
            _verifies(await _seed(org), vm)
    finally:
        await org.service.close()


async def test_pq_key_off_registers_key_1_only_and_the_route_path_adds_key_pq(harness: Harness) -> None:
    org = await _org(harness, "Classic Issuer", pq_key=False)
    try:
        registrar = KanonOrgDidRegistrar(org.service)
        await registrar.register(org.profile)
        doc = await _resolve(org)
        assert [vm["id"] for vm in doc["verificationMethod"]] == [f"{org.did}#key-1"]
        async with org.profile.session() as session:
            assert await KanonPqKeyRecord.retrieve(session, org.did) is None

        added = await registrar.set_pq_key(org.profile)
        assert added.tx_hash is not None
        new_doc = await _resolve(org)
        assert new_doc["verificationMethod"][0] == doc["verificationMethod"][0]
        _only_key_1_is_referenced(org, new_doc)
        _verifies(await _seed(org), _pq_vm(org, new_doc))
    finally:
        await org.service.close()


async def test_key_pq_needs_the_wallet_that_holds_the_did(harness: Harness) -> None:
    org = await _org(harness, "PQ Other Wallet", pq_key=True)
    try:
        await KanonOrgDidRegistrar(org.service).register(org.profile)
        before = await _resolve(org)
        with pytest.raises(KanonWriteRejected, match="not in this wallet"):
            await KanonOrgDidRegistrar(org.service).set_pq_key(await new_profile())
        assert await _resolve(org) == before
    finally:
        await org.service.close()
