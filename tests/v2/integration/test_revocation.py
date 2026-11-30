"""KNR-2 issuer and VER-002 against a hardhat node running deploy-local.ts (REVOCATION.md section 11 step 5).

The vector org and cred def ids are reused so the on-chain tree replays sdk/test/vectors/revocation-v2.json
and the dev Groth16 proof in it verifies against the real KanonNrVerifierV2.
"""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Iterator

import pytest

from did_kanon.v2_0 import client as client_module
from did_kanon.v2_0.errors import KanonInternalError
from did_kanon.v2_0.identifiers import bytes16_to_uuid
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from did_kanon.v2_0.service import KanonService
from tests.v2.integration.anoncreds_flow import Holder, IssuerObjects, bind, issue, present, register_objects, verify
from tests.v2.integration.conftest import Org, approved_did, new_org
from tests.v2.integration.harness import APPROVED, SUSPENDED, Harness, new_profile

V: dict[str, Any] = json.loads((Path(__file__).resolve().parents[1] / "data" / "revocation-v2.json").read_text())
STEPS = V["tree"]["steps"]
DEV = V["devProof"]


def raw_values(i: int) -> dict[str, str]:
    return {name: value["raw"] for name, value in V["holders"][i]["values"].items()}


def dev_wire(cred_def_id: str) -> str:
    obj = {
        "v": 1,
        "tagSalt": V["presentation"]["tagSalt"],
        "presentationTag": V["presentation"]["presentationTag"],
        "entries": [
            {
                "credDefId": cred_def_id,
                "referents": ["attr1_referent", "attr2_referent", "pred1_referent", "pred2_referent"],
                "root": DEV["publicSignals"][0],
                "proof": DEV["solidity"]["proof"],
            }
        ],
    }
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def vector_request(harness: Harness) -> dict[str, Any]:
    text = json.dumps(V["presentation"]["proofRequest"]).replace(f"did:kanon:{V['ids']['vdr']}:", f"did:kanon:{harness.vdr}:")
    out: dict[str, Any] = json.loads(text)
    return out


def kanon(msgs: list[str]) -> list[str]:
    return [m for m in msgs if m.startswith("kanon_")]


@dataclass
class VectorIssuer:
    org: Org
    objs: IssuerObjects
    holders: dict[int, Holder]


async def leaf_record(org: Org, cred_ex_id: str) -> KanonLeafRecord:
    async with org.profile.session() as session:
        record = await KanonLeafRecord.retrieve(session, cred_ex_id)
    assert record is not None
    return record


async def root(org: Org, cred_def_id: str) -> str:
    return str((await org.service.client.registry_of(cred_def_id))["root"])


@pytest.fixture(scope="module")
def monkeymodule() -> Iterator[pytest.MonkeyPatch]:
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


@pytest.fixture(scope="module")
async def vec(harness: Harness, monkeymodule: pytest.MonkeyPatch) -> AsyncIterator[VectorIssuer]:
    admin = harness.new_account()
    org_uuid = harness.register_org(admin, "Vector issuer", org_uuid=bytes16_to_uuid(V["ids"]["issuerOrgId"]))
    org = Org(org_uuid, harness.did(org_uuid), admin, harness.service(org_uuid, admin, batch_interval_s=3600), await new_profile())
    await approved_did(harness, org)
    uuids = iter([str(uuid.uuid4()), bytes16_to_uuid(V["ids"]["credDefUuid"]), bytes16_to_uuid(V["ids"]["revRegUuid"])])
    with monkeymodule.context() as mp:
        mp.setattr(client_module, "new_uuid", lambda: next(uuids))
        objs = await register_objects(org.service, org.profile, org.did, attr_names=V["slots"]["attrNames"])
    local = f"did:kanon:{harness.vdr}:"
    assert objs.cred_def_id == V["ids"]["credDefId"].replace(f"did:kanon:{V['ids']['vdr']}:", local)
    assert objs.rev_reg_def_id == V["ids"]["revRegDefId"].replace(f"did:kanon:{V['ids']['vdr']}:", local)
    yield VectorIssuer(org, objs, {})
    await org.service.close()


@pytest.fixture(scope="module")
async def verifier(reader: KanonService) -> Any:
    profile = await new_profile()
    bind(profile, reader)
    return profile


async def test_issued_leaves_replay_the_vector_tree(vec: VectorIssuer) -> None:
    org, cred_def_id = vec.org, vec.objs.cred_def_id
    for i in range(5):
        holder = await issue(org.profile, vec.objs, raw_values(i), V["holders"][i]["entropy"])
        vec.holders[i] = holder
        record = await leaf_record(org, holder.cred_ex_id)
        assert record.state == "queued" and record.commitment == V["holders"][i]["holderCommit"]
        assert record.leaf == V["holders"][i]["leaf"]
        assert await org.service.batcher.flush(org.profile, cred_def_id) == 0
        record = await leaf_record(org, holder.cred_ex_id)
        assert (record.state, record.index) == ("active", i)
        assert str(await org.service.client.leaf_at(cred_def_id, i)) == V["holders"][i]["leaf"]
        assert await root(org, cred_def_id) == STEPS[i]["root"]


async def test_revoke_by_cred_ex_id_zeroes_the_leaf(vec: VectorIssuer) -> None:
    org, cred_def_id = vec.org, vec.objs.cred_def_id
    (revoked,) = await org.service.batcher.revoke_cred_exs(org.profile, [vec.holders[4].cred_ex_id])
    assert revoked.state == "revoked" and revoked.index == 4 and len(revoked.txs) == 2
    assert await org.service.client.leaf_at(cred_def_id, 4) == 0
    assert await root(org, cred_def_id) == STEPS[5]["root"]
    reg = await org.service.client.registry_of(cred_def_id)
    assert (reg["revEpoch"], reg["revokedCount"]) == (STEPS[5]["revEpoch"], STEPS[5]["revokedCount"])


async def test_revoke_by_indices_skips_already_revoked(vec: VectorIssuer) -> None:
    org, cred_def_id = vec.org, vec.objs.cred_def_id
    txs = await org.service.batcher.revoke_indices(org.profile, cred_def_id, STEPS[6]["indices"])
    assert len(txs) == 1
    assert await org.service.client.leaf_at(cred_def_id, 1) == 0
    assert await root(org, cred_def_id) == STEPS[6]["root"]
    assert (await leaf_record(org, vec.holders[1].cred_ex_id)).state == "revoked"
    assert (await org.service.client.registry_of(cred_def_id))["revokedCount"] == 2


async def test_retry_after_a_lost_receipt(vec: VectorIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
    org, cred_def_id = vec.org, vec.objs.cred_def_id
    holder = await issue(org.profile, vec.objs, raw_values(5), V["holders"][5]["entropy"])
    vec.holders[5] = holder
    chain = org.service.chain
    original = chain._wait_receipt
    lost: list[bytes] = []

    async def lose_once(tx_hash: bytes) -> Any:
        if not lost:
            lost.append(tx_hash)
            raise KanonInternalError(f"transaction 0x{tx_hash.hex()} not mined in time")
        return await original(tx_hash)

    monkeypatch.setattr(chain, "_wait_receipt", lose_once)
    assert await org.service.batcher.flush(org.profile, cred_def_id) == 1
    assert lost and (await leaf_record(org, holder.cred_ex_id)).state == "queued"
    assert str(await org.service.client.leaf_at(cred_def_id, 5)) == V["holders"][5]["leaf"]

    assert await org.service.batcher.flush(org.profile, cred_def_id) == 0
    record = await leaf_record(org, holder.cred_ex_id)
    assert (record.state, record.index) == ("active", 5)
    reg = await org.service.client.registry_of(cred_def_id)
    assert reg["nextIndex"] == V["tree"]["final"]["nextIndex"] and reg["root"] == V["tree"]["final"]["root"]


async def test_ver002_accepts_the_dev_proof(harness: Harness, vec: VectorIssuer, verifier: Any) -> None:
    pres_req = vector_request(harness)
    pres = await present(vec.org.service, vec.org.profile, vec.objs, vec.holders[5], pres_req, dev_wire(vec.objs.cred_def_id))
    harness.mine()
    ok, msgs = await verify(verifier, pres_req, pres)
    assert ok, msgs


async def test_ver002_rejects_a_presentation_without_the_referent(harness: Harness, vec: VectorIssuer, verifier: Any) -> None:
    pres_req = vector_request(harness)
    del pres_req["requested_attributes"]["kanon_nonrev"]
    pres = await present(vec.org.service, vec.org.profile, vec.objs, vec.holders[5], pres_req)
    harness.mine()
    ok, msgs = await verify(verifier, pres_req, pres)
    assert not ok
    assert kanon(msgs) == [f"kanon_ver002::kanon_rev_missing::{vec.objs.cred_def_id}"]


async def test_ver002_rejects_the_snark_on_other_revealed_values(harness: Harness, vec: VectorIssuer, verifier: Any) -> None:
    pres_req = vector_request(harness)
    pres = await present(vec.org.service, vec.org.profile, vec.objs, vec.holders[0], pres_req, dev_wire(vec.objs.cred_def_id))
    harness.mine()
    ok, msgs = await verify(verifier, pres_req, pres)
    assert not ok
    assert kanon(msgs) == [f"kanon_ver002::kanon_rev_invalid::{vec.objs.cred_def_id}"]


async def test_ver002_old_root_dies_after_grace(harness: Harness, vec: VectorIssuer, verifier: Any) -> None:
    org = vec.org
    await org.service.batcher.revoke_cred_exs(org.profile, [vec.holders[5].cred_ex_id])
    pres_req = vector_request(harness)
    pres = await present(org.service, org.profile, vec.objs, vec.holders[5], pres_req, dev_wire(vec.objs.cred_def_id))
    harness.mine()
    ok, msgs = await verify(verifier, pres_req, pres)
    assert ok, msgs
    harness.mine(61)
    ok, msgs = await verify(verifier, pres_req, pres)
    assert not ok
    assert kanon(msgs) == [f"kanon_ver002::kanon_rev_stale::{vec.objs.cred_def_id}"]


async def test_revoke_while_org_suspended_and_contracts_paused(harness: Harness) -> None:
    org = await new_org(harness, "Paused issuer")
    await org.service.close()
    org.service = harness.service(org.uuid, org.admin, batch_interval_s=3600)
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        values = {"name": "Ada", "degree": "BSc", "year": "2026"}
        active = await issue(org.profile, objs, values, V["holders"][0]["entropy"])
        await org.service.batcher.flush(org.profile, objs.cred_def_id)
        index = (await leaf_record(org, active.cred_ex_id)).index
        assert index == 0
        queued = await issue(org.profile, objs, {**values, "year": "2027"}, V["holders"][1]["entropy"])

        harness.set_org_status(org.uuid, SUSPENDED)
        harness.set_paused("revocationRegistry", True)
        try:
            assert await org.service.batcher.flush(org.profile, objs.cred_def_id) == 1
            assert (await leaf_record(org, queued.cred_ex_id)).state == "queued"

            out = await org.service.batcher.revoke_cred_exs(org.profile, [active.cred_ex_id, queued.cred_ex_id])
            assert sorted(r.state for r in out) == ["revoked", "revoked"]
            assert await org.service.client.leaf_at(objs.cred_def_id, 0) == 0
            assert (await leaf_record(org, queued.cred_ex_id)).leaf is not None
            reg = await org.service.client.registry_of(objs.cred_def_id)
            assert (reg["nextIndex"], reg["revokedCount"], reg["revEpoch"]) == (1, 1, 1)
        finally:
            harness.set_paused("revocationRegistry", False)
            harness.set_org_status(org.uuid, APPROVED)
        assert await org.service.batcher.flush(org.profile, objs.cred_def_id) == 0
        assert (await org.service.client.registry_of(objs.cred_def_id))["nextIndex"] == 1
    finally:
        await org.service.close()


async def test_revoke_after_a_lost_receipt_zeroes_the_leaf(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    org = await new_org(harness, "Lost receipt issuer")
    await org.service.close()
    org.service = harness.service(org.uuid, org.admin, batch_interval_s=3600)
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        holder = await issue(org.profile, objs, {"name": "Ada", "degree": "BSc", "year": "2026"}, V["holders"][0]["entropy"])
        chain = org.service.chain
        original = chain._wait_receipt
        lost: list[bytes] = []

        async def lose_once(tx_hash: bytes) -> Any:
            if not lost:
                lost.append(tx_hash)
                raise KanonInternalError(f"transaction 0x{tx_hash.hex()} not mined in time")
            return await original(tx_hash)

        monkeypatch.setattr(chain, "_wait_receipt", lose_once)
        assert await org.service.batcher.flush(org.profile, objs.cred_def_id) == 1
        record = await leaf_record(org, holder.cred_ex_id)
        assert record.state == "queued" and record.insert_unconfirmed
        assert str(await org.service.client.leaf_at(objs.cred_def_id, 0)) == record.leaf

        harness.set_org_status(org.uuid, SUSPENDED)
        try:
            (out,) = await org.service.batcher.revoke_cred_exs(org.profile, [holder.cred_ex_id])
        finally:
            harness.set_org_status(org.uuid, APPROVED)
        assert (out.state, out.index) == ("revoked", 0)
        assert await org.service.client.leaf_at(objs.cred_def_id, 0) == 0
        assert (await org.service.client.registry_of(objs.cred_def_id))["revokedCount"] == 1
    finally:
        await org.service.close()
