"""Issuer and verifier failure modes against a real chain: RPC faults after a send, two writers on one wallet,
a forged credential request, a garbage RPC answer, a holder edited schema_id and the admin handover."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import uuid
from typing import Any, AsyncIterator, Callable, Optional

import aiohttp
import pytest
from acapy_agent.anoncreds.issuer import AnonCredsIssuer
from acapy_agent.protocols.issue_credential.v2_0.formats.anoncreds.handler import AnonCredsCredFormatHandler
from acapy_agent.protocols.issue_credential.v2_0.manager import V20CredManager, V20CredManagerError
from acapy_agent.protocols.issue_credential.v2_0.message_types import CRED_20_OFFER, CRED_20_REQUEST
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_offer import V20CredOffer
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_request import V20CredRequest
from acapy_agent.protocols.issue_credential.v2_0.messages.inner.cred_preview import V20CredAttrSpec, V20CredPreview
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord
from aiohttp import web
from anoncreds import CredentialDefinition, CredentialOffer, CredentialRequest, create_link_secret, generate_nonce

from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.revocation import listener as listener_module
from did_kanon.v2_0.identifiers import build_object_id, uuid_to_hex16
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from did_kanon.v2_0.service import KanonService
from tests.v2.integration.anoncreds_flow import bind, issue, present, register_objects, verify
from tests.v2.integration.conftest import approved_did, new_org
from tests.v2.integration.harness import ARCHIVED, REVOKED, Harness, new_profile
from tests.v2.integration.test_revocation import V, leaf_record

FAULT_PORT = int(os.environ.get("KANON_V2_FAULT_PORT", "8836"))
VALUES = {"name": "Ada", "degree": "BSc", "year": "2026"}

Rule = Callable[[dict[str, Any]], Optional[web.Response]]


class FaultProxy:
    """JSON-RPC proxy to the harness node. `rule` may answer a call itself instead of forwarding it."""

    def __init__(self) -> None:
        self.rule: Optional[Rule] = None
        self.seen: list[str] = []
        self.url = f"http://127.0.0.1:{FAULT_PORT}"


@pytest.fixture
async def proxy(harness: Harness) -> AsyncIterator[FaultProxy]:
    state = FaultProxy()
    session = aiohttp.ClientSession()

    async def handle(request: web.Request) -> web.Response:
        body = await request.read()
        call = json.loads(body)
        if isinstance(call, dict):
            state.seen.append(str(call.get("method")))
            answer = state.rule(call) if state.rule else None
            if answer is not None:
                return answer
        async with session.post(harness.rpc, data=body, headers={"content-type": "application/json"}) as up:
            return web.Response(body=await up.read(), content_type="application/json")

    app = web.Application()
    app.router.add_post("/", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", FAULT_PORT).start()
    yield state
    await runner.cleanup()
    await session.close()


def internal_error(call: dict[str, Any]) -> web.Response:
    return web.json_response({"jsonrpc": "2.0", "id": call.get("id"), "error": {"code": -32603, "message": "Internal error"}})


def html(call: dict[str, Any]) -> web.Response:
    return web.Response(body=b"<html>bad gateway</html>", content_type="text/html")


def after_send(method: str, times: int) -> Rule:
    sent = {"yes": False, "left": times}

    def rule(call: dict[str, Any]) -> Optional[web.Response]:
        if call.get("method") == "eth_sendRawTransaction":
            sent["yes"] = True
        if sent["yes"] and call.get("method") == method and sent["left"]:
            if method != "eth_getBlockByNumber" or (call.get("params") or ["latest"])[0] != "latest":
                sent["left"] -= 1
                return internal_error(call)
        return None

    return rule


@pytest.mark.parametrize("method", ["eth_getTransactionReceipt", "eth_getBlockByNumber"])
async def test_f41_an_rpc_error_after_the_insert_was_sent_still_lets_revoke_reach_the_leaf(
    harness: Harness, proxy: FaultProxy, method: str
) -> None:
    org = await new_org(harness, f"F41 issuer {method}")
    await org.service.close()
    org.service = harness.service(org.uuid, org.admin, batch_interval_s=3600, rpc_urls=[proxy.url], tx_timeout_seconds=5)
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        holder = await issue(org.profile, objs, VALUES, V["holders"][0]["entropy"])
        leaf = int(str((await leaf_record(org, holder.cred_ex_id)).leaf))

        proxy.rule = after_send(method, 10**6)
        assert await org.service.batcher.flush(org.profile, objs.cred_def_id) == 1
        proxy.rule = None
        record = await leaf_record(org, holder.cred_ex_id)
        assert (record.state, record.insert_unconfirmed) == ("queued", True)
        assert await org.service.client.leaf_index_of(objs.cred_def_id, leaf) == 0

        (out,) = await org.service.batcher.revoke_cred_exs(org.profile, [holder.cred_ex_id])
        reg = await org.service.client.registry_of(objs.cred_def_id)
        assert (out.state, out.index) == ("revoked", 0) and out.txs
        entry = await org.service.client.entry_at(objs.cred_def_id, 0)
        assert entry is not None and entry.leaf == leaf and entry.revoked_at and reg["revokedCount"] == 1
    finally:
        await org.service.close()


async def test_f41_one_internal_error_on_the_receipt_is_retried(harness: Harness, proxy: FaultProxy) -> None:
    org = await new_org(harness, "F41 retry issuer")
    await org.service.close()
    org.service = harness.service(org.uuid, org.admin, batch_interval_s=3600, rpc_urls=[proxy.url])
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        holder = await issue(org.profile, objs, VALUES, V["holders"][0]["entropy"])
        proxy.rule = after_send("eth_getTransactionReceipt", 1)
        assert await org.service.batcher.flush(org.profile, objs.cred_def_id) == 0
        proxy.rule = None
        record = await leaf_record(org, holder.cred_ex_id)
        assert (record.state, record.index, record.insert_unconfirmed) == ("active", 0, False)
    finally:
        await org.service.close()


async def test_f42_a_second_writer_never_turns_a_revoked_record_active(harness: Harness) -> None:
    org = await new_org(harness, "F42 replicas")
    await org.service.close()
    replica1 = harness.service(org.uuid, org.admin, batch_interval_s=3600)
    replica2 = harness.service(org.uuid, org.admin, batch_interval_s=3600)
    org.service = replica1
    try:
        await approved_did(harness, org)
        objs = await register_objects(replica1, org.profile, org.did)
        holder = await issue(org.profile, objs, VALUES, V["holders"][0]["entropy"])

        sent, release = asyncio.Event(), asyncio.Event()
        original = replica2.client.insert_leaves

        # Held after the send lock is released: two in-process services share that lock, two processes do not.
        async def late_receipt(*args: Any) -> Any:
            result = await original(*args)
            sent.set()
            await release.wait()
            return result

        replica2.client.insert_leaves = late_receipt  # type: ignore[method-assign,assignment]
        flushing = asyncio.create_task(replica2.batcher.flush(org.profile, objs.cred_def_id))
        await sent.wait()
        (out,) = await replica1.batcher.revoke_cred_exs(org.profile, [holder.cred_ex_id])
        release.set()
        await flushing
        rec = await leaf_record(org, holder.cred_ex_id)
        reg = await replica1.client.registry_of(objs.cred_def_id)
        assert out.state == "revoked" and (rec.state, rec.index) == ("revoked", 0)
        entry = await replica1.client.entry_at(objs.cred_def_id, 0)
        assert entry is not None and entry.revoked_at and reg["revokedCount"] == 1
    finally:
        await replica1.close()
        await replica2.close()


async def request_message(profile: Any, cred_def_id: str, entropy: str, request_cred_def_id: Optional[str] = None) -> V20CredRequest:
    offer = json.loads(await AnonCredsIssuer(profile).create_credential_offer(cred_def_id))
    handler = AnonCredsCredFormatHandler(profile)
    ofmt, oattach = handler.get_format_data(CRED_20_OFFER, offer)
    preview = V20CredPreview(attributes=[V20CredAttrSpec(name=k, value=v) for k, v in VALUES.items()])
    thread_id = str(uuid.uuid4())
    record = V20CredExRecord(
        connection_id="conn-1",
        thread_id=thread_id,
        initiator=V20CredExRecord.INITIATOR_SELF,
        role=V20CredExRecord.ROLE_ISSUER,
        state=V20CredExRecord.STATE_OFFER_SENT,
        cred_offer=V20CredOffer(credential_preview=preview, formats=[ofmt], offers_attach=[oattach]),
    )
    async with profile.session() as session:
        await record.save(session)
    resolved = await KanonAnonCredsRegistry(profile.inject(KanonService)).get_credential_definition(profile, cred_def_id)
    cred_def = CredentialDefinition.load(resolved.credential_definition.serialize())
    request, _ = CredentialRequest.create(entropy, None, cred_def, create_link_secret(), "default", CredentialOffer.load(offer))
    body = request.to_dict()
    if request_cred_def_id is not None:
        body["cred_def_id"] = request_cred_def_id
    rfmt, rattach = handler.get_format_data(CRED_20_REQUEST, body)
    message = V20CredRequest(formats=[rfmt], requests_attach=[rattach])
    message.assign_thread_id(thread_id)
    return message


@pytest.mark.parametrize("forged", ["urn:not-kanon", "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"])
async def test_f46_a_request_naming_another_cred_def_is_refused_before_issuance(harness: Harness, forged: str) -> None:
    org = await new_org(harness, f"F46 forged {forged[:6]}")
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        manager = V20CredManager(org.profile)
        message = await request_message(org.profile, objs.cred_def_id, V["holders"][0]["entropy"], forged)
        record = await manager.receive_request(message, type("C", (), {"connection_id": "conn-1"})(), None)  # type: ignore[arg-type]
        with pytest.raises(V20CredManagerError, match="credential request names cred def"):
            await manager.issue_credential(record)
        async with org.profile.session() as session:
            assert await KanonLeafRecord.retrieve(session, record.cred_ex_id) is None
            stored = await V20CredExRecord.retrieve_by_id(session, record.cred_ex_id)
        assert stored.state == V20CredExRecord.STATE_REQUEST_RECEIVED
        assert (await org.service.client.registry_of(objs.cred_def_id))["nextIndex"] == 0
    finally:
        await org.service.close()


@pytest.mark.parametrize(("layer", "status", "reason"), [("org", ARCHIVED, "issuerOrg is ARCHIVED"), ("did", REVOKED, "did is REVOKED")])
async def test_an_archived_or_revoked_issuer_is_refused_before_issuance(
    harness: Harness, layer: str, status: int, reason: str
) -> None:
    org = await new_org(harness, f"Final {layer} {status}")
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        manager = V20CredManager(org.profile)
        message = await request_message(org.profile, objs.cred_def_id, V["holders"][0]["entropy"])
        record = await manager.receive_request(message, type("C", (), {"connection_id": "conn-1"})(), None)  # type: ignore[arg-type]
        (harness.set_org_status if layer == "org" else harness.set_did_status)(org.uuid, status)
        with pytest.raises(V20CredManagerError, match=reason):
            await manager.issue_credential(record)
        async with org.profile.session() as session:
            stored = await V20CredExRecord.retrieve_by_id(session, record.cred_ex_id)
        assert stored.state == V20CredExRecord.STATE_REQUEST_RECEIVED and stored.cred_issue is None
        assert (await leaf_record(org, record.cred_ex_id)).attr_names is None
        assert (await org.service.client.registry_of(objs.cred_def_id))["nextIndex"] == 0
    finally:
        await org.service.close()


@pytest.mark.parametrize("garbage", [2, 100], ids=["blip", "outage"])
async def test_f43_a_garbage_rpc_answer_blocks_issuance_and_a_retry_issues_with_a_leaf(
    harness: Harness, proxy: FaultProxy, monkeypatch: pytest.MonkeyPatch, garbage: int
) -> None:
    monkeypatch.setattr(listener_module, "PREPARE_RETRY_DELAYS_S", (0.1, 0.1))
    org = await new_org(harness, f"F43 garbage rpc {garbage}")
    await org.service.close()
    org.service = harness.service(org.uuid, org.admin, batch_interval_s=3600, rpc_urls=[proxy.url])
    try:
        await approved_did(harness, org)
        objs = await register_objects(org.service, org.profile, org.did)
        manager = V20CredManager(org.profile)
        message = await request_message(org.profile, objs.cred_def_id, V["holders"][0]["entropy"])
        record = await manager.receive_request(message, type("C", (), {"connection_id": "conn-1"})(), None)  # type: ignore[arg-type]
        hits = {"n": 0}

        def garbage_calls(call: dict[str, Any]) -> Optional[web.Response]:
            if call.get("method") == "eth_call" and hits["n"] < garbage:
                hits["n"] += 1
                return html(call)
            return None

        proxy.rule = garbage_calls
        if garbage > 2:
            with pytest.raises(V20CredManagerError, match="pre-issue check failed"):
                await manager.issue_credential(record)
            proxy.rule = None
            assert hits["n"] == 3
            async with org.profile.session() as session:
                stored = await V20CredExRecord.retrieve_by_id(session, record.cred_ex_id)
            assert stored.state == V20CredExRecord.STATE_REQUEST_RECEIVED

        record, _ = await manager.issue_credential(record)
        assert hits["n"] >= 2
        rec = await leaf_record(org, record.cred_ex_id)
        assert rec.state == "queued" and rec.leaf is not None
    finally:
        await org.service.close()


async def test_f43_a_garbage_first_endpoint_fails_over(harness: Harness, proxy: FaultProxy) -> None:
    proxy.rule = lambda call: html(call) if call.get("method") == "eth_call" else None
    service = harness.service(None, None, rpc_urls=[proxy.url, harness.rpc])
    try:
        assert await service.chain.vdr_exists(harness.vdr)
        assert "eth_call" in proxy.seen
    finally:
        await service.close()


async def test_f50_a_holder_edited_schema_id_fails_ver001_on_chain(harness: Harness) -> None:
    rogue = await new_org(harness, "F50 rogue school")
    await approved_did(harness, rogue)
    attrs = ["name", "degree", "year"]
    g_uuid = str(uuid.uuid4())
    governed = build_object_id(harness.did(harness.governance_org_uuid), "SCHEMA", g_uuid)
    harness.gov(
        [{"target": "schemaRegistry", "method": "registerGovernedSchema", "args": [uuid_to_hex16(g_uuid), "StateDiploma", "1.0", attrs]}],
        "F50 governed schema",
    )
    objs = await register_objects(rogue.service, rogue.profile, rogue.did, attr_names=attrs, revocable=False)
    holder = await issue(rogue.profile, objs, {"name": "Mallory", "degree": "PhD", "year": "2026"}, "holder-entropy")
    pres_req = {
        "nonce": generate_nonce(),
        "name": "state diploma",
        "version": "1.0",
        "requested_attributes": {"degree": {"name": "degree", "restrictions": [{"schema_id": governed}]}},
        "requested_predicates": {},
    }
    pres = await present(rogue.service, rogue.profile, objs, holder, pres_req)
    reader = harness.service(None, None)
    verifier = await new_profile()
    bind(verifier, reader)
    try:
        edited = copy.deepcopy(pres)
        edited["identifiers"][0]["schema_id"] = governed
        harness.mine()
        ok, msgs = await verify(verifier, pres_req, edited)
        assert ok is False
        assert any(m.startswith("kanon_ver001::") and "is not the cred def's schema" in m for m in msgs)

        open_req = {**pres_req, "requested_attributes": {"degree": {"name": "degree"}}}
        honest = await present(rogue.service, rogue.profile, objs, holder, open_req)
        harness.mine()
        ok, msgs = await verify(verifier, open_req, honest)
        assert ok is True, msgs
    finally:
        await reader.close()
        await rogue.service.close()


async def test_f5_reads_at_a_head_see_that_block_on_chain(harness: Harness) -> None:
    org = await new_org(harness, "F5 pinned reads")
    await approved_did(harness, org)
    objs = await register_objects(org.service, org.profile, org.did, revocable=False)
    try:
        before = await org.service.client.head()
        harness.set_org_status(org.uuid, REVOKED)
        pinned = await org.service.client.cred_def_authorization(objs.cred_def_id, at=before)
        latest = await org.service.client.cred_def_authorization(objs.cred_def_id)
        assert pinned["authorization"]["issuerOrg"] == "APPROVED" and pinned["authorization"]["authorized"] is True
        assert latest["authorization"]["issuerOrg"] == "REVOKED" and latest["authorization"]["authorized"] is False
        assert await org.service.client.cred_def_schema_id(objs.cred_def_id, at=before) == objs.schema_id
    finally:
        await org.service.close()


async def test_f74_admin_handover_is_offer_then_accept(harness: Harness) -> None:
    org = await new_org(harness, "F74 handover")
    successor = harness.new_account()
    successor_service = harness.service(None, successor)
    try:
        signer = await org.service.signer(org.profile)
        await org.service.client.transfer_admin(signer, successor.address)
        assert await org.service.client.pending_admin(org.uuid) == successor.address
        assert (await org.service.client.get_org(org.uuid))["admin"] == org.admin.address
        await org.service.client.cancel_admin_transfer(signer)
        assert await org.service.client.pending_admin(org.uuid) is None

        await org.service.client.transfer_admin(signer, successor.address)
        await successor_service.client.accept_admin(successor, org.uuid)
        assert (await org.service.client.get_org(org.uuid))["admin"] == successor.address
        assert await org.service.client.pending_admin(org.uuid) is None
    finally:
        await successor_service.close()
        await org.service.close()
