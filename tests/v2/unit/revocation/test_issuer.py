from __future__ import annotations

import asyncio
import json
import re
import uuid
from pathlib import Path
from typing import Any, Optional

import pytest
from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.oob_processor import OobMessageProcessor
from acapy_agent.core.profile import Profile
from acapy_agent.messaging.request_context import RequestContext
from acapy_agent.messaging.responder import MockResponder
from acapy_agent.protocols.issue_credential.v2_0.formats.anoncreds.handler import AnonCredsCredFormatHandler
from acapy_agent.protocols.issue_credential.v2_0.handlers.cred_request_handler import V20CredRequestHandler
from acapy_agent.protocols.issue_credential.v2_0.manager import V20CredManager, V20CredManagerError
from acapy_agent.protocols.issue_credential.v2_0.message_types import CRED_20_ISSUE, CRED_20_OFFER, CRED_20_REQUEST
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_issue import V20CredIssue
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_offer import V20CredOffer
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_problem_report import (
    ProblemReportReason,
    V20CredProblemReport,
)
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_request import V20CredRequest
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord
from acapy_agent.storage.base import BaseStorage
from acapy_agent.tests import mock
from acapy_agent.transport.inbound.receipt import MessageReceipt
from acapy_agent.utils.testing import create_test_profile

from did_kanon.v2_0.client import RevocationEntry
from did_kanon.v2_0.errors import ContractRevert, KanonContractError, KanonInternalError, KanonWriteRejected
from did_kanon.v2_0.revocation import batcher as batcher_module
from did_kanon.v2_0.revocation import listener as listener_module
from did_kanon.v2_0.revocation.batcher import BLOCKED, REGISTRY_FULL, KanonLeafBatcher
from did_kanon.v2_0.revocation.listener import KanonRevocationListener, install_issuer_hooks
from did_kanon.v2_0.revocation.records import RECORD_TYPE, KanonLeafRecord

V: dict[str, Any] = json.loads((Path(__file__).resolve().parents[2] / "data" / "revocation-v2.json").read_text())
CRED_DEF = V["ids"]["credDefId"]
HOLDER = V["holders"][5]


class Tx:
    def __init__(self, n: int) -> None:
        self.tx_hash = f"0x{n:064x}"


class FakeClient:
    def __init__(self) -> None:
        self.revocable: dict[str, Optional[str]] = {CRED_DEF: V["ids"]["revRegDefId"]}
        self.tree: list[int] = []
        self.revoked: set[int] = set()
        self.seen: dict[int, int] = {}
        self.inserts: list[list[int]] = []
        self.revokes: list[list[int]] = []
        self.lose_next_receipt = False
        self.fail_next_insert: Optional[Exception] = None
        self.capacity: Optional[int] = None
        self.next_index: Optional[int] = None
        self.statuses = {
            "issuerOrg": "APPROVED",
            "did": "APPROVED",
            "credDef": "APPROVED",
            "schema": "APPROVED",
            "schemaOwnerOrg": "APPROVED",
        }
        self.vdr_active = True
        self.can_issue = True

    async def revocation_of(self, cred_def_id: str) -> Optional[str]:
        return self.revocable.get(cred_def_id)

    async def cred_def_attr_names(self, cred_def_id: str) -> list[str]:
        return list(V["slots"]["attrNames"])

    async def insert_leaves(self, signer: Any, cred_def_id: str, leaves: list[int]) -> tuple[Tx, dict[int, int]]:
        self.inserts.append(list(leaves))
        if self.fail_next_insert is not None:
            err, self.fail_next_insert = self.fail_next_insert, None
            raise err
        if self.capacity is not None and len(self.tree) + len(leaves) > self.capacity:
            raise KanonContractError(ContractRevert("RegistryFull", (len(self.tree), len(leaves))))
        for leaf in leaves:
            if leaf in self.seen:
                raise KanonContractError(ContractRevert("DuplicateLeaf", (leaf, self.seen[leaf])))
        indices = {}
        for leaf in leaves:
            self.seen[leaf] = len(self.tree)
            indices[leaf] = len(self.tree)
            self.tree.append(leaf)
        if self.lose_next_receipt:
            self.lose_next_receipt = False
            raise KanonInternalError("transaction not mined in time")
        return Tx(len(self.inserts)), indices

    async def registry_of(self, cred_def_id: str) -> dict[str, Any]:
        return {"nextIndex": len(self.tree) if self.next_index is None else self.next_index}

    async def cred_def_authorization(self, cred_def_id: str) -> dict[str, Any]:
        return {"vdr": "testvdr", "vdrActive": self.vdr_active, "authorization": dict(self.statuses)}

    async def get_org(self, org_uuid: str, vdr: Optional[str] = None) -> dict[str, Any]:
        return {"capabilities": {"canIssue": self.can_issue}}

    async def entry_at(self, cred_def_id: str, index: int) -> Optional[RevocationEntry]:
        return RevocationEntry(self.tree[index], 100, 200 if index in self.revoked else None)

    async def leaf_index_of(self, cred_def_id: str, leaf: int) -> Optional[int]:
        return self.seen.get(leaf)

    async def revoke(self, signer: Any, cred_def_id: str, indices: list[int]) -> Tx:
        self.revokes.append(list(indices))
        self.revoked.update(indices)
        return Tx(1000 + len(self.revokes))


class FakeService:
    def __init__(self) -> None:
        self.client = FakeClient()

    async def signer(self, profile: Any) -> str:
        return "signer"


class Env:
    def __init__(self, profile: Profile, service: FakeService, batcher: KanonLeafBatcher, events: list[dict[str, Any]]):
        self.profile, self.service, self.batcher, self.events = profile, service, batcher, events
        self.listener = KanonRevocationListener(service, batcher)  # type: ignore[arg-type]

    @property
    def client(self) -> FakeClient:
        return self.service.client

    async def record(self, cred_ex_id: str) -> KanonLeafRecord:
        async with self.profile.session() as session:
            rec = await KanonLeafRecord.retrieve(session, cred_ex_id)
        assert rec is not None
        return rec


@pytest.fixture
async def env() -> Env:
    profile = await create_test_profile(settings={"wallet.type": "askar-anoncreds"})
    bus = EventBus()
    profile.context.injector.bind_instance(EventBus, bus)
    events: list[dict[str, Any]] = []

    async def on_event(_p: Profile, event: Event) -> None:
        events.append(event.payload)

    bus.subscribe(re.compile("^acapy::webhook::kanon_revocation$"), on_event)
    service = FakeService()
    return Env(profile, service, KanonLeafBatcher(service, interval_s=3600), events)  # type: ignore[arg-type]


def exchange(
    profile: Profile,
    entropy: str,
    cred_def_id: str = CRED_DEF,
    values: Optional[dict[str, Any]] = None,
    requested: Optional[str] = None,
) -> V20CredExRecord:
    handler = AnonCredsCredFormatHandler(profile)
    ofmt, oattach = handler.get_format_data(CRED_20_OFFER, {"cred_def_id": cred_def_id, "nonce": "1"})
    request = {"cred_def_id": cred_def_id if requested is None else requested, "entropy": entropy, "nonce": "1"}
    fmt, attach = handler.get_format_data(CRED_20_REQUEST, request)
    record = V20CredExRecord(
        cred_ex_id=str(uuid.uuid4()),
        connection_id="conn-1",
        role=V20CredExRecord.ROLE_ISSUER,
        state=V20CredExRecord.STATE_REQUEST_RECEIVED,
        cred_offer=V20CredOffer(formats=[ofmt], offers_attach=[oattach]),
        cred_request=V20CredRequest(formats=[fmt], requests_attach=[attach]),
    )
    if values is not None:
        ifmt, iattach = handler.get_format_data(CRED_20_ISSUE, {"cred_def_id": cred_def_id, "values": values})
        record.cred_issue = V20CredIssue(formats=[ifmt], credentials_attach=[iattach])
    return record


async def committed(env: Env, values: Optional[dict[str, Any]] = None) -> V20CredExRecord:
    record = exchange(env.profile, HOLDER["entropy"], values=values or HOLDER["values"])
    await env.listener.on_request_received(env.profile, record)
    return record


async def issued(env: Env, values: Optional[dict[str, Any]] = None) -> V20CredExRecord:
    record = await committed(env, values)
    await env.listener.prepare_issue(env.profile, record)
    await env.listener.on_credential_issued(env.profile, record)
    return record


async def settle_events() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


async def test_request_received_stores_commitment(env: Env) -> None:
    record = await committed(env)
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "committed" and rec.commitment == HOLDER["holderCommit"]
    assert rec.connection_id == "conn-1" and rec.cred_def_id == CRED_DEF


async def test_stock_wallet_is_unbound_and_emits_webhook(env: Env) -> None:
    record = exchange(env.profile, "1234567890")
    await env.listener.on_request_received(env.profile, record)
    await settle_events()
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "unbound" and rec.commitment is None
    assert env.events == [
        {"event": "kanon::revocation::unbound", "cred_ex_id": record.cred_ex_id, "connection_id": "conn-1", "cred_def_id": CRED_DEF}
    ]
    await env.listener.on_credential_issued(env.profile, exchange(env.profile, "x", values=HOLDER["values"]))
    assert (await env.record(record.cred_ex_id)).leaf is None


@pytest.mark.parametrize("cred_def_id", [CRED_DEF.replace("62c1c4a9", "05d74a90"), "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"])
async def test_non_revocable_and_other_methods_are_ignored(env: Env, cred_def_id: str) -> None:
    env.client.revocable[CRED_DEF.replace("62c1c4a9", "05d74a90")] = None
    record = exchange(env.profile, HOLDER["entropy"], cred_def_id=cred_def_id)
    await env.listener.on_request_received(env.profile, record)
    async with env.profile.session() as session:
        assert await KanonLeafRecord.retrieve(session, record.cred_ex_id) is None


async def test_issued_builds_the_vector_leaf_and_batcher_inserts_it(env: Env) -> None:
    record = await issued(env)
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "queued" and rec.leaf == HOLDER["leaf"]
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    await settle_events()
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "active" and rec.index == 0 and rec.txs == [Tx(1).tx_hash]
    assert env.client.inserts == [[int(HOLDER["leaf"])]]
    assert env.events == [{"event": "kanon::revocation::registered", "cred_ex_id": record.cred_ex_id, "index": 0, "tx": Tx(1).tx_hash}]


async def test_issued_values_that_do_not_match_the_schema_leave_an_error(env: Env) -> None:
    values = {k: v for k, v in HOLDER["values"].items() if k != "gpa"}
    record = await issued(env, values)
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "committed" and rec.leaf is None and rec.error and "schema" in rec.error


async def test_retry_after_lost_receipt_marks_the_existing_index(env: Env) -> None:
    first = await issued(env)
    second = await issued(env, {**HOLDER["values"], "gpa": {"raw": "351", "encoded": "351"}})
    env.client.lose_next_receipt = True
    assert await env.batcher.flush(env.profile, CRED_DEF) == 2
    assert (await env.record(first.cred_ex_id)).state == "queued"
    assert len(env.client.tree) == 2

    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    a, b = await env.record(first.cred_ex_id), await env.record(second.cred_ex_id)
    assert (a.state, b.state) == ("active", "active") and {a.index, b.index} == {0, 1}
    assert len(env.client.tree) == 2
    assert env.client.tree[int(str(a.index))] == int(str(a.leaf)) and env.client.tree[int(str(b.index))] == int(str(b.leaf))


async def test_failed_insert_stays_queued(env: Env) -> None:
    record = await issued(env)
    env.client.fail_next_insert = KanonContractError(ContractRevert("EnforcedPause", ()))
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    blocked = await env.record(record.cred_ex_id)
    assert blocked.state == "queued" and blocked.error and "EnforcedPause" in blocked.error
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    landed = await env.record(record.cred_ex_id)
    assert (landed.state, landed.error) == ("active", None)


async def test_duplicate_leaf_is_marked_active_and_a_revoke_still_goes_out(env: Env) -> None:
    record = await issued(env)
    leaf = int(HOLDER["leaf"])
    env.client.seen[leaf] = 0
    env.client.tree.append(leaf)
    await env.batcher.flush(env.profile, CRED_DEF)
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.index) == ("active", 0)
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert env.client.revokes == [[0]]


async def test_a_stale_leaf_read_after_duplicate_leaf_never_marks_a_live_leaf_revoked(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = await issued(env)
    env.client.lose_next_receipt = True
    await env.batcher.flush(env.profile, CRED_DEF)

    async def lagging(cred_def_id: str, index: int) -> None:
        return None

    monkeypatch.setattr(env.client, "entry_at", lagging)
    await env.batcher.flush(env.profile, CRED_DEF)
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.index, rec.insert_unconfirmed) == ("active", 0, False)
    assert env.client.tree == [int(HOLDER["leaf"])] and env.client.revokes == []
    monkeypatch.undo()
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_revoke_active_by_cred_ex_id(env: Env) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    out = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert [r.state for r in out] == ["revoked"]
    assert env.client.revokes == [[0]] and env.client.revoked == {0}
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "revoked" and rec.txs[-1] == Tx(1001).tx_hash
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert env.client.revokes == [[0]]


async def test_revoking_a_queued_leaf_drops_it(env: Env) -> None:
    record = await issued(env)
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (await env.record(record.cred_ex_id)).state == "revoked"
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    assert env.client.inserts == [] and env.client.revokes == []


async def test_cli1_revoke_after_a_lost_receipt_revokes_the_on_chain_leaf(env: Env) -> None:
    record = await issued(env)
    env.client.lose_next_receipt = True
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    assert (await env.record(record.cred_ex_id)).state == "queued" and env.client.tree == [int(HOLDER["leaf"])]
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", 0)
    assert env.client.revokes == [[0]] and env.client.revoked == {0}
    assert len(env.client.inserts) == 1
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0


async def test_cli1_revoke_after_an_unsent_insert_inserts_then_revokes(env: Env) -> None:
    record = await issued(env)
    env.client.fail_next_insert = KanonInternalError("connection reset")
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    assert env.client.tree == []
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", 0)
    assert env.client.revoked == {0} and env.client.revokes == [[0]]


async def test_cli1_revoke_while_inserts_are_refused_still_revokes_a_landed_leaf(env: Env) -> None:
    first, second = await issued(env), await issued(env, {**HOLDER["values"], "gpa": {"raw": "351", "encoded": "351"}})
    env.client.lose_next_receipt = True
    await env.batcher.flush(env.profile, CRED_DEF)
    leaf_of = {r.cred_ex_id: int(str((await env.record(r.cred_ex_id)).leaf)) for r in (first, second)}
    landed, unsent = (first, second) if env.client.tree[0] == leaf_of[first.cred_ex_id] else (second, first)
    env.client.seen.pop(leaf_of[unsent.cred_ex_id])
    env.client.tree = env.client.tree[:1]
    env.client.fail_next_insert = KanonContractError(ContractRevert("OrgNotApproved", ()))
    out = await env.batcher.revoke_cred_exs(env.profile, [landed.cred_ex_id, unsent.cred_ex_id])
    assert [(r.state, r.index) for r in out] == [("revoked", 0), ("revoked", None)]
    assert env.client.revokes == [[0]] and env.client.revoked == {0}
    blocked = await env.record(unsent.cred_ex_id)
    assert (blocked.insert_unconfirmed, blocked.error) == (True, BLOCKED)


async def lost_and_pending(env: Env) -> tuple[V20CredExRecord, list[int]]:
    """Issue one credential whose insert is sent but its receipt lost, with the tx still in the mempool."""
    record = await issued(env)
    pending: list[int] = []

    async def lost(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        env.client.inserts.append(list(leaves))
        pending.extend(leaves)
        raise KanonInternalError("transaction 0xaa not mined in time")

    env.client.insert_leaves = lost  # type: ignore[method-assign]
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    del env.client.insert_leaves
    return record, pending


def land(env: Env, leaves: list[int]) -> None:
    for leaf in leaves:
        env.client.seen[leaf] = len(env.client.tree)
        env.client.tree.append(leaf)


async def test_a_pending_insert_that_lands_in_the_revoke_insert_block_still_gets_revoked(env: Env) -> None:
    record, pending = await lost_and_pending(env)

    async def same_block(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        del env.client.insert_leaves
        land(env, pending)
        raise KanonContractError(None, "KanonRevocationRegistry.insertLeaves reverted on chain")

    env.client.insert_leaves = same_block  # type: ignore[method-assign]
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index, out.insert_unconfirmed) == ("revoked", 0, False)
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_a_pending_insert_that_lands_after_a_refused_revoke_is_revoked_on_retry(env: Env) -> None:
    record, pending = await lost_and_pending(env)
    env.client.fail_next_insert = KanonContractError(ContractRevert("OrgNotApproved", (b"\x00" * 16,)))
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index, out.insert_unconfirmed, out.error) == ("revoked", None, True, BLOCKED)
    assert env.client.revokes == []

    land(env, pending)
    (again,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (again.state, again.index, again.insert_unconfirmed, again.error) == ("revoked", 0, False, None)
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_a_refused_insert_is_not_unconfirmed(env: Env) -> None:
    record = await issued(env)
    env.client.fail_next_insert = KanonContractError(ContractRevert("EnforcedPause", ()))
    await env.batcher.flush(env.profile, CRED_DEF)
    assert (await env.record(record.cred_ex_id)).insert_unconfirmed is False
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert env.client.inserts == [[int(HOLDER["leaf"])]] and env.client.revokes == []


async def test_revoked_before_issue_never_gets_a_leaf(env: Env) -> None:
    record = await committed(env)
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    await env.listener.on_credential_issued(env.profile, record)
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "revoked" and rec.leaf is None


async def test_revoke_unknown_cred_ex_id_sends_nothing(env: Env) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    with pytest.raises(Exception, match="no Kanon revocation record"):
        await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id, "nope"])
    assert env.client.revokes == []


async def test_revoke_indices_chunks_by_max_revoke(env: Env) -> None:
    env.client.tree = list(range(1, 41))
    txs = await env.batcher.revoke_indices(env.profile, CRED_DEF, list(range(33)) + [5])
    assert [len(c) for c in env.client.revokes] == [32, 1]
    assert len(txs) == 2


async def test_revoke_indices_marks_records(env: Env) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    await env.batcher.revoke_indices(env.profile, CRED_DEF, [0])
    assert (await env.record(record.cred_ex_id)).state == "revoked"


async def test_timer_flushes_queue(env: Env) -> None:
    batcher = KanonLeafBatcher(env.service, interval_s=0.05)  # type: ignore[arg-type]
    listener = KanonRevocationListener(env.service, batcher)  # type: ignore[arg-type]
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    await listener.on_request_received(env.profile, record)
    await listener.prepare_issue(env.profile, record)
    await listener.on_credential_issued(env.profile, record)
    for _ in range(50):
        if (await env.record(record.cred_ex_id)).state == "active":
            break
        await asyncio.sleep(0.02)
    assert (await env.record(record.cred_ex_id)).state == "active"
    await batcher.close()


async def test_flush_at_count_wakes_batcher(env: Env) -> None:
    batcher = KanonLeafBatcher(env.service, interval_s=3600, flush_at=2)  # type: ignore[arg-type]
    listener = KanonRevocationListener(env.service, batcher)  # type: ignore[arg-type]
    records = []
    for gpa in ("350", "351"):
        record = exchange(env.profile, HOLDER["entropy"], values={**HOLDER["values"], "gpa": {"raw": gpa, "encoded": gpa}})
        await listener.on_request_received(env.profile, record)
        await listener.prepare_issue(env.profile, record)
        await listener.on_credential_issued(env.profile, record)
        records.append(record)
    for _ in range(50):
        if env.client.inserts:
            break
        await asyncio.sleep(0.02)
    assert [len(i) for i in env.client.inserts] == [2]
    await batcher.close()


async def test_issuer_hooks_wrap_the_manager(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])

    async def receive(self: Any, *args: Any, **kwargs: Any) -> V20CredExRecord:
        return record

    async def issue(self: Any, *args: Any, **kwargs: Any) -> tuple[V20CredExRecord, str]:
        return record, "message"

    async def boom(profile: Profile, rec: V20CredExRecord) -> None:
        raise RuntimeError("listener bug")

    monkeypatch.setattr(V20CredManager, "receive_request", receive)
    monkeypatch.setattr(V20CredManager, "issue_credential", issue)
    install_issuer_hooks(lambda profile: env.listener)
    manager = V20CredManager(env.profile)
    assert await manager.receive_request(None, None, None) is record  # type: ignore[arg-type]
    assert (await env.record(record.cred_ex_id)).state == "committed"
    assert await manager.issue_credential(record) == (record, "message")
    assert (await env.record(record.cred_ex_id)).state == "queued"

    monkeypatch.setattr(env.listener, "on_request_received", boom)
    assert await manager.receive_request(None, None, None) is record  # type: ignore[arg-type]
    install_issuer_hooks(lambda profile: env.listener)
    assert getattr(V20CredManager.receive_request, listener_module._PATCH_FLAG)


def hooked_manager(env: Env, monkeypatch: pytest.MonkeyPatch, record: V20CredExRecord) -> tuple[V20CredManager, list[int]]:
    issued_calls: list[int] = []
    monkeypatch.setattr(listener_module, "PREPARE_RETRY_DELAYS_S", (0, 0))

    async def receive(self: Any, *args: Any, **kwargs: Any) -> V20CredExRecord:
        return record

    async def issue(self: Any, *args: Any, **kwargs: Any) -> tuple[V20CredExRecord, str]:
        issued_calls.append(1)
        return record, "message"

    monkeypatch.setattr(V20CredManager, "receive_request", receive)
    monkeypatch.setattr(V20CredManager, "issue_credential", issue)
    install_issuer_hooks(lambda profile: env.listener)
    return V20CredManager(env.profile), issued_calls


async def test_cli3_rpc_down_blocks_issue_until_the_chain_answers(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    healthy = env.client.revocation_of

    async def down(cred_def_id: str) -> Optional[str]:
        raise KanonInternalError("rpc down")

    monkeypatch.setattr(env.client, "revocation_of", down)
    assert await manager.receive_request(None, None, None) is record  # type: ignore[arg-type]
    with pytest.raises(V20CredManagerError, match="pre-issue check failed: rpc down"):
        await manager.issue_credential(record)
    await settle_events()
    assert issued_calls == []
    assert env.events == [{"event": "kanon::revocation::failed", "cred_ex_id": record.cred_ex_id, "error": "rpc down"}]

    monkeypatch.setattr(env.client, "revocation_of", healthy)
    assert await manager.issue_credential(record) == (record, "message")
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "queued" and rec.leaf == HOLDER["leaf"]


async def test_cli3_attr_names_read_failure_blocks_issue(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    healthy = env.client.cred_def_attr_names

    async def down(cred_def_id: str) -> list[str]:
        raise KanonInternalError("rpc down")

    assert await manager.receive_request(None, None, None) is record  # type: ignore[arg-type]
    monkeypatch.setattr(env.client, "cred_def_attr_names", down)
    with pytest.raises(V20CredManagerError):
        await manager.issue_credential(record)
    assert issued_calls == [] and (await env.record(record.cred_ex_id)).state == "committed"

    monkeypatch.setattr(env.client, "cred_def_attr_names", healthy)
    await manager.issue_credential(record)
    assert (await env.record(record.cred_ex_id)).state == "queued"


@pytest.mark.parametrize("revocable", [True, False])
@pytest.mark.parametrize(
    ("attr", "value", "reason"),
    [
        ("issuerOrg", "ARCHIVED", "issuerOrg is ARCHIVED"),
        ("issuerOrg", "REVOKED", "issuerOrg is REVOKED"),
        ("did", "REVOKED", "did is REVOKED"),
        ("did", "ARCHIVED", "did is ARCHIVED"),
        ("credDef", "ARCHIVED", "credDef is ARCHIVED"),
        ("credDef", "REVOKED", "credDef is REVOKED"),
        ("schema", "REVOKED", "schema is REVOKED"),
        ("schemaOwnerOrg", "REVOKED", "schemaOwnerOrg is REVOKED"),
        ("vdr_active", False, "VDR testvdr is not active"),
        ("can_issue", False, "lacks canIssue"),
    ],
)
async def test_an_issuer_that_can_no_longer_issue_abandons_the_exchange(
    env: Env, monkeypatch: pytest.MonkeyPatch, revocable: bool, attr: str, value: Any, reason: str
) -> None:
    if not revocable:
        env.client.revocable[CRED_DEF] = None
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    if attr in env.client.statuses:
        env.client.statuses[attr] = value
    else:
        setattr(env.client, attr, value)
    with pytest.raises(V20CredManagerError, match=reason):
        await manager.issue_credential(record)
    await settle_events()
    assert issued_calls == [] and env.client.inserts == []
    assert [(e["event"], reason in e["error"]) for e in env.events] == [("kanon::revocation::failed", True)]
    async with env.profile.session() as session:
        leaf = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
    if revocable:
        assert leaf is not None and (leaf.state, leaf.attr_names) == ("committed", None)
    else:
        assert leaf is None


@pytest.mark.parametrize("part", ["issuerOrg", "did", "credDef"])
async def test_a_suspended_issuer_cannot_issue_a_non_revocable_credential(
    env: Env, monkeypatch: pytest.MonkeyPatch, part: str
) -> None:
    env.client.revocable[CRED_DEF] = None
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    env.client.statuses[part] = "SUSPENDED"
    with pytest.raises(V20CredManagerError, match=f"can no longer issue: {part} is SUSPENDED"):
        await manager.issue_credential(record)
    await settle_events()
    assert issued_calls == [] and [e["event"] for e in env.events] == ["kanon::revocation::failed"]

    env.client.statuses[part] = "APPROVED"
    assert await manager.issue_credential(record) == (record, "message")
    assert issued_calls == [1]


@pytest.mark.parametrize("part", ["issuerOrg", "did", "credDef"])
async def test_a_suspended_issuer_still_issues_and_its_leaf_waits(
    env: Env, monkeypatch: pytest.MonkeyPatch, part: str
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    env.client.statuses[part] = "SUSPENDED"
    assert await manager.issue_credential(record) == (record, "message")
    assert issued_calls == [1]
    assert (await env.record(record.cred_ex_id)).state == "queued"


@pytest.mark.parametrize("part", ["schema", "schemaOwnerOrg"])
@pytest.mark.parametrize("status", ["SUSPENDED", "ARCHIVED"])
async def test_a_schema_layer_that_can_still_verify_does_not_stop_issuance(
    env: Env, monkeypatch: pytest.MonkeyPatch, part: str, status: str
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    env.client.statuses[part] = status
    assert await manager.issue_credential(record) == (record, "message")
    assert issued_calls == [1]


def slow_inserts(env: Env, seconds: float) -> None:
    original = env.client.insert_leaves

    async def slow(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        await asyncio.sleep(seconds)
        return await original(signer, cred_def_id, leaves)

    env.client.insert_leaves = slow  # type: ignore[method-assign]


SECOND = {**HOLDER["values"], "gpa": {"raw": "351", "encoded": "351"}}


async def test_a_leaf_queued_during_an_in_flight_insert_waits_for_nothing_and_still_lands(env: Env) -> None:
    batcher = KanonLeafBatcher(env.service, interval_s=0.05)  # type: ignore[arg-type]
    env.listener = KanonRevocationListener(env.service, batcher)  # type: ignore[arg-type]
    first = await issued(env)
    slow_inserts(env, 0.4)
    for _ in range(50):
        if (await env.record(first.cred_ex_id)).insert_unconfirmed:
            break
        await asyncio.sleep(0.01)
    started = asyncio.get_running_loop().time()
    second = await issued(env, SECOND)
    assert asyncio.get_running_loop().time() - started < 0.2
    assert (await env.record(second.cred_ex_id)).state == "queued" and env.client.inserts == []
    for _ in range(100):
        if (await env.record(second.cred_ex_id)).state == "active" and not batcher._tasks:
            break
        await asyncio.sleep(0.02)
    a, b = await env.record(first.cred_ex_id), await env.record(second.cred_ex_id)
    assert (a.state, b.state) == ("active", "active") and len(env.client.inserts) == 2
    assert not batcher._tasks
    await batcher.close()


async def test_a_revoke_while_the_insert_is_in_flight_revokes_the_leaf(env: Env) -> None:
    record = await issued(env)
    slow_inserts(env, 0.3)
    flush = asyncio.create_task(env.batcher.flush(env.profile, CRED_DEF))
    await asyncio.sleep(0.05)
    assert (await env.record(record.cred_ex_id)).insert_unconfirmed is True
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    await flush
    rec = await env.record(record.cred_ex_id)
    assert (out.state, rec.state, rec.index) == ("revoked", "revoked", 0)
    assert env.client.revoked == {0} and env.client.revokes == [[0]]


async def test_two_flushes_of_one_cred_def_never_send_the_same_batch(env: Env) -> None:
    await issued(env)
    slow_inserts(env, 0.2)
    assert sorted(await asyncio.gather(*(env.batcher.flush(env.profile, CRED_DEF) for _ in range(2)))) == [0, 0]
    assert env.client.inserts == [[int(HOLDER["leaf"])]]


def refuse_inserts(env: Env, name: str = "OrgNotApproved") -> list[float]:
    attempts: list[float] = []

    async def refused(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        attempts.append(asyncio.get_running_loop().time())
        raise KanonContractError(ContractRevert(name, (b"\x00" * 16,)))

    env.client.insert_leaves = refused  # type: ignore[method-assign]
    return attempts


async def test_refused_inserts_back_off_and_recover_once_inserts_work(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(batcher_module, "MAX_BACKOFF_S", 0.16)
    record = await issued(env)
    env.client.statuses["issuerOrg"] = "SUSPENDED"
    attempts = refuse_inserts(env)
    batcher = KanonLeafBatcher(env.service, interval_s=0.01)  # type: ignore[arg-type]
    batcher.enqueue(env.profile, CRED_DEF)
    await asyncio.sleep(0.6)
    gaps = [b - a for a, b in zip(attempts, attempts[1:])]
    assert 3 <= len(attempts) <= 8 and gaps[0] < gaps[2] and max(gaps) < 0.3
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error_kind, rec.insert_unconfirmed) == ("queued", "refused", False)

    del env.client.insert_leaves
    for _ in range(50):
        if (await env.record(record.cred_ex_id)).state == "active":
            break
        await asyncio.sleep(0.02)
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error, rec.error_kind) == ("active", None, None)
    assert not batcher._tasks
    await batcher.close()


@pytest.mark.parametrize("part", ["issuerOrg", "did", "credDef"])
async def test_a_final_status_refusal_fails_the_leaves_once_and_ends_the_task(env: Env, part: str) -> None:
    record = await issued(env)
    env.client.statuses[part] = "REVOKED"
    attempts = refuse_inserts(env, {"issuerOrg": "OrgNotApproved", "did": "DidNotApproved", "credDef": "CredDefNotApproved"}[part])
    batcher = KanonLeafBatcher(env.service, interval_s=0.01)  # type: ignore[arg-type]
    batcher.enqueue(env.profile, CRED_DEF)
    await asyncio.sleep(0.2)
    assert len(attempts) == 1 and not batcher._tasks
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error_kind, rec.insert_unconfirmed) == ("failed", "refused", False)
    await settle_events()
    assert [e["event"] for e in env.events] == ["kanon::revocation::failed"]
    await batcher.close()

    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", None) and env.client.revokes == []


@pytest.mark.parametrize("part", ["schema", "schemaOwnerOrg"])
async def test_a_refused_insert_under_a_revoked_schema_layer_fails_for_good(env: Env, part: str) -> None:
    record = await issued(env)
    env.client.statuses["issuerOrg"] = "SUSPENDED"
    env.client.statuses[part] = "REVOKED"
    attempts = refuse_inserts(env)
    batcher = KanonLeafBatcher(env.service, interval_s=0.01)  # type: ignore[arg-type]
    batcher.enqueue(env.profile, CRED_DEF)
    await asyncio.sleep(0.2)
    assert len(attempts) == 1 and not batcher._tasks
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error_kind) == ("failed", "refused") and "can never pass" in str(rec.error)
    await batcher.close()


async def test_a_full_registry_takes_what_fits_and_fails_the_rest(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(batcher_module, "CAPACITY", 1)
    env.client.capacity = 1
    first, second = await issued(env), await issued(env, SECOND)
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    states = {r.cred_ex_id: (await env.record(r.cred_ex_id)).state for r in (first, second)}
    assert sorted(states.values()) == ["active", "queued"] and len(env.client.tree) == 1
    left = next(i for i, s in states.items() if s == "queued")
    assert (await env.record(left)).insert_unconfirmed is False

    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    rec = await env.record(left)
    assert (rec.state, rec.error) == ("failed", REGISTRY_FULL)
    await settle_events()
    assert {"event": "kanon::revocation::failed", "cred_ex_id": left, "error": REGISTRY_FULL} in env.events


async def test_a_final_refusal_keeps_a_leaf_that_an_earlier_send_put_on_chain(env: Env) -> None:
    record = await issued(env)
    env.client.lose_next_receipt = True
    await env.batcher.flush(env.profile, CRED_DEF)
    env.client.statuses["issuerOrg"] = "REVOKED"
    env.client.fail_next_insert = KanonContractError(ContractRevert("OrgNotApproved", (b"\x00" * 16,)))
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.index, rec.insert_unconfirmed) == ("active", 0, False)


async def test_an_rpc_error_on_insert_is_transient_and_a_refusal_is_not(env: Env) -> None:
    record = await issued(env)
    env.client.fail_next_insert = KanonInternalError("connection reset")
    await env.batcher.flush(env.profile, CRED_DEF)
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error_kind, rec.insert_unconfirmed) == ("queued", "transient", True)
    assert rec.error and rec.error.startswith("leaf insert failed")
    env.client.fail_next_insert = KanonContractError(ContractRevert("EnforcedPause", ()))
    await env.batcher.flush(env.profile, CRED_DEF)
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.error_kind) == ("queued", "refused")
    assert rec.error and rec.error.startswith("leaf insert refused")


async def test_issuance_is_refused_once_the_registry_and_its_backlog_are_full(env: Env) -> None:
    await issued(env)
    env.client.next_index = batcher_module.CAPACITY - 2
    second = await issued(env, SECOND)
    assert (await env.record(second.cred_ex_id)).state == "queued"
    third = await committed(env, {**HOLDER["values"], "gpa": {"raw": "352", "encoded": "352"}})
    with pytest.raises(KanonWriteRejected, match="registry full"):
        await env.listener.prepare_issue(env.profile, third)
    assert (await env.record(third.cred_ex_id)).attr_names is None


async def test_an_rpc_blip_before_issue_is_retried(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    healthy = env.client.revocation_of
    failures = [KanonInternalError("rpc down"), KanonInternalError("rpc down")]

    async def flaky(cred_def_id: str) -> Optional[str]:
        if failures:
            raise failures.pop()
        return await healthy(cred_def_id)

    monkeypatch.setattr(env.client, "revocation_of", flaky)
    assert await manager.issue_credential(record) == (record, "message")
    assert issued_calls == [1] and (await env.record(record.cred_ex_id)).state == "queued"


async def test_auto_issue_abandons_the_exchange_with_a_problem_report_when_the_chain_is_down(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    record.auto_issue, record._new_with_id = True, True
    async with env.profile.session() as session:
        await record.save(session)
    _manager, issued_calls = hooked_manager(env, monkeypatch, record)

    async def down(cred_def_id: str) -> Optional[str]:
        raise KanonInternalError("rpc down")

    monkeypatch.setattr(env.client, "revocation_of", down)
    context = RequestContext.test_context(env.profile)
    context.message_receipt = MessageReceipt()
    context.connection_record = mock.MagicMock()
    context.connection_ready = True
    context.message = V20CredRequest()
    oob = mock.MagicMock(OobMessageProcessor, autospec=True)
    oob.find_oob_record_for_inbound_message = mock.CoroutineMock(return_value=None)
    context.injector.bind_instance(OobMessageProcessor, oob)
    responder = MockResponder()
    await V20CredRequestHandler().handle(context, responder)

    assert issued_calls == []
    async with env.profile.session() as session:
        raw = await session.inject(BaseStorage).get_record(V20CredExRecord.RECORD_TYPE, record.cred_ex_id)
    stored = json.loads(raw.value)
    assert stored["state"] == V20CredExRecord.STATE_ABANDONED
    assert "pre-issue check failed: rpc down" in stored["error_msg"]
    ((message, _target),) = responder.messages
    assert isinstance(message, V20CredProblemReport)
    assert message.description["code"] == ProblemReportReason.ISSUANCE_ABANDONED.value


async def test_a_record_written_by_a_newer_build_still_loads(env: Env) -> None:
    record = await issued(env)
    async with env.profile.session() as session:
        storage = session.inject(BaseStorage)
        stored = await storage.get_record(RECORD_TYPE, record.cred_ex_id)
        await storage.update_record(stored, json.dumps({**json.loads(stored.value), "added_later": 1}), stored.tags)
        (queued,) = await KanonLeafRecord.query(session, state="queued")
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, queued.cred_ex_id) == ("queued", record.cred_ex_id)
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0
    assert (await env.record(record.cred_ex_id)).state == "active"
