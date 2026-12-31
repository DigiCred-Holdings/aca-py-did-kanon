from __future__ import annotations

import asyncio
import json
from typing import Any, Optional, cast

import pytest
from acapy_agent.protocols.issue_credential.v2_0.manager import V20CredManagerError
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord
from acapy_agent.storage.error import StorageNotFoundError
from web3.exceptions import Web3RPCError
from web3.types import RPCResponse

from did_kanon.v2_0.errors import KanonWriteRejected
from did_kanon.v2_0.revocation.batcher import BLOCKED, KanonLeafBatcher
from did_kanon.v2_0.revocation.listener import KanonRevocationListener
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from tests.v2.unit.revocation.test_issuer import (
    CRED_DEF,
    HOLDER,
    Env,
    Tx,
    exchange,
    hooked_manager,
    issued,
    settle_events,
)

OTHER_VALUES = {**HOLDER["values"], "gpa": {"raw": "351", "encoded": "351"}}


def rpc_error() -> Web3RPCError:
    return Web3RPCError("{'code': -32603, 'message': 'Internal error'}", rpc_response=cast(RPCResponse, {"error": {"code": -32603}}))


class HeldInsert:
    """insert_leaves that lands the leaves on the fake chain, then hangs like a receipt poll that never ends."""

    def __init__(self, env: Env) -> None:
        self.env = env
        self.sent = asyncio.Event()
        self.release = asyncio.Event()
        self.original = env.client.insert_leaves

    async def __call__(self, signer: Any, cred_def_id: str, leaves: list[int]) -> tuple[Tx, dict[int, int]]:
        env = self.env
        env.client.insert_leaves = self.original  # type: ignore[method-assign]
        result = await self.original(signer, cred_def_id, leaves)
        self.sent.set()
        await self.release.wait()
        return result


async def test_f41_raw_rpc_error_after_a_mined_insert_still_lets_revoke_reach_the_leaf(env: Env) -> None:
    record = await issued(env)
    original = env.client.insert_leaves

    async def mined_then_rpc_error(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        await original(signer, cred_def_id, leaves)
        raise rpc_error()

    env.client.insert_leaves = mined_then_rpc_error  # type: ignore[method-assign]
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.insert_unconfirmed) == ("queued", True)
    assert env.client.tree == [int(HOLDER["leaf"])]

    env.client.insert_leaves = original  # type: ignore[method-assign]
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", 0) and out.txs
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_f41_a_flush_cancelled_after_the_send_leaves_the_record_flagged(env: Env) -> None:
    record = await issued(env)
    held = HeldInsert(env)
    env.client.insert_leaves = held  # type: ignore[method-assign]
    task = asyncio.create_task(env.batcher.flush(env.profile, CRED_DEF))
    await held.sent.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.insert_unconfirmed) == ("queued", True)

    restarted = KanonLeafBatcher(env.service, interval_s=3600)  # type: ignore[arg-type]
    (out,) = await restarted.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", 0)
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_f41_an_unflagged_queued_leaf_found_on_chain_is_revoked_too(env: Env) -> None:
    record = await issued(env)
    leaf = int(HOLDER["leaf"])
    env.client.seen[leaf] = 0
    env.client.tree.append(leaf)
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert (out.state, out.index) == ("revoked", 0)
    assert env.client.revokes == [[0]] and env.client.inserts == []


async def test_f42_a_revoke_from_another_writer_during_the_receipt_wait_is_kept_and_sent(env: Env) -> None:
    record = await issued(env)
    replica2 = KanonLeafBatcher(env.service, interval_s=3600)  # type: ignore[arg-type]
    held = HeldInsert(env)
    env.client.insert_leaves = held  # type: ignore[method-assign]
    flush = asyncio.create_task(replica2.flush(env.profile, CRED_DEF))
    await held.sent.wait()

    (revoked,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert revoked.state == "revoked"
    held.release.set()
    await flush
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.index) == ("revoked", 0)
    assert env.client.revoked == {0}


async def test_f42_settle_never_turns_a_revoked_record_active(env: Env) -> None:
    record = await issued(env)
    held = HeldInsert(env)
    env.client.insert_leaves = held  # type: ignore[method-assign]
    flush = asyncio.create_task(env.batcher.flush(env.profile, CRED_DEF))
    await held.sent.wait()
    async with env.profile.session() as session:
        rec = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
        assert rec is not None
        rec.state, rec.insert_unconfirmed = "revoked", False
        await rec.save(session)
    held.release.set()
    await flush
    rec = await env.record(record.cred_ex_id)
    assert (rec.state, rec.index, rec.error) == ("revoked", 0, None)
    assert env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_f42_a_late_leaf_whose_revoke_failed_is_revoked_on_retry(env: Env) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    async with env.profile.session() as session:
        rec = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
        assert rec is not None
        rec.state = "revoked"
        await rec.save(session)
    assert env.client.tree == [int(HOLDER["leaf"])]
    (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert out.state == "revoked" and env.client.revokes == [[0]] and env.client.revoked == {0}


async def test_f44_raw_error_keeps_the_batcher_task_alive_and_it_retries(env: Env) -> None:
    batcher = KanonLeafBatcher(env.service, interval_s=0.05)  # type: ignore[arg-type]
    listener = KanonRevocationListener(env.service, batcher)  # type: ignore[arg-type]
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    env.client.fail_next_insert = rpc_error()
    await listener.on_request_received(env.profile, record)
    await listener.prepare_issue(env.profile, record)
    await listener.on_credential_issued(env.profile, record)
    for _ in range(100):
        if (await env.record(record.cred_ex_id)).state == "active":
            break
        await asyncio.sleep(0.02)
    assert (await env.record(record.cred_ex_id)).state == "active"
    assert len(env.client.inserts) == 2
    await batcher.close()


async def test_f44_restart_resumes_queued_leaves_without_a_new_issuance(env: Env) -> None:
    records = [await issued(env), await issued(env, OTHER_VALUES)]
    await env.batcher.close()
    batcher = KanonLeafBatcher(env.service, interval_s=0.05)  # type: ignore[arg-type]
    listener = KanonRevocationListener(env.service, batcher)  # type: ignore[arg-type]
    assert await listener.resume(env.profile) == {"queued": 2, "cred_defs": 1, "rebuilt": 0}
    for _ in range(100):
        states = [(await env.record(r.cred_ex_id)).state for r in records]
        if states == ["active", "active"]:
            break
        await asyncio.sleep(0.02)
    assert states == ["active", "active"] and [len(i) for i in env.client.inserts] == [2]
    await batcher.close()


async def test_f44_resume_builds_the_leaf_of_a_credential_issued_before_a_crash(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])

    async def stored(session: Any, cred_ex_id: str) -> V20CredExRecord:
        if cred_ex_id != record.cred_ex_id:
            raise StorageNotFoundError(cred_ex_id)
        return record

    monkeypatch.setattr(V20CredExRecord, "retrieve_by_id", stored)
    await env.listener.on_request_received(env.profile, record)
    await env.listener.prepare_issue(env.profile, record)
    assert (await env.record(record.cred_ex_id)).state == "committed"
    assert (await env.listener.resume(env.profile))["rebuilt"] == 1
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "queued" and rec.leaf == HOLDER["leaf"]


async def test_f44_resume_reports_a_committed_leaf_whose_exchange_is_gone(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    await env.listener.on_request_received(env.profile, record)
    await env.listener.prepare_issue(env.profile, record)

    async def gone(session: Any, cred_ex_id: str) -> V20CredExRecord:
        raise StorageNotFoundError(cred_ex_id)

    monkeypatch.setattr(V20CredExRecord, "retrieve_by_id", gone)
    env.events.clear()
    assert (await env.listener.resume(env.profile))["rebuilt"] == 0
    await settle_events()
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "committed" and rec.error is not None and "exchange is gone" in rec.error
    assert env.events == [{"event": "kanon::revocation::failed", "cred_ex_id": record.cred_ex_id, "error": rec.error}]
    await env.listener.resume(env.profile)
    await settle_events()
    assert len(env.events) == 1


async def test_a_revoke_while_the_issue_is_prepared_stays_revoked(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    await env.listener.on_request_received(env.profile, record)
    read_names = env.client.cred_def_attr_names

    async def revoked_meanwhile(cred_def_id: str) -> Any:
        await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
        return await read_names(cred_def_id)

    monkeypatch.setattr(env.client, "cred_def_attr_names", revoked_meanwhile)
    with pytest.raises(KanonWriteRejected, match="is revoked"):
        await env.listener.prepare_issue(env.profile, record)
    await env.listener.on_credential_issued(env.profile, record)
    await env.batcher.flush(env.profile, CRED_DEF)
    assert (await env.record(record.cred_ex_id)).state == "revoked" and env.client.inserts == []


@pytest.mark.parametrize("during_prepare", [True, False])
async def test_a_credential_revoked_before_issue_never_goes_out(
    env: Env, monkeypatch: pytest.MonkeyPatch, during_prepare: bool
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    read_names = env.client.cred_def_attr_names

    async def revoked_meanwhile(cred_def_id: str) -> Any:
        await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
        return await read_names(cred_def_id)

    if during_prepare:
        monkeypatch.setattr(env.client, "cred_def_attr_names", revoked_meanwhile)
    else:
        await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    with pytest.raises(V20CredManagerError, match="is revoked"):
        await manager.issue_credential(record)
    assert issued_calls == [] and (await env.record(record.cred_ex_id)).state == "revoked"


async def test_a_revoke_while_resume_finds_the_exchange_gone_stays_revoked(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    await env.listener.on_request_received(env.profile, record)
    await env.listener.prepare_issue(env.profile, record)

    async def gone(session: Any, cred_ex_id: str) -> V20CredExRecord:
        await env.batcher.revoke_cred_exs(env.profile, [cred_ex_id])
        raise StorageNotFoundError(cred_ex_id)

    monkeypatch.setattr(V20CredExRecord, "retrieve_by_id", gone)
    await env.listener.resume(env.profile)
    rec = await env.record(record.cred_ex_id)
    assert rec.state == "revoked" and rec.error is None


async def test_f44_hooks_resume_a_profile_once(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    async def resume(profile: Any) -> dict[str, int]:
        calls.append(profile.name)
        env.listener._resumed.add(profile.name)
        return {}

    monkeypatch.setattr(env.listener, "resume", resume)
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, _ = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    await manager.issue_credential(record)
    assert calls == [env.profile.name]


@pytest.mark.parametrize("forged", ["urn:not-kanon", "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag", CRED_DEF.replace("62c1c4a9", "05d74a90")])
async def test_f46_a_request_naming_another_cred_def_is_refused(env: Env, monkeypatch: pytest.MonkeyPatch, forged: str) -> None:
    env.client.revocable[CRED_DEF.replace("62c1c4a9", "05d74a90")] = "other-rev-reg"
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"], requested=forged)
    manager, issued_calls = hooked_manager(env, monkeypatch, record)
    await manager.receive_request(None, None, None)  # type: ignore[arg-type]
    with pytest.raises(V20CredManagerError, match="credential request names cred def"):
        await manager.issue_credential(record)
    await settle_events()
    assert issued_calls == []
    assert [e["event"] for e in env.events] == ["kanon::revocation::failed"]
    async with env.profile.session() as session:
        assert await KanonLeafRecord.retrieve(session, record.cred_ex_id) is None
        assert await KanonLeafRecord.query(session, state="committed") == []


async def test_f46_the_record_is_keyed_on_the_offer(env: Env) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    await env.listener.prepare_issue(env.profile, record)
    assert (await env.record(record.cred_ex_id)).cred_def_id == CRED_DEF


@pytest.mark.parametrize("error", [json.JSONDecodeError("Expecting value", "<html>", 0), RuntimeError("listener bug")])
async def test_f43_any_pre_issue_error_on_a_kanon_exchange_blocks_issuance(
    env: Env, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    record = exchange(env.profile, HOLDER["entropy"], values=HOLDER["values"])
    manager, issued_calls = hooked_manager(env, monkeypatch, record)

    async def boom(cred_def_id: str, at: Optional[Any] = None) -> Optional[str]:
        raise error

    monkeypatch.setattr(env.client, "revocation_of", boom)
    with pytest.raises(Exception):
        await manager.issue_credential(record)
    await settle_events()
    assert issued_calls == []
    assert [e["event"] for e in env.events] == ["kanon::revocation::failed"]


async def test_f47_a_refused_write_does_not_flag_and_does_not_block_other_revokes(env: Env) -> None:
    active = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    queued = await issued(env, OTHER_VALUES)
    env.client.fail_next_insert = KanonWriteRejected("VDR wyedu is not active")
    assert await env.batcher.flush(env.profile, CRED_DEF) == 1
    assert (await env.record(queued.cred_ex_id)).insert_unconfirmed is False

    out = await env.batcher.revoke_cred_exs(env.profile, [active.cred_ex_id, queued.cred_ex_id])
    assert [(r.state, r.index) for r in out] == [("revoked", 0), ("revoked", None)]
    assert env.client.revokes == [[0]] and len(env.client.inserts) == 2


async def test_f47_an_unconfirmed_leaf_blocked_by_a_refused_write_stays_retryable(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    active = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    lost = await issued(env, OTHER_VALUES)
    env.client.fail_next_insert = rpc_error()
    await env.batcher.flush(env.profile, CRED_DEF)
    assert (await env.record(lost.cred_ex_id)).insert_unconfirmed is True

    healthy = env.client.insert_leaves

    async def refused(signer: Any, cred_def_id: str, leaves: list[int]) -> Any:
        raise KanonWriteRejected("VDR wyedu is not active")

    monkeypatch.setattr(env.client, "insert_leaves", refused)
    out = await env.batcher.revoke_cred_exs(env.profile, [active.cred_ex_id, lost.cred_ex_id])
    assert [(r.state, r.error) for r in out] == [("revoked", None), ("revoked", BLOCKED)]
    assert env.client.revokes == [[0]]
    blocked = await env.record(lost.cred_ex_id)
    assert blocked.insert_unconfirmed is True and blocked.index is None
    assert await env.batcher.flush(env.profile, CRED_DEF) == 0

    monkeypatch.setattr(env.client, "insert_leaves", healthy)
    (retried,) = await env.batcher.revoke_cred_exs(env.profile, [lost.cred_ex_id])
    assert (retried.state, retried.index, retried.error, retried.insert_unconfirmed) == ("revoked", 1, None, False)
    assert env.client.revokes == [[0], [1]] and env.client.revoked == {0, 1}
