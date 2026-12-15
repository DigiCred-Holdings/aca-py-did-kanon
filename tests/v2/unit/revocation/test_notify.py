from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest
from acapy_agent.admin.server import AdminResponder
from acapy_agent.core.profile import Profile
from acapy_agent.messaging.responder import BaseResponder
from acapy_agent.transport.outbound.message import OutboundMessage
from acapy_agent.transport.outbound.status import OutboundSendStatus
from acapy_agent.utils.testing import create_test_profile

from did_kanon.v2_0.revocation.batcher import BLOCKED
from did_kanon.v2_0.revocation.notify import notify_holder
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from tests.v2.unit.revocation.test_issuer import CRED_DEF, HOLDER, Env, issued
from tests.v2.unit.revocation.test_issuer_recovery import HeldInsert


class Outbox:
    def __init__(self) -> None:
        self.sent: list[tuple[Profile, OutboundMessage]] = []
        self.result: Any = OutboundSendStatus.QUEUED_FOR_DELIVERY

    async def send(self, profile: Profile, message: OutboundMessage) -> OutboundSendStatus:
        self.sent.append((profile, message))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def outbox(env: Env) -> Outbox:
    box = Outbox()
    env.profile.context.injector.bind_instance(BaseResponder, AdminResponder(env.profile, box.send))
    return box


def leaf_record(**changes: Any) -> KanonLeafRecord:
    values: dict[str, Any] = {
        "cred_ex_id": "cx-1",
        "cred_def_id": CRED_DEF,
        "state": "revoked",
        "connection_id": "conn-1",
        "leaf": HOLDER["leaf"],
        "index": 0,
    }
    return KanonLeafRecord(**{**values, **changes})


async def test_a_confirmed_revoke_tells_the_holder(env: Env, outbox: Outbox) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    assert outbox.sent == []
    await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    ((profile, message),) = outbox.sent
    assert profile is env.profile and message.connection_id == "conn-1"
    assert "https://didcomm.org/revocation_notification/2.0/revoke" in str(message.payload)
    assert f"{CRED_DEF}::{HOLDER['leaf']}" in str(message.payload)


async def test_revoke_by_index_tells_the_holder(env: Env, outbox: Outbox) -> None:
    await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    await env.batcher.revoke_indices(env.profile, CRED_DEF, [0])
    assert len(outbox.sent) == 1


async def test_a_late_leaf_tells_the_holder_once_it_is_revoked(env: Env, outbox: Outbox) -> None:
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
    assert outbox.sent == []
    held.release.set()
    await flush
    assert env.client.revoked == {0} and len(outbox.sent) == 1


@pytest.mark.parametrize(
    "changes",
    [{"state": "active"}, {"error": BLOCKED}, {"index": None}, {"leaf": None}, {"connection_id": None}],
)
async def test_no_notice_without_a_confirmed_revoke_and_a_connection(
    env: Env, outbox: Outbox, changes: dict[str, Any]
) -> None:
    await notify_holder(env.profile, leaf_record(**changes))
    assert outbox.sent == []


@pytest.mark.parametrize("result", [RuntimeError("boom"), OutboundSendStatus.UNDELIVERABLE])
async def test_a_failed_notice_is_logged_and_the_revoke_stands(
    env: Env, outbox: Outbox, caplog: pytest.LogCaptureFixture, result: Any
) -> None:
    record = await issued(env)
    await env.batcher.flush(env.profile, CRED_DEF)
    outbox.result = result
    with caplog.at_level(logging.WARNING):
        (out,) = await env.batcher.revoke_cred_exs(env.profile, [record.cred_ex_id])
    assert out.state == "revoked" and env.client.revoked == {0}
    assert f"revocation notice for {record.cred_ex_id}" in caplog.text


async def test_the_notice_goes_out_as_the_tenant_not_the_root_wallet(env: Env, outbox: Outbox) -> None:
    root = await create_test_profile()
    env.profile.context.injector.bind_instance(BaseResponder, AdminResponder(root, outbox.send))
    await notify_holder(env.profile, leaf_record())
    assert outbox.sent[0][0] is env.profile
