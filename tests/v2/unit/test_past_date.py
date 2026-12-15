from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import AsyncMock

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier
from acapy_agent.messaging.decorators.attach_decorator import AttachDecorator
from acapy_agent.messaging.models.base import BaseModelError
from acapy_agent.messaging.util import epoch_to_str
from acapy_agent.protocols.present_proof.v2_0.formats.anoncreds.handler import AnonCredsPresExchangeHandler
from acapy_agent.protocols.present_proof.v2_0.manager import V20PresManager
from acapy_agent.protocols.present_proof.v2_0.message_types import (
    ATTACHMENT_FORMAT,
    PRES_20,
    PRES_20_PROPOSAL,
    PRES_20_REQUEST,
)
from acapy_agent.protocols.present_proof.v2_0.messages.pres import V20Pres
from acapy_agent.protocols.present_proof.v2_0.messages.pres_format import V20PresFormat
from acapy_agent.protocols.present_proof.v2_0.messages.pres_proposal import V20PresProposal
from acapy_agent.protocols.present_proof.v2_0.messages.pres_request import V20PresRequest
from acapy_agent.protocols.present_proof.v2_0.models.pres_exchange import V20PresExRecord
from acapy_agent.protocols.present_proof.v2_0.routes import present_proof_create_request
from acapy_agent.utils.testing import create_test_profile
from aiohttp import web

from did_kanon.v2_0.anoncreds.verifier import install_verifier_hook
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.revocation.verifier import past_date_failures, prepare_proof_request, refuse_past_date
from did_kanon.v2_0.service import KanonService
from tests.v2.unit.test_routes import SETTINGS, FakeRequest, make_context

DID = "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
CRED_DEF = f"{DID}/anoncreds/v0/CLAIM_DEF/62c1c4a9-1c1a-4b5e-9c4e-0f7d3c2b1a00"
V1_CRED_DEF = f"did:kanon:org:0x{'ab' * 32}/anoncreds/v0/CLAIM_DEF/x/1"
INDY = "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"
WEBVH = "did:webvh:QmX:example.com:a/resources/zQm"
NOW = 1_700_000_000
PAST = {"from": 0, "to": NOW - 86_400}
CURRENT = {"from": 0, "to": NOW}


def item(restrictions: Optional[list[dict[str, str]]], non_revoked: Any = None, **over: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"name": "degree", **over}
    if restrictions is not None:
        out["restrictions"] = restrictions
    if non_revoked is not None:
        out["non_revoked"] = non_revoked
    return out


def request(
    attr: Optional[dict[str, Any]] = None, pred: Optional[dict[str, Any]] = None, non_revoked: Any = None
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": "n",
        "version": "1.0",
        "nonce": "1",
        "requested_attributes": {"a": attr} if attr else {},
        "requested_predicates": {"p": {**pred, "p_type": ">=", "p_value": 1}} if pred else {},
    }
    if non_revoked is not None:
        out["non_revoked"] = non_revoked
    return out


KANON = [{"cred_def_id": CRED_DEF}]


@pytest.mark.parametrize(
    "req,where",
    [
        (request(attr=item(KANON), non_revoked=PAST), "requested_attributes.a"),
        (request(attr=item(KANON, PAST)), "requested_attributes.a"),
        (request(attr=item(KANON, PAST), non_revoked=CURRENT), "requested_attributes.a"),
        (request(pred=item(KANON, PAST)), "requested_predicates.p"),
        (request(pred=item(KANON), non_revoked={"to": NOW - 61}), "requested_predicates.p"),
        (request(attr=item([{"cred_def_id": INDY}, {"issuer_did": DID}], PAST)), "requested_attributes.a"),
        (request(attr=item([{"schema_id": CRED_DEF.replace("CLAIM_DEF", "SCHEMA")}], PAST)), "requested_attributes.a"),
    ],
)
def test_past_date_on_a_kanon_item_is_refused(req: dict[str, Any], where: str) -> None:
    with pytest.raises(ValueError, match=f"{where} asks for non-revocation at a past date"):
        refuse_past_date(req, lambda: NOW)


@pytest.mark.parametrize("interval", [None, {}, {"from": 5}, CURRENT, {"to": NOW - 60}, {"to": NOW + 1000}])
def test_an_interval_that_means_now_is_accepted(interval: Any) -> None:
    refuse_past_date(request(attr=item(KANON, interval), pred=item(KANON, interval)), lambda: NOW)
    refuse_past_date(request(attr=item(KANON), pred=item(KANON), non_revoked=interval), lambda: NOW)


@pytest.mark.parametrize(
    "restrictions",
    [None, [], [{"cred_def_id": INDY}], [{"cred_def_id": WEBVH}], [{"cred_def_id": V1_CRED_DEF}], [{"attr::id::value": DID}]],
)
def test_other_methods_keep_past_dates(restrictions: Any) -> None:
    refuse_past_date(request(attr=item(restrictions, PAST), pred=item(restrictions), non_revoked=PAST), lambda: NOW)


def test_a_kanon_item_can_ask_for_now_next_to_a_past_indy_item() -> None:
    req = request(attr=item([{"cred_def_id": INDY}]), pred=item(KANON, CURRENT), non_revoked=PAST)
    refuse_past_date(req, lambda: NOW)
    pres = {
        "identifiers": [{"cred_def_id": INDY}, {"cred_def_id": CRED_DEF}],
        "requested_proof": {"revealed_attrs": {"a": {"sub_proof_index": 0}}, "predicates": {"p": {"sub_proof_index": 1}}},
    }
    assert past_date_failures(req, pres, NOW) == []
    req["requested_predicates"]["p"].pop("non_revoked")
    assert past_date_failures(req, pres, NOW) == [("kanon_rev_past_date", CRED_DEF)]


def test_prepare_refuses_a_past_date() -> None:
    with pytest.raises(ValueError, match="past date"):
        prepare_proof_request(request(attr=item(KANON), non_revoked=PAST))
    now = int(time.time())
    prepared = prepare_proof_request(request(attr=item(KANON), non_revoked={"to": now}))
    assert prepared["non_revoked"] == {"to": now}


# --- ACA-Py hooks ---


@pytest.fixture
def hooks() -> dict[str, str]:
    mode = {"mode": "enforce"}
    install_verifier_hook(lambda profile: (SimpleNamespace(), mode["mode"]))  # type: ignore[arg-type, return-value]
    return mode


def message(cls: Any, kind: str, attach_key: str, data: dict[str, Any]) -> Any:
    api = V20PresFormat.Format.ANONCREDS.api
    return cls(
        formats=[V20PresFormat(attach_id=api, format_=ATTACHMENT_FORMAT[kind][api])],
        **{attach_key: [AttachDecorator.data_base64(data, ident=api)]},
    )


def pres_request(data: dict[str, Any]) -> V20PresRequest:
    return message(V20PresRequest, PRES_20_REQUEST, "request_presentations_attach", data)


async def test_create_request_refuses_a_past_date_and_stores_nothing(hooks: dict[str, str]) -> None:
    profile = await create_test_profile()
    manager = V20PresManager(profile)
    with pytest.raises(BaseModelError, match="past date"):
        await manager.create_exchange_for_request(None, pres_request(request(attr=item(KANON), non_revoked=PAST)))
    async with profile.session() as session:
        assert await V20PresExRecord.query(session) == []
    record = await manager.create_exchange_for_request(
        connection_id=None, pres_request_message=pres_request(request(attr=item(KANON), non_revoked={"to": int(time.time())}))
    )
    assert record.pres_ex_id
    assert (await manager.create_exchange_for_request(None, pres_request(request(attr=item([{"cred_def_id": INDY}], PAST))))).pres_ex_id


async def test_the_create_request_route_answers_400_with_the_reason(hooks: dict[str, str]) -> None:
    service = KanonService(KanonV2Config.from_settings(SETTINGS))
    body = {"presentation_request": {"anoncreds": request(attr=item(KANON, PAST))}}
    req = FakeRequest(await make_context(service), body)
    req["outbound_message_router"] = AsyncMock()
    with pytest.raises(web.HTTPBadRequest) as refused:
        await present_proof_create_request(req)  # type: ignore[arg-type]
    assert refused.value.text is not None and f"past date (non_revoked.to {PAST['to']})" in refused.value.text
    req["outbound_message_router"].assert_not_awaited()


async def test_an_indy_format_request_is_left_alone(hooks: dict[str, str]) -> None:
    api = V20PresFormat.Format.INDY.api
    indy = V20PresRequest(
        formats=[V20PresFormat(attach_id=api, format_=ATTACHMENT_FORMAT[PRES_20_REQUEST][api])],
        request_presentations_attach=[AttachDecorator.data_base64(request(attr=item([{"cred_def_id": INDY}], PAST)), ident=api)],
    )
    assert (await V20PresManager(await create_test_profile()).create_exchange_for_request(None, indy)).pres_ex_id


async def test_a_past_date_in_a_proposal_is_not_sent_as_a_request(hooks: dict[str, str]) -> None:
    profile = await create_test_profile()

    def record(non_revoked: Any) -> V20PresExRecord:
        proposal = message(
            V20PresProposal, PRES_20_PROPOSAL, "proposals_attach", request(attr=item(KANON), non_revoked=non_revoked)
        )
        return V20PresExRecord(pres_proposal=proposal, thread_id="t", created_at=epoch_to_str(NOW))

    with pytest.raises(BaseModelError, match="past date"):
        await V20PresManager(profile).create_bound_request(record(PAST))
    # A proposal for now that the verifier accepts later.
    _, sent = await V20PresManager(profile).create_bound_request(record(CURRENT), comment="c")
    assert sent.comment == "c"


def exchange(cred_def_id: str, created_at: int, interval: Any) -> V20PresExRecord:
    pres = {
        "identifiers": [{"schema_id": "s", "cred_def_id": cred_def_id}],
        "requested_proof": {"revealed_attrs": {"a": {"sub_proof_index": 0}}},
    }
    return V20PresExRecord(
        pres_request=pres_request(request(attr=item(None), non_revoked=interval)),
        pres=message(V20Pres, PRES_20, "presentations_attach", pres),
        created_at=epoch_to_str(created_at),
    )


async def _verify(monkeypatch: pytest.MonkeyPatch, record: V20PresExRecord, verified: bool = True) -> V20PresExRecord:
    async def identifiers(self: Any, idents: Any) -> tuple[dict, dict, dict, dict]:
        return {}, {i["cred_def_id"]: {"value": {}} for i in idents}, {}, {}

    async def verify_presentation(self: Any, pres_req: dict, pres: dict, schemas: dict, cred_defs: dict, *_: Any) -> Any:
        return verified, self.non_revoc_intervals(pres_req, pres, cred_defs)

    monkeypatch.setattr(AnonCredsVerifier, "process_pres_identifiers", identifiers)
    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", verify_presentation)
    return await AnonCredsPresExchangeHandler(await create_test_profile()).verify_pres(record)


async def test_verify_refuses_a_past_date_the_request_did_not_tie_to_kanon(
    hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    note = f"kanon_ver002::kanon_rev_past_date::{CRED_DEF}"
    record = await _verify(monkeypatch, exchange(CRED_DEF, NOW, PAST))
    assert record.verified == "false" and note in record.verified_msgs
    assert "RMV_GLB_NRI" in record.verified_msgs
    failed = await _verify(monkeypatch, exchange(CRED_DEF, NOW, PAST), verified=False)
    assert failed.verified == "false" and note in failed.verified_msgs
    hooks["mode"] = "warn"
    warned = await _verify(monkeypatch, exchange(CRED_DEF, NOW, PAST))
    assert warned.verified == "true" and note in warned.verified_msgs


async def test_verify_accepts_a_request_for_now_answered_later(hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    created = int(time.time()) - 7 * 86_400
    record = await _verify(monkeypatch, exchange(CRED_DEF, created, {"from": 0, "to": created}))
    assert record.verified == "true" and record.verified_msgs == ["RMV_GLB_NRI"]


@pytest.mark.parametrize("cred_def_id", [INDY, WEBVH])
async def test_verify_leaves_other_methods_alone(hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch, cred_def_id: str) -> None:
    record = await _verify(monkeypatch, exchange(cred_def_id, NOW, PAST))
    assert record.verified == "true" and record.verified_msgs == ["RMV_GLB_NRI"]
