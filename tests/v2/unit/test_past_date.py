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
from acapy_agent.protocols.present_proof.v2_0.formats.indy.handler import IndyPresExchangeHandler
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
from acapy_agent.vc.vc_di import verify as vc_di_verify
from aiohttp import web

from did_kanon.v2_0.anoncreds.verifier import INDY_FORMAT, NOT_CONFIGURED, install_verifier_hook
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


@pytest.mark.parametrize(
    "spec,why",
    [
        ({"name": f"kanon_nonrev_at:{int(time.time()) + 3600}"}, "not in the past"),
        ({"name": "kanon_nonrev_at:0"}, "kanon_nonrev must be"),
        ({"name": "kanon_nonrev", "restrictions": KANON}, "kanon_nonrev must be"),
    ],
)
async def test_create_request_refuses_a_bad_kanon_nonrev(hooks: dict[str, str], spec: dict[str, Any], why: str) -> None:
    req = request(attr=item(KANON))
    req["requested_attributes"]["kanon_nonrev"] = spec
    with pytest.raises(BaseModelError, match=why):
        await V20PresManager(await create_test_profile()).create_exchange_for_request(None, pres_request(req))


async def test_create_request_keeps_the_date_of_a_dated_request(hooks: dict[str, str]) -> None:
    req = prepare_proof_request(request(attr=item(KANON)), PAST["to"])
    record = await V20PresManager(await create_test_profile()).create_exchange_for_request(None, pres_request(req))
    assert record.pres_request.attachment()["requested_attributes"]["kanon_nonrev"] == {"name": f"kanon_nonrev_at:{PAST['to']}"}


async def test_a_dated_request_in_the_indy_format_is_refused(hooks: dict[str, str]) -> None:
    api = V20PresFormat.Format.INDY.api
    req = prepare_proof_request(request(attr=item([{"cred_def_id": INDY}])), PAST["to"])
    indy = V20PresRequest(
        formats=[V20PresFormat(attach_id=api, format_=ATTACHMENT_FORMAT[PRES_20_REQUEST][api])],
        request_presentations_attach=[AttachDecorator.data_base64(req, ident=api)],
    )
    with pytest.raises(BaseModelError, match="anoncreds format"):
        await V20PresManager(await create_test_profile()).create_exchange_for_request(None, indy)


@pytest.mark.parametrize(
    "attribute,kanon_nonrev,expected",
    [
        (item(KANON), {"name": "kanon_nonrev_at:5"}, {"name": "kanon_nonrev"}),
        (item(KANON), {"name": "garbage"}, {"name": "kanon_nonrev"}),
        (item(KANON), None, {"name": "kanon_nonrev"}),
        (item(None), {"name": "kanon_nonrev_at:5"}, {"name": "kanon_nonrev"}),
        (item(None), None, {"name": "kanon_nonrev"}),
        (item([{"cred_def_id": INDY}]), None, {"name": "kanon_nonrev"}),
    ],
)
async def test_a_proposal_never_sets_the_date(
    hooks: dict[str, str], attribute: dict[str, Any], kanon_nonrev: Any, expected: Any
) -> None:
    proposed = request(attr=attribute)
    if kanon_nonrev is not None:
        proposed["requested_attributes"]["kanon_nonrev"] = kanon_nonrev
    proposal = message(V20PresProposal, PRES_20_PROPOSAL, "proposals_attach", proposed)
    record = V20PresExRecord(pres_proposal=proposal, thread_id="t", created_at=epoch_to_str(NOW))
    record, sent = await V20PresManager(await create_test_profile()).create_bound_request(record)
    for saved in (sent.attachment(), record.pres_request.attachment()):
        assert saved["requested_attributes"].get("kanon_nonrev") == expected
        assert saved["requested_attributes"]["a"] == attribute


async def test_an_indy_format_proposal_never_sets_the_date(hooks: dict[str, str]) -> None:
    api = V20PresFormat.Format.INDY.api
    proposed = request(attr=item(None))
    proposed["requested_attributes"]["kanon_nonrev"] = {"name": "kanon_nonrev_at:5"}
    proposal = V20PresProposal(
        formats=[V20PresFormat(attach_id=api, format_=ATTACHMENT_FORMAT[PRES_20_PROPOSAL][api])],
        proposals_attach=[AttachDecorator.data_base64(proposed, ident=api)],
    )
    record = V20PresExRecord(pres_proposal=proposal, thread_id="t", created_at=epoch_to_str(NOW))
    record, sent = await V20PresManager(await create_test_profile()).create_bound_request(record)
    for saved in (sent, record.pres_request):
        assert saved.attachment(V20PresFormat.Format.INDY)["requested_attributes"] == {"a": item(None)}


async def test_a_proposal_with_a_stray_kanon_nonrev_is_refused(hooks: dict[str, str]) -> None:
    proposed = request(attr={"name": "Kanon_nonrev_at:5"})
    proposal = message(V20PresProposal, PRES_20_PROPOSAL, "proposals_attach", proposed)
    record = V20PresExRecord(pres_proposal=proposal, thread_id="t", created_at=epoch_to_str(NOW))
    with pytest.raises(BaseModelError, match="reserved"):
        await V20PresManager(await create_test_profile()).create_bound_request(record)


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


async def test_verify_keeps_kanon_revoked_last_and_false(hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    revoked = f"kanon_ver002::kanon_revoked::{CRED_DEF}"
    shown = "kanon_nonrev_status::now::-::revoked"
    others = [f"kanon_ver002::kanon_rev_invalid::{CRED_DEF}{i}" for i in range(5)]

    async def verify_presentation(self: Any, *_: Any) -> Any:
        return False, [revoked, shown, *others]

    hooks["mode"] = "warn"
    current = exchange(CRED_DEF, NOW, CURRENT)
    await _verify(monkeypatch, current)
    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", verify_presentation)
    handler = AnonCredsPresExchangeHandler(await create_test_profile())
    record = await handler.verify_pres(current)
    assert record.verified == "false" and record.verified_msgs[-1] == revoked
    assert sorted(record.verified_msgs) == sorted([revoked, shown, *others])
    past = await handler.verify_pres(exchange(CRED_DEF, NOW, PAST))
    assert past.verified == "false" and shown not in past.verified_msgs
    assert f"kanon_ver002::kanon_rev_past_date::{CRED_DEF}" in past.verified_msgs and past.verified_msgs[-1] == revoked


async def test_a_past_non_revoked_next_to_a_date_replaces_a_passed_status(
    hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    record = exchange(CRED_DEF, NOW, PAST)
    asked = record.pres_request.attachment()
    asked["requested_attributes"]["kanon_nonrev"] = {"name": "kanon_nonrev_at:1600000000"}
    record.pres_request = pres_request(asked)
    await _verify(monkeypatch, exchange(CRED_DEF, NOW, CURRENT))

    async def verify_presentation(self: Any, *_: Any) -> Any:
        return True, ["kanon_nonrev_status::dated::1600000000::no revocation recorded as of 2020-09-13T12:26:40Z"]

    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", verify_presentation)
    record = await AnonCredsPresExchangeHandler(await create_test_profile()).verify_pres(record)
    assert record.verified == "false"
    assert record.verified_msgs == [
        f"kanon_ver002::kanon_rev_past_date::{CRED_DEF}",
        "kanon_nonrev_status::dated::1600000000::could not confirm the status as of 2020-09-13T12:26:40Z",
    ]


async def test_verify_accepts_a_request_for_now_answered_later(hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    created = int(time.time()) - 7 * 86_400
    record = await _verify(monkeypatch, exchange(CRED_DEF, created, {"from": 0, "to": created}))
    assert record.verified == "true" and record.verified_msgs == ["RMV_GLB_NRI"]


@pytest.mark.parametrize("cred_def_id", [INDY, WEBVH])
async def test_verify_leaves_other_methods_alone(hooks: dict[str, str], monkeypatch: pytest.MonkeyPatch, cred_def_id: str) -> None:
    record = await _verify(monkeypatch, exchange(cred_def_id, NOW, PAST))
    assert record.verified == "true" and record.verified_msgs == ["RMV_GLB_NRI"]


# --- which ACA-Py call paths reach the hooks ---


async def test_the_anoncreds_format_handler_reaches_the_kanon_checks(
    stub_verifier: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def identifiers(self: Any, idents: Any) -> tuple[dict, dict, dict, dict]:
        return {}, {}, {}, {}

    monkeypatch.setattr(AnonCredsVerifier, "process_pres_identifiers", identifiers)
    install_verifier_hook(lambda profile: None)
    record = await AnonCredsPresExchangeHandler(await create_test_profile()).verify_pres(exchange(CRED_DEF, NOW, CURRENT))
    assert len(stub_verifier) == 1
    assert record.verified == "false" and f"kanon_ver001::{NOT_CONFIGURED}" in record.verified_msgs


async def test_the_w3c_verification_reaches_the_kanon_checks(stub_w3c: list[Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vc_di_verify, "_load_w3c_credentials", AsyncMock(return_value=[]))
    monkeypatch.setattr(vc_di_verify, "prepare_data_for_presentation", AsyncMock(return_value=({}, [{"cred_def_id": CRED_DEF}])))
    install_verifier_hook(lambda profile: None)
    result = await vc_di_verify.verify_signed_anoncredspresentation(
        profile=await create_test_profile(),
        presentation={"presentation_submission": {}, "verifiableCredential": []},
        pres_req={"presentation_definition": {}},
    )
    assert len(stub_w3c) == 1
    assert result.verified is False and result.errors == [f"kanon_ver001::{NOT_CONFIGURED}"]


@pytest.fixture
def indy_verify(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    calls: list[Any] = []

    async def verify_pres(self: Any, record: V20PresExRecord) -> V20PresExRecord:
        calls.append(record)
        record.verified, record.verified_msgs = "true", []
        return record

    monkeypatch.setattr(IndyPresExchangeHandler, "verify_pres", verify_pres)
    return calls


def indy_exchange(cred_def_id: str, schema_id: str = "s", fmt: Any = V20PresFormat.Format.INDY) -> V20PresExRecord:
    pres = {"identifiers": [{"schema_id": schema_id, "cred_def_id": cred_def_id}]}
    formats = [V20PresFormat(attach_id=fmt.api, format_=ATTACHMENT_FORMAT[PRES_20][fmt.api])]
    return V20PresExRecord(
        pres=V20Pres(formats=formats, presentations_attach=[AttachDecorator.data_base64(pres, ident=fmt.api)])
    )


@pytest.mark.parametrize("mode", ["reject", "warn"])
@pytest.mark.parametrize(
    "record",
    [
        lambda: indy_exchange(CRED_DEF),
        lambda: indy_exchange(INDY, schema_id=CRED_DEF.replace("CLAIM_DEF", "SCHEMA")),
        lambda: indy_exchange(CRED_DEF, fmt=V20PresFormat.Format.ANONCREDS),
    ],
    ids=["cred_def_id", "schema_id", "anoncreds attachment"],
)
async def test_the_indy_format_handler_rejects_did_kanon(
    indy_verify: list[Any], hooks: dict[str, str], record: Any, mode: str
) -> None:
    hooks["mode"] = mode
    verified = await IndyPresExchangeHandler(await create_test_profile()).verify_pres(record())
    assert verified.verified == "false" and verified.verified_msgs == [f"kanon_ver001::{INDY_FORMAT}"]
    assert indy_verify == []


async def test_the_indy_format_handler_still_verifies_indy(indy_verify: list[Any], hooks: dict[str, str]) -> None:
    record = await IndyPresExchangeHandler(await create_test_profile()).verify_pres(indy_exchange(INDY))
    assert record.verified == "true" and indy_verify == [record]
