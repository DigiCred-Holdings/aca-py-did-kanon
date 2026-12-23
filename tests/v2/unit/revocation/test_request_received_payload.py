from __future__ import annotations

import asyncio
import re
from typing import Any

from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.profile import Profile
from acapy_agent.protocols.issue_credential.v2_0.formats.anoncreds.handler import AnonCredsCredFormatHandler
from acapy_agent.protocols.issue_credential.v2_0.message_types import CRED_20_REQUEST
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_format import V20CredFormat
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_request import V20CredRequest
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord
from acapy_agent.utils.testing import create_test_profile
from anoncreds import CredentialDefinition, CredentialOffer, CredentialRequest, Schema, create_link_secret

from did_kanon.v2_0.revocation.encoding import ENTROPY_RE

ISSUER = "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
SCHEMA_ID = f"{ISSUER}/anoncreds/v0/SCHEMA/5bd8fe35-05e3-4b8d-aa34-2d3d7b3a3a1e"
CRED_DEF_ID = f"{ISSUER}/anoncreds/v0/CLAIM_DEF/62c1c4a9-b4d8-4060-a878-181bbc9382d2"
ENTROPY = "kanon:hc1:" + "1b6857a79a275a38cffa963a3352c348bb6a4659a7c5d1845d3641c3a0935fbc"
TOPIC = re.compile("^acapy::record::issue_credential_v2_0::request-received$")


def kanon_cred_request() -> dict[str, Any]:
    schema = Schema.create("degree", "1.0", ISSUER, ["name", "gpa"])
    cred_def, _private, key_proof = CredentialDefinition.create(
        SCHEMA_ID, schema, ISSUER, "default", "CL", support_revocation=False
    )
    offer = CredentialOffer.create(SCHEMA_ID, CRED_DEF_ID, key_proof)
    request, _meta = CredentialRequest.create(ENTROPY, None, cred_def, create_link_secret(), "default", offer)
    out: dict[str, Any] = request.to_dict()
    return out


async def emitted_payload(settings: dict[str, Any]) -> dict[str, Any]:
    profile = await create_test_profile(settings={"wallet.type": "askar-anoncreds", **settings})
    bus = EventBus()
    profile.context.injector.bind_instance(EventBus, bus)
    seen: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def on_event(_profile: Profile, event: Event) -> None:
        await seen.put(event.payload)

    bus.subscribe(TOPIC, on_event)
    fmt, attach = AnonCredsCredFormatHandler(profile).get_format_data(CRED_20_REQUEST, kanon_cred_request())
    record = V20CredExRecord(
        connection_id="conn-1",
        role=V20CredExRecord.ROLE_ISSUER,
        state=V20CredExRecord.STATE_REQUEST_RECEIVED,
        cred_request=V20CredRequest(formats=[fmt], requests_attach=[attach]),
        auto_remove=True,
    )
    async with profile.session() as session:
        await record.save(session, reason="request received")
    return await asyncio.wait_for(seen.get(), timeout=5)


def entropy_of(payload: dict[str, Any]) -> Any:
    cred_request = payload.get("cred_request")
    if cred_request is None:
        return None
    return V20CredRequest.deserialize(cred_request).attachment(V20CredFormat.Format.ANONCREDS).get("entropy")


def test_anoncreds_accepts_kanon_entropy() -> None:
    request = kanon_cred_request()
    assert request["entropy"] == ENTROPY
    assert ENTROPY_RE.fullmatch(request["entropy"])


async def test_default_request_received_payload_drops_cred_request() -> None:
    # ACA-Py strips event payloads to V20CredExRecordWebhook keys unless debug.webhooks is set, so the
    # entropy is not in the payload and the listener takes the record from the manager instead.
    payload = await emitted_payload({})
    assert payload["state"] == "request-received" and payload["auto_remove"] is True
    assert entropy_of(payload) is None


async def test_debug_webhooks_payload_carries_entropy() -> None:
    payload = await emitted_payload({"debug.webhooks": True})
    assert payload["auto_remove"] is True
    assert entropy_of(payload) == ENTROPY
