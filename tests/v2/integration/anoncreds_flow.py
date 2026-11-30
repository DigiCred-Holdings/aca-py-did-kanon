from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Optional

from acapy_agent.anoncreds import verifier as verifier_module
from acapy_agent.anoncreds.issuer import AnonCredsIssuer
from acapy_agent.anoncreds.models.schema import AnonCredsSchema
from acapy_agent.anoncreds.registry import AnonCredsRegistry
from acapy_agent.anoncreds.verifier import AnonCredsVerifier
from acapy_agent.askar.profile_anon import AskarAnonCredsProfile
from acapy_agent.protocols.issue_credential.v2_0.formats.anoncreds.handler import AnonCredsCredFormatHandler
from acapy_agent.protocols.issue_credential.v2_0.manager import V20CredManager
from acapy_agent.protocols.issue_credential.v2_0.message_types import CRED_20_OFFER, CRED_20_REQUEST
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_format import V20CredFormat
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_offer import V20CredOffer
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_request import V20CredRequest
from acapy_agent.protocols.issue_credential.v2_0.messages.inner.cred_preview import V20CredAttrSpec, V20CredPreview
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord
from anoncreds import (
    Credential,
    CredentialDefinition,
    CredentialOffer,
    CredentialRequest,
    PresentCredentials,
    Presentation,
    Schema,
    create_link_secret,
    generate_nonce,
)

from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.anoncreds.verifier import install_verifier_hook
from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.revocation.listener import KanonRevocationListener, install_issuer_hooks
from did_kanon.v2_0.service import KanonService

ATTRS = ["name", "degree", "year"]


@dataclass
class IssuerObjects:
    did: str
    schema_id: str
    attr_names: list[str]
    cred_def_id: str
    rev_reg_def_id: Optional[str]
    registration_metadata: dict[str, Any]


def bind(profile: AskarAnonCredsProfile, service: KanonService) -> None:
    registry = AnonCredsRegistry()
    registry.register(KanonAnonCredsRegistry(service))
    profile.context.injector.bind_instance(AnonCredsRegistry, registry)
    profile.context.injector.bind_instance(KanonService, service)

    def client_of(p: Any) -> Optional[tuple[KanonClient, str]]:
        s = p.inject_or(KanonService)
        return (s.client, s.config.ver001) if s else None

    def listener_of(p: Any) -> Optional[KanonRevocationListener]:
        s = p.inject_or(KanonService)
        return s.listener if s else None

    install_verifier_hook(client_of)
    install_issuer_hooks(listener_of)


async def register_objects(
    service: KanonService,
    profile: AskarAnonCredsProfile,
    did: str,
    attr_names: Optional[list[str]] = None,
    revocable: bool = True,
) -> IssuerObjects:
    bind(profile, service)
    attrs = list(attr_names or ATTRS)
    registry = KanonAnonCredsRegistry(service)
    schema = Schema.create(f"degree-{uuid.uuid4().hex[:8]}", "1.0", did, attrs)
    schema_res = await registry.register_schema(profile, AnonCredsSchema.from_native(schema))
    schema_id = schema_res.schema_state.schema_id
    result = await AnonCredsIssuer(profile).create_and_register_credential_definition(
        did, schema_id, "default", options={"support_revocation": False, "kanon_revocable": revocable}
    )
    state = result.credential_definition_state
    return IssuerObjects(
        did=did,
        schema_id=schema_id,
        attr_names=attrs,
        cred_def_id=state.credential_definition_id,
        rev_reg_def_id=(result.credential_definition_metadata.get("kanon") or {}).get("revRegId"),
        registration_metadata=result.registration_metadata,
    )


@dataclass
class Holder:
    link_secret: str
    credential: Credential
    cred_ex_id: str


async def issue(
    profile: AskarAnonCredsProfile, objs: IssuerObjects, values: dict[str, str], entropy: str
) -> Holder:
    """Runs the real V20CredManager receive_request and issue_credential, with the plugin hooks installed."""
    offer = json.loads(await AnonCredsIssuer(profile).create_credential_offer(objs.cred_def_id))
    handler = AnonCredsCredFormatHandler(profile)
    ofmt, oattach = handler.get_format_data(CRED_20_OFFER, offer)
    preview = V20CredPreview(attributes=[V20CredAttrSpec(name=k, value=v) for k, v in values.items()])
    thread_id = str(uuid.uuid4())
    record = V20CredExRecord(
        connection_id="conn-1",
        thread_id=thread_id,
        initiator=V20CredExRecord.INITIATOR_SELF,
        role=V20CredExRecord.ROLE_ISSUER,
        state=V20CredExRecord.STATE_OFFER_SENT,
        cred_offer=V20CredOffer(credential_preview=preview, formats=[ofmt], offers_attach=[oattach]),
        auto_remove=True,
    )
    async with profile.session() as session:
        await record.save(session)

    resolved = await KanonAnonCredsRegistry(profile.inject(KanonService)).get_credential_definition(profile, objs.cred_def_id)
    cred_def = CredentialDefinition.load(resolved.credential_definition.serialize())
    link_secret = create_link_secret()
    request, metadata = CredentialRequest.create(entropy, None, cred_def, link_secret, "default", CredentialOffer.load(offer))
    rfmt, rattach = handler.get_format_data(CRED_20_REQUEST, request.to_dict())
    message = V20CredRequest(formats=[rfmt], requests_attach=[rattach])
    message.assign_thread_id(thread_id)

    manager = V20CredManager(profile)
    record = await manager.receive_request(message, SimpleNamespace(connection_id="conn-1"), None)  # type: ignore[arg-type]
    record, issue_message = await manager.issue_credential(record)
    issued = Credential.load(issue_message.attachment(V20CredFormat.Format.ANONCREDS))
    return Holder(link_secret, issued.process(metadata, link_secret, cred_def, None), record.cred_ex_id)


def proof_request(cred_def_id: str, kanon: bool = True) -> dict[str, Any]:
    requested: dict[str, Any] = {"degree": {"name": "degree", "restrictions": [{"cred_def_id": cred_def_id}]}}
    if kanon:
        requested["kanon_nonrev"] = {"name": "kanon_nonrev"}
    return {
        "nonce": generate_nonce(),
        "name": "kanon v2 interop",
        "version": "1.0",
        "requested_attributes": requested,
        "requested_predicates": {},
    }


async def present(
    service: KanonService,
    profile: AskarAnonCredsProfile,
    objs: IssuerObjects,
    holder: Holder,
    pres_req: dict[str, Any],
    kanon_nonrev: Optional[str] = None,
) -> dict[str, Any]:
    creds = PresentCredentials()
    for ref in pres_req["requested_attributes"]:
        if ref != "kanon_nonrev":
            creds.add_attributes(holder.credential, ref, reveal=True)
    for ref in pres_req["requested_predicates"]:
        creds.add_predicates(holder.credential, ref)
    registry = KanonAnonCredsRegistry(service)
    schema = (await registry.get_schema(profile, objs.schema_id)).schema.serialize()
    cred_def = (await registry.get_credential_definition(profile, objs.cred_def_id)).credential_definition.serialize()
    self_attested = {"kanon_nonrev": kanon_nonrev} if kanon_nonrev is not None else None
    presentation = Presentation.create(
        pres_req,
        creds,
        self_attested,
        holder.link_secret,
        {objs.schema_id: json.dumps(schema)},
        {objs.cred_def_id: json.dumps(cred_def)},
    )
    out: dict[str, Any] = presentation.to_dict()
    return out


async def verify(profile: AskarAnonCredsProfile, pres_req: dict[str, Any], pres: dict[str, Any]) -> tuple[bool, list[str]]:
    service = profile.inject(KanonService)
    latest = await service.chain.block_timestamp("latest")
    verifier = AnonCredsVerifier(profile)
    schemas, cred_defs, rev_reg_defs, rev_lists = await verifier.process_pres_identifiers(pres["identifiers"])
    # Every governance proposal mines blocks one second apart, so the hardhat clock runs ahead of the
    # wall clock and ACA-Py rejects timestamps more than 300 s in the future. Verify on chain time.
    original_time = verifier_module.time
    verifier_module.time = lambda: float(max(latest, int(original_time())))  # type: ignore[assignment]
    try:
        verified, msgs = await verifier.verify_presentation(pres_req, pres, schemas, cred_defs, rev_reg_defs, rev_lists)
    finally:
        verifier_module.time = original_time  # type: ignore[assignment]
    return bool(verified), list(msgs)
