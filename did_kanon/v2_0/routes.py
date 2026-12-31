from __future__ import annotations

import functools
import logging
import re
from typing import Any, Awaitable, Callable, Optional

from acapy_agent.admin.decorators.auth import tenant_authentication
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.profile import Profile
from acapy_agent.core.util import STARTUP_EVENT_PATTERN
from acapy_agent.messaging.models.base import BaseModelError
from acapy_agent.messaging.models.openapi import OpenAPISchema
from acapy_agent.messaging.util import str_to_epoch
from acapy_agent.protocols.present_proof.v2_0.messages.pres_format import V20PresFormat
from acapy_agent.protocols.present_proof.v2_0.models.pres_exchange import V20PresExRecord
from acapy_agent.storage.error import StorageNotFoundError
from aiohttp import web
from aiohttp_apispec import docs, match_info_schema, request_schema
from marshmallow import fields
from web3 import Web3

from did_kanon.v2_0.anoncreds.verifier import authorizer, check_presentation, presentation_pairs
from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.errors import KanonError, KanonNotFound, KanonWriteRejected, http_status_for
from did_kanon.v2_0.identifiers import is_uuid_v4, parse_object_id
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from did_kanon.v2_0.revocation.verifier import (
    check_non_revocation,
    is_revoked_note,
    non_revocation_status,
    past_date_failures,
    prepare_proof_request,
)
from did_kanon.v2_0.keys.provider import KanonKeyError, KanonKeyExistsError
from did_kanon.v2_0.service import KanonService, tenant_ref_of

LOGGER = logging.getLogger(__name__)

TAG = "did-kanon-v2"
PREFIX = "/did-kanon/v2"

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]

_DIGEST_RE = re.compile("0x[0-9a-fA-F]{64}")
MAX_REVOKE_CRED_EX_IDS = 100


class RegisterDidSchema(OpenAPISchema):
    seed = fields.Str(required=False, allow_none=True)
    services = fields.List(fields.Dict(), required=False, allow_none=True)


class UpdateDidSchema(OpenAPISchema):
    document = fields.Dict(required=False, allow_none=True)
    services = fields.List(fields.Dict(), required=False, allow_none=True)


class AlsoKnownAsSchema(OpenAPISchema):
    also_known_as = fields.List(fields.Str(), required=True)


class AlsoKnownAsChangeSchema(OpenAPISchema):
    add = fields.List(fields.Str(), required=False)
    remove = fields.List(fields.Str(), required=False)


class AddressSchema(OpenAPISchema):
    address = fields.Str(required=True)


class AcceptMembershipSchema(OpenAPISchema):
    org_id = fields.Str(required=True)


class TransferAdminSchema(OpenAPISchema):
    new_admin = fields.Str(required=True)


class NextAdminDigestSchema(OpenAPISchema):
    digest = fields.Str(required=True)


class KeySchema(OpenAPISchema):
    private_key = fields.Str(required=False, allow_none=True)
    replace = fields.Bool(required=False)


class AddressMatchSchema(OpenAPISchema):
    address = fields.Str(required=True)


class PresExIdMatchSchema(OpenAPISchema):
    pres_ex_id = fields.Str(required=True)


class RevokeSchema(OpenAPISchema):
    cred_ex_ids = fields.List(fields.Str(), required=False)
    cred_def_id = fields.Str(required=False)
    indices = fields.List(fields.Int(), required=False)


class CredExIdSchema(OpenAPISchema):
    cred_ex_id = fields.Str(required=True)


class RegistryMatchSchema(OpenAPISchema):
    id = fields.Str(required=True)


class ProofRequestSchema(OpenAPISchema):
    proof_request = fields.Dict(required=True)
    as_of = fields.Int(required=False, allow_none=True, strict=True)


def _error(status: int, code: str, message: str) -> web.Response:
    return web.json_response({"error": code, "message": message}, status=status)


def kanon_errors(handler: Handler) -> Handler:
    @functools.wraps(handler)
    async def wrapped(request: web.Request) -> web.StreamResponse:
        try:
            return await handler(request)
        except KanonError as err:
            return _error(http_status_for(err), err.code, err.message)
        except KanonKeyExistsError as err:
            return _error(409, "keyExists", str(err))
        except KanonKeyError as err:
            return _error(400, "keyError", str(err))

    return wrapped


def _service(request: web.Request) -> KanonService:
    context: AdminRequestContext = request["context"]
    service: Optional[KanonService] = context.inject_or(KanonService)
    if service is None:
        raise web.HTTPServiceUnavailable(reason="did:kanon v2 is not configured")
    return service


async def _body(request: web.Request) -> dict[str, Any]:
    if not request.body_exists:
        return {}
    body = await request.json()
    if not isinstance(body, dict):
        raise KanonWriteRejected("request body must be a JSON object")
    return body


def _address(value: Any) -> str:
    if not isinstance(value, str) or not Web3.is_address(value):
        raise KanonWriteRejected(f"not an address: {value!r}")
    return str(Web3.to_checksum_address(value))


def _digest(value: Any) -> bytes:
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise KanonWriteRejected(f"digest must be 0x and 64 hex digits: {value!r}")
    return bytes.fromhex(value[2:])


def _tx(tx: Any) -> dict[str, Any]:
    return {"tx_hash": tx.tx_hash, "block_number": tx.block_number, "block_timestamp": tx.block_timestamp}


@docs(tags=[TAG], summary="Kanon v2 settings for this agent (no secrets)")
@tenant_authentication
@kanon_errors
async def get_config(request: web.Request) -> web.Response:
    return web.json_response(_service(request).config.redacted())


@docs(tags=[TAG], summary="This tenant's signing address")
@tenant_authentication
@kanon_errors
async def get_key(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    address = await service.keys.get_address(tenant_ref_of(context.profile))
    return web.json_response({"address": address, "shared": service.keys.shared})


@docs(tags=[TAG], summary="Create or import this tenant's signing key (per tenant key backends)")
@request_schema(KeySchema())
@tenant_authentication
@kanon_errors
async def put_key(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    tenant = tenant_ref_of(context.profile)
    if service.keys.shared or not tenant:
        raise KanonWriteRejected("this agent uses one shared key, there is no per tenant key to set")
    body = await _body(request)
    private_key = body.get("private_key")
    replace = body.get("replace", False)
    if not isinstance(replace, bool):
        raise KanonWriteRejected("replace must be a boolean")
    address: Optional[str]
    if private_key:
        address = await service.keys.set_key(tenant, private_key, replace=replace)
    elif await service.keys.has_key(tenant):
        address = await service.keys.get_address(tenant)
    else:
        address = await service.keys.create_key(tenant)
    return web.json_response({"address": address})


@docs(tags=[TAG], summary="The org this tenant signs for, read from the chain")
@tenant_authentication
@kanon_errors
async def get_org(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    address, org_uuid = await service.identity(context.profile)
    org = await service.client.get_org(org_uuid)
    org["signer"] = {"address": address, **await service.client.membership(org_uuid, address)}
    org["pending_admin"] = await service.client.pending_admin(org_uuid)
    return web.json_response(org)


@docs(tags=[TAG], summary="Register this org's DID (org admin), PENDING until VDR governance approves it")
@request_schema(RegisterDidSchema())
@tenant_authentication
@kanon_errors
async def register_did(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    registrar = KanonOrgDidRegistrar(_service(request))
    body = await _body(request)
    result = await registrar.register(context.profile, seed=body.get("seed"), services=body.get("services"))
    return web.json_response(result.serialize(), status=201)


@docs(tags=[TAG], summary="Update this org's DID document (org admin)")
@request_schema(UpdateDidSchema())
@tenant_authentication
@kanon_errors
async def update_did(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    registrar = KanonOrgDidRegistrar(_service(request))
    body = await _body(request)
    result = await registrar.update(context.profile, document=body.get("document"), services=body.get("services"))
    return web.json_response(result.serialize())


@docs(tags=[TAG], summary="Replace the alsoKnownAs list of this org's DID (org admin), an empty list clears it")
@request_schema(AlsoKnownAsSchema())
@tenant_authentication
@kanon_errors
async def set_did_also_known_as(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    uris = (await _body(request)).get("also_known_as")
    result = await KanonOrgDidRegistrar(_service(request)).set_also_known_as(context.profile, uris)
    return web.json_response(result.serialize())


@docs(tags=[TAG], summary="Add and remove alsoKnownAs entries of this org's DID (org admin), the others stay")
@request_schema(AlsoKnownAsChangeSchema())
@tenant_authentication
@kanon_errors
async def change_did_also_known_as(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    body = await _body(request)
    result = await KanonOrgDidRegistrar(_service(request)).change_also_known_as(
        context.profile, body.get("add", []), body.get("remove", [])
    )
    return web.json_response(result.serialize())


@docs(
    tags=[TAG],
    summary="Rotate this org DID's #key-1 to a new wallet key (org admin), and move the wallet DID to it",
)
@tenant_authentication
@kanon_errors
async def rotate_did_key(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    result = await KanonOrgDidRegistrar(_service(request)).rotate_key(context.profile)
    return web.json_response(result.serialize())


@docs(
    tags=[TAG],
    summary="Add an ML-DSA-44 #key-pq (verificationMethod only) to this org's DID, or replace it with a new key (org admin)",
)
@tenant_authentication
@kanon_errors
async def set_did_pq_key(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    result = await KanonOrgDidRegistrar(_service(request)).set_pq_key(context.profile)
    return web.json_response(result.serialize())


@docs(tags=[TAG], summary="Invite an account to this org (org admin)")
@request_schema(AddressSchema())
@tenant_authentication
@kanon_errors
async def invite_member(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    member = _address((await _body(request)).get("address"))
    tx = await service.client.add_member(await service.signer(context.profile), member)
    return web.json_response({"address": member, **_tx(tx)}, status=201)


@docs(tags=[TAG], summary="Remove a member or cancel an invite (org admin)")
@match_info_schema(AddressMatchSchema())
@tenant_authentication
@kanon_errors
async def remove_member(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    member = _address(request.match_info["address"])
    tx = await service.client.remove_member(await service.signer(context.profile), member)
    return web.json_response({"address": member, **_tx(tx)})


@docs(tags=[TAG], summary="Accept an invite to an org with this tenant's key")
@request_schema(AcceptMembershipSchema())
@tenant_authentication
@kanon_errors
async def accept_membership(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    org_id = (await _body(request)).get("org_id")
    if not isinstance(org_id, str) or not is_uuid_v4(org_id):
        raise KanonWriteRejected("org_id must be a lowercase v4 uuid")
    tx = await service.client.accept_membership(await service.account(context.profile), org_id)
    return web.json_response({"org_id": org_id, **_tx(tx)})


@docs(tags=[TAG], summary="Leave the org this tenant's key belongs to (members, not the admin)")
@tenant_authentication
@kanon_errors
async def leave_org(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    tx = await service.client.leave_org(await service.account(context.profile))
    return web.json_response(_tx(tx))


@docs(tags=[TAG], summary="Offer the org admin role to another account (org admin), which takes it with /org/admin/accept")
@request_schema(TransferAdminSchema())
@tenant_authentication
@kanon_errors
async def transfer_admin(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    new_admin = _address((await _body(request)).get("new_admin"))
    tx = await service.client.transfer_admin(await service.signer(context.profile), new_admin)
    return web.json_response({"pending_admin": new_admin, **_tx(tx)})


@docs(tags=[TAG], summary="Take the org admin role offered to this tenant's key")
@request_schema(AcceptMembershipSchema())
@tenant_authentication
@kanon_errors
async def accept_admin(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    org_id = (await _body(request)).get("org_id")
    if not isinstance(org_id, str) or not is_uuid_v4(org_id):
        raise KanonWriteRejected("org_id must be a lowercase v4 uuid")
    tx = await service.client.accept_admin(await service.account(context.profile), org_id)
    return web.json_response({"org_id": org_id, **_tx(tx)})


@docs(tags=[TAG], summary="Withdraw a pending admin offer (org admin)")
@tenant_authentication
@kanon_errors
async def cancel_admin_transfer(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    tx = await service.client.cancel_admin_transfer(await service.signer(context.profile))
    return web.json_response(_tx(tx))


@docs(
    tags=[TAG],
    summary="Commit the digest of the org's next admin, a cold key this agent never holds (org admin). "
    "Compare next_admin_digest in the answer with the digest computed offline",
)
@request_schema(NextAdminDigestSchema())
@tenant_authentication
@kanon_errors
async def commit_next_admin(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    digest = _digest((await _body(request)).get("digest"))
    signer = await service.signer(context.profile)
    tx = await service.client.commit_next_admin(signer, digest)
    return web.json_response({"org_id": signer.org_uuid, "next_admin_digest": "0x" + digest.hex(), **_tx(tx)})


@docs(tags=[TAG], summary="The next admin digest of this tenant's org, and the chain id and org registry a digest commits to")
@tenant_authentication
@kanon_errors
async def get_next_admin(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    _, org_uuid = await service.identity(context.profile)
    contracts = await service.chain.vdr(service.config.vdr)
    return web.json_response(
        {
            "org_id": org_uuid,
            "next_admin_digest": await service.client.next_admin_digest_of(org_uuid),
            "chain_id": service.config.chain_id,
            "org_registry": contracts.org_registry,
        }
    )


@docs(
    tags=[TAG],
    summary="Run VER-001 and VER-002 (did:kanon authorization and non-revocation) on a received anoncreds presentation",
)
@match_info_schema(PresExIdMatchSchema())
@tenant_authentication
@kanon_errors
async def check_presentation_route(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    try:
        async with context.profile.session() as session:
            record = await V20PresExRecord.retrieve_by_id(session, request.match_info["pres_ex_id"])
    except StorageNotFoundError:
        return _error(404, "notFound", "presentation exchange not found")
    except BaseModelError:
        return _error(409, "unsupportedFormat", "only anoncreds presentations are checked")
    if record.pres is None:
        return _error(409, "noPresentation", "no presentation received yet")
    pres = record.pres.attachment(V20PresFormat.Format.ANONCREDS)
    pres_req = record.pres_request.attachment(V20PresFormat.Format.ANONCREDS) if record.pres_request else None
    if not pres or not pres_req:
        return _error(409, "unsupportedFormat", "only anoncreds presentations are checked")
    head = await service.client.head()
    ver001 = await check_presentation(service.client, pres, head)
    ver002 = await check_non_revocation(
        service.client, pres_req, pres, head=head, authorize_at=authorizer(service.client, presentation_pairs(pres))
    )
    ver002.failures.extend(past_date_failures(pres_req, pres, str_to_epoch(record.created_at)))
    # A kanon_revoked note is only written after the AnonCreds proof passed.
    cl_ok = record.verified == "true" or any(map(is_revoked_note, record.verified_msgs or []))
    return web.json_response(
        {
            "pres_ex_id": record.pres_ex_id,
            "ok": record.verified == "true" and ver001.ok and ver002.ok,
            "verified": record.verified,
            **non_revocation_status(pres_req, ver002, proven=cl_ok and ver001.ok),
            "ver001": ver001.serialize(),
            "ver002": ver002.serialize(),
        }
    )


def _records(records: list[KanonLeafRecord]) -> dict[str, Any]:
    return {"results": [r.serialize() for r in records]}


async def _resumed(request: web.Request) -> KanonService:
    service = _service(request)
    if not service.config.read_only:
        context: AdminRequestContext = request["context"]
        await service.listener.ensure_resumed(context.profile)
    return service


@docs(tags=[TAG], summary="Queue every KNR-2 leaf this tenant has not inserted yet, for example after a restart")
@tenant_authentication
@kanon_errors
async def flush(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = _service(request)
    if service.config.read_only:
        raise KanonWriteRejected("the plugin is read only")
    return web.json_response(await service.listener.resume(context.profile))


@docs(tags=[TAG], summary="Revoke KNR-2 credentials by cred_ex_ids, or by cred_def_id and indices")
@request_schema(RevokeSchema())
@tenant_authentication
@kanon_errors
async def revoke(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    batcher = (await _resumed(request)).batcher
    body = await _body(request)
    cred_ex_ids, cred_def_id, indices = body.get("cred_ex_ids"), body.get("cred_def_id"), body.get("indices")
    if cred_ex_ids is not None and cred_def_id is None and indices is None:
        if not isinstance(cred_ex_ids, list) or not cred_ex_ids or not all(isinstance(i, str) for i in cred_ex_ids):
            raise KanonWriteRejected("cred_ex_ids must be a non-empty list of strings")
        if len(cred_ex_ids) > MAX_REVOKE_CRED_EX_IDS:
            raise KanonWriteRejected(f"at most {MAX_REVOKE_CRED_EX_IDS} cred_ex_ids per call")
        return web.json_response(_records(await batcher.revoke_cred_exs(context.profile, cred_ex_ids)))
    if cred_ex_ids is None and isinstance(cred_def_id, str) and isinstance(indices, list):
        txs = await batcher.revoke_indices(context.profile, cred_def_id, indices)
        return web.json_response({"cred_def_id": cred_def_id, "indices": indices, "txs": txs})
    raise KanonWriteRejected("pass either cred_ex_ids, or cred_def_id and indices")


@docs(tags=[TAG], summary="Revoke a KNR-2 credential before its replacement offer goes out")
@request_schema(CredExIdSchema())
@tenant_authentication
@kanon_errors
async def reissue(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    cred_ex_id = (await _body(request)).get("cred_ex_id")
    if not isinstance(cred_ex_id, str):
        raise KanonWriteRejected("cred_ex_id is required")
    revoked = await (await _resumed(request)).batcher.revoke_cred_exs(context.profile, [cred_ex_id])
    return web.json_response(revoked[0].serialize())


async def _chain_dates(service: KanonService, record: KanonLeafRecord) -> dict[str, Optional[int]]:
    """Block times in unix seconds. Both are None while the node does not have this leaf."""
    entry = None
    if record.index is not None:
        entry = await service.client.entry_at(record.cred_def_id, record.index, at=await service.client.head())
    if entry is None or str(entry.leaf) != record.leaf:
        return {"issued_at": None, "revoked_at": None}
    return {"issued_at": entry.issued_at, "revoked_at": entry.revoked_at}


@docs(tags=[TAG], summary="KNR-2 state of one issued credential")
@match_info_schema(CredExIdSchema())
@tenant_authentication
@kanon_errors
async def revocation_status(request: web.Request) -> web.Response:
    context: AdminRequestContext = request["context"]
    service = await _resumed(request)
    async with context.profile.session() as session:
        record = await KanonLeafRecord.retrieve(session, request.match_info["cred_ex_id"])
    if record is None:
        raise KanonNotFound("no Kanon revocation record for this cred_ex_id")
    dates = await _chain_dates(service, record)
    return web.json_response(
        {
            "cred_ex_id": record.cred_ex_id,
            "cred_def_id": record.cred_def_id,
            "index": record.index,
            "leaf": record.leaf,
            "state": record.state,
            "txs": record.txs,
            "error": record.error,
            "error_kind": record.error_kind,
            **dates,
        }
    )


@docs(tags=[TAG], summary="KNR-2 registry state for a CLAIM_DEF or REV_REG_DEF id")
@match_info_schema(RegistryMatchSchema())
@tenant_authentication
@kanon_errors
async def revocation_registry(request: web.Request) -> web.Response:
    service = _service(request)
    object_id = request.match_info["id"]
    parsed = parse_object_id(object_id)
    if parsed is not None and parsed.type == "REV_REG_DEF":
        resolved = await service.client.get_rev_reg(object_id)
        return web.json_response({**resolved.value, "metadata": resolved.metadata})
    return web.json_response(await service.client.registry_of(object_id))


@docs(
    tags=[TAG],
    summary="Add the kanon_nonrev referent that VER-002 requires to a proof request, for now or for a past as_of "
    "in unix seconds",
)
@request_schema(ProofRequestSchema())
@tenant_authentication
@kanon_errors
async def prepare_proof_request_route(request: web.Request) -> web.Response:
    body = await _body(request)
    proof_request, as_of = body.get("proof_request"), body.get("as_of")
    if not isinstance(proof_request, dict):
        raise KanonWriteRejected("proof_request must be a JSON object")
    if as_of is not None and not isinstance(as_of, int):
        raise KanonWriteRejected("as_of must be a whole number of unix seconds")
    try:
        return web.json_response({"proof_request": prepare_proof_request(proof_request, as_of)})
    except ValueError as err:
        raise KanonWriteRejected(str(err)) from err


async def register(app: web.Application) -> None:
    app.add_routes(
        [
            web.get(f"{PREFIX}/config", get_config, allow_head=False),
            web.get(f"{PREFIX}/key", get_key, allow_head=False),
            web.post(f"{PREFIX}/key", put_key),
            web.get(f"{PREFIX}/org", get_org, allow_head=False),
            web.post(f"{PREFIX}/did", register_did),
            web.put(f"{PREFIX}/did", update_did),
            web.put(f"{PREFIX}/did/also-known-as", set_did_also_known_as),
            web.post(f"{PREFIX}/did/also-known-as", change_did_also_known_as),
            web.post(f"{PREFIX}/did/rotate-key", rotate_did_key),
            web.post(f"{PREFIX}/did/key-pq", set_did_pq_key),
            web.post(f"{PREFIX}/org/members", invite_member),
            web.delete(PREFIX + "/org/members/{address}", remove_member),
            web.post(f"{PREFIX}/org/accept", accept_membership),
            web.post(f"{PREFIX}/org/leave", leave_org),
            web.post(f"{PREFIX}/org/admin", transfer_admin),
            web.post(f"{PREFIX}/org/admin/accept", accept_admin),
            web.delete(f"{PREFIX}/org/admin", cancel_admin_transfer),
            web.get(f"{PREFIX}/org/admin/next", get_next_admin, allow_head=False),
            web.post(f"{PREFIX}/org/admin/next", commit_next_admin),
            web.post(PREFIX + "/presentations/{pres_ex_id}/check", check_presentation_route),
            web.post(f"{PREFIX}/revocation/revoke", revoke),
            web.post(f"{PREFIX}/revocation/reissue", reissue),
            web.post(f"{PREFIX}/revocation/flush", flush),
            web.get(PREFIX + "/revocation/registry/{id:.+}", revocation_registry, allow_head=False),
            web.get(PREFIX + "/revocation/{cred_ex_id}", revocation_status, allow_head=False),
            web.post(f"{PREFIX}/proof-request/prepare", prepare_proof_request_route),
        ]
    )


async def _on_startup(profile: Profile, event: Event) -> None:
    service = profile.inject_or(KanonService)
    if service is None or service.config.read_only:
        return
    try:
        await service.listener.resume(profile)
    except Exception:
        LOGGER.exception("did:kanon: resuming queued KNR-2 leaves at startup failed")


def register_events(event_bus: EventBus) -> None:
    event_bus.subscribe(STARTUP_EVENT_PATTERN, _on_startup)


def post_process_routes(app: web.Application) -> None:
    swagger = app._state.get("swagger_dict")
    if not isinstance(swagger, dict):
        return
    tags = swagger.setdefault("tags", [])
    if not any(isinstance(t, dict) and t.get("name") == TAG for t in tags):
        tags.append({"name": TAG, "description": "did:kanon v2 org DID, membership and KNR-2 revocation operations"})
