"""VER-001 and VER-002 (contracts/docs/v2/CLIENT-SPEC.md) on every AnonCreds presentation.

ACA-Py 1.6 has no injectable hook for AnonCreds presentation verification: the present-proof v2
anoncreds format handler builds `AnonCredsVerifier(profile)` directly. So the checks run from
wrappers around `AnonCredsVerifier.verify_presentation` and `verify_presentation_w3c` (the DIF
DataIntegrityProof path), installed at plugin setup, and are also exposed as an admin route.

`AnonCredsVerifier.non_revoc_intervals` drops `non_revoked` for did:kanon, so a past date is refused
around it: when the request is created and, against the exchange's creation time, in the handler.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional, Sequence

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.contracts.chain import Head
from did_kanon.v2_0.errors import KanonError, KanonNotFound
from did_kanon.v2_0.identifiers import parse_object_id
from did_kanon.v2_0.revocation.verifier import (
    Ver002Result,
    check_non_revocation,
    head_lag_failure,
    past_date_failures,
    refuse_past_date,
    refuse_revocable,
)

LOGGER = logging.getLogger(__name__)

VER001_MESSAGE_PREFIX = "kanon_ver001"
NOT_CONFIGURED = "did:kanon plugin not configured for this profile"
_PATCH_FLAG = "_kanon_ver001"
# A W3C credential whose cred def has no cred_metadata entry: there is no holder schema claim to bind.
_NO_SCHEMA_CLAIM = object()

Pair = tuple[Any, Any]


@dataclass
class Ver001Result:
    checked: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def serialize(self) -> dict[str, Any]:
        return {"ok": self.ok, "checked": self.checked, "failures": self.failures}


def _is_kanon(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("did:kanon:")


def presentation_pairs(presentation: dict[str, Any]) -> list[Pair]:
    """(cred_def_id, schema_id) per AnonCreds identifier, both as the holder sent them."""
    idents = [i if isinstance(i, dict) else {} for i in presentation.get("identifiers") or []]
    pairs: list[Pair] = [(i.get("cred_def_id"), i.get("schema_id")) for i in idents]
    named = {cd for cd, _ in pairs if isinstance(cd, str)}
    pairs.extend((cd, _NO_SCHEMA_CLAIM) for cd in kanon_cred_def_ids(presentation) if cd not in named)
    return pairs


def kanon_pairs(pairs: Sequence[Pair]) -> list[Pair]:
    return [(cd, sid) for cd, sid in pairs if _is_kanon(cd) or _is_kanon(sid)]


def kanon_cred_def_ids(presentation: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for ident in presentation.get("identifiers") or []:
        cred_def_id = (ident or {}).get("cred_def_id")
        if isinstance(cred_def_id, str):
            found.append(cred_def_id)
    for vc in presentation.get("verifiableCredential") or []:
        proof = (vc or {}).get("proof") or {}
        proofs = proof if isinstance(proof, list) else [proof]
        for p in proofs:
            vm = (p or {}).get("verificationMethod")
            if isinstance(vm, str):
                found.append(vm)
    out: list[str] = []
    for cred_def_id in found:
        if cred_def_id.startswith("did:kanon:") and cred_def_id not in out:
            out.append(cred_def_id)
    return out


async def check_presentation(
    client: KanonClient, presentation: dict[str, Any], head: Optional[Head] = None, now: Callable[[], float] = time.time
) -> Ver001Result:
    return await check_pairs(client, presentation_pairs(presentation), head, now)


async def check_pairs(
    client: KanonClient, pairs: Sequence[Pair], head: Optional[Head] = None, now: Callable[[], float] = time.time
) -> Ver001Result:
    """VER-001 at one fresh head: authorization, VDR active, and the holder's schema_id equal to the cred def's.

    anoncreds-rs checks schema restrictions against the holder supplied `identifiers[i].schema_id`, which the
    CL signature does not cover, so it must be the schema the chain record of the cred def names.
    """
    pairs = kanon_pairs(pairs)
    result = Ver001Result(checked=_labels(pairs))
    if not pairs:
        return result
    if head is None:
        try:
            head = await client.head()
        except KanonError as err:
            return _head_failed(pairs, err)
    stale = head_lag_failure(head, now)
    if stale is not None:
        result.failures.extend(f"{label}: {stale}" for label in result.checked)
        return result
    authorized: dict[str, bool] = {}
    for cd, sid in pairs:
        if not _is_kanon(cd):
            result.failures.append(f"{sid}: a did:kanon schema_id needs a did:kanon cred_def_id, got {cd!r}")
            continue
        if cd not in authorized:
            authorized[cd] = await _check_authorization(client, cd, head, result)
        if not authorized[cd] or sid is _NO_SCHEMA_CLAIM:
            continue
        try:
            chain_schema_id = await client.cred_def_schema_id(cd, at=head)
        except KanonError as err:
            result.failures.append(f"{cd}: schema reference could not be read ({err.code})")
            continue
        if sid != chain_schema_id:
            result.failures.append(f"{cd}: schema_id {sid!r} is not the cred def's schema {chain_schema_id}")
    return result


def authorizer(
    client: KanonClient, pairs: Sequence[Pair], now: Callable[[], float] = time.time
) -> Callable[[Head], Awaitable[list[str]]]:
    async def failures_at(head: Head) -> list[str]:
        return (await check_pairs(client, pairs, head, now)).failures

    return failures_at


async def _check_authorization(client: KanonClient, cred_def_id: str, head: Head, result: Ver001Result) -> bool:
    parsed = parse_object_id(cred_def_id)
    if parsed is None or parsed.type != "CLAIM_DEF":
        result.failures.append(f"{cred_def_id}: not a did:kanon CLAIM_DEF id")
        return False
    try:
        state = await client.cred_def_authorization(cred_def_id, at=head)
    except KanonNotFound as err:
        result.failures.append(f"{cred_def_id}: {err.message}")
        return False
    except KanonError as err:
        result.failures.append(f"{cred_def_id}: authorization could not be read ({err.code})")
        return False
    auth = state["authorization"]
    ok = True
    if not state["vdrActive"]:
        result.failures.append(f"{cred_def_id}: VDR {state['vdr']} is not active")
        ok = False
    if not auth["authorized"]:
        layers = ", ".join(f"{k}={auth[k]}" for k in ("credDef", "issuerOrg", "did", "schema", "schemaOwnerOrg"))
        result.failures.append(f"{cred_def_id}: not authorized ({layers})")
        ok = False
    return ok


def _labels(pairs: Sequence[Pair]) -> list[str]:
    return list(dict.fromkeys(cd if isinstance(cd, str) else str(sid) for cd, sid in pairs))


def _head_failed(pairs: Sequence[Pair], err: KanonError) -> Ver001Result:
    labels = _labels(pairs)
    return Ver001Result(checked=labels, failures=[f"{label}: rpc head could not be read ({err.code})" for label in labels])


def _notes(ver001: Ver001Result) -> list[str]:
    return [f"{VER001_MESSAGE_PREFIX}::{failure}" for failure in ver001.failures]


async def kanon_notes(
    client: KanonClient, pres_req: dict[str, Any], pres: dict[str, Any], now: Callable[[], float] = time.time
) -> list[str]:
    """VER-001 and VER-002 at one head, read once per presentation."""
    pairs = presentation_pairs(pres)
    if not kanon_pairs(pairs):
        return []
    try:
        head = await client.head()
    except KanonError as err:
        return _notes(_head_failed(kanon_pairs(pairs), err))
    try:
        ver001 = await check_pairs(client, pairs, head, now)
    except Exception as err:
        LOGGER.exception("did:kanon: VER-001 check errored, rejecting")
        ver001 = Ver001Result(failures=[f"check errored: {type(err).__name__}"])
    notes = _notes(ver001)
    try:
        notes.extend(
            (
                await check_non_revocation(
                    client, pres_req, pres, now=now, head=head, authorize_at=authorizer(client, pairs, now)
                )
            ).notes()
        )
    except Exception as err:
        LOGGER.exception("did:kanon: VER-002 check errored, rejecting")
        notes.append(f"kanon_ver002::check errored: {type(err).__name__}")
    return notes


async def kanon_w3c_notes(client: KanonClient, pairs: Sequence[Pair], now: Callable[[], float] = time.time) -> list[str]:
    """W3C presentations carry no `kanon_nonrev`, so a revocable did:kanon cred def always fails VER-002."""
    if not kanon_pairs(pairs):
        return []
    try:
        head = await client.head()
    except KanonError as err:
        return _notes(_head_failed(kanon_pairs(pairs), err))
    try:
        ver001 = await check_pairs(client, pairs, head, now)
    except Exception as err:
        LOGGER.exception("did:kanon: VER-001 check errored, rejecting")
        ver001 = Ver001Result(failures=[f"check errored: {type(err).__name__}"])
    notes = _notes(ver001)
    cred_def_ids = list(dict.fromkeys(cd for cd, _ in pairs if _is_kanon(cd)))
    try:
        notes.extend((await refuse_revocable(client, cred_def_ids, head)).notes())
    except Exception as err:
        LOGGER.exception("did:kanon: VER-002 check errored, rejecting")
        notes.append(f"kanon_ver002::check errored: {type(err).__name__}")
    return notes


def _w3c_pairs(pres: dict[str, Any], cred_metadata: Any) -> list[Pair]:
    pairs: list[Pair] = []
    for meta in cred_metadata or []:
        get = meta.get if isinstance(meta, dict) else lambda k, m=meta: getattr(m, k, None)
        pairs.append((get("cred_def_id"), get("schema_id")))
    named = {cd for cd, _ in pairs if isinstance(cd, str)}
    pairs.extend((cd, _NO_SCHEMA_CLAIM) for cd in kanon_cred_def_ids(pres) if cd not in named)
    return pairs


def install_verifier_hook(client_of: Callable[[Any], Optional[tuple[KanonClient, str]]]) -> None:
    """Wrap AnonCredsVerifier.verify_presentation and verify_presentation_w3c.

    `client_of(profile)` returns (client, ver001 mode) or None.
    """
    _install_w3c_hook(client_of)
    _install_past_date_hooks(client_of)
    from acapy_agent.anoncreds.verifier import AnonCredsVerifier

    if getattr(AnonCredsVerifier.verify_presentation, _PATCH_FLAG, False):
        return
    original = AnonCredsVerifier.verify_presentation

    async def verify_presentation(
        self: AnonCredsVerifier,
        pres_req: dict[str, Any],
        pres: dict[str, Any],
        schemas: dict[str, Any],
        credential_definitions: dict[str, Any],
        rev_reg_defs: dict[str, Any],
        rev_lists: dict[str, Any],
    ) -> tuple[bool, list[str]]:
        verified, msgs = await original(self, pres_req, pres, schemas, credential_definitions, rev_reg_defs, rev_lists)
        if not verified:
            return verified, msgs
        bound = client_of(self.profile)
        if bound is None:
            if not kanon_pairs(presentation_pairs(pres)):
                return verified, msgs
            LOGGER.error("did:kanon: %s, rejecting a did:kanon presentation", NOT_CONFIGURED)
            return False, [*msgs, f"{VER001_MESSAGE_PREFIX}::{NOT_CONFIGURED}"]
        client, mode = bound
        notes = await kanon_notes(client, pres_req, pres)
        if not notes:
            return verified, msgs
        if mode == "warn":
            LOGGER.warning("did:kanon: VER-001/VER-002 relaxed to a warning: %s", notes)
            return verified, [*msgs, *notes]
        LOGGER.info("did:kanon: VER-001/VER-002 rejected presentation: %s", notes)
        return False, [*msgs, *notes]

    setattr(verify_presentation, _PATCH_FLAG, True)
    AnonCredsVerifier.verify_presentation = verify_presentation


def _install_w3c_hook(client_of: Callable[[Any], Optional[tuple[KanonClient, str]]]) -> None:
    from acapy_agent.anoncreds.verifier import AnonCredsVerifier

    if getattr(AnonCredsVerifier.verify_presentation_w3c, _PATCH_FLAG, False):
        return
    original = AnonCredsVerifier.verify_presentation_w3c

    async def verify_presentation_w3c(
        self: AnonCredsVerifier, pres_req: dict[str, Any], pres: dict[str, Any], cred_metadata: list[Any]
    ) -> Any:
        # The original deletes keys from `pres` in place, so read the ids first.
        pairs = _w3c_pairs(pres, cred_metadata)
        result = await original(self, pres_req, pres, cred_metadata)
        if not result.verified or not kanon_pairs(pairs):
            return result
        bound = client_of(self.profile)
        if bound is None:
            LOGGER.error("did:kanon: %s, rejecting a did:kanon W3C presentation", NOT_CONFIGURED)
            result.errors = [*(result.errors or []), f"{VER001_MESSAGE_PREFIX}::{NOT_CONFIGURED}"]
            result.verified = False
            return result
        client, mode = bound
        notes = await kanon_w3c_notes(client, pairs)
        if not notes:
            return result
        result.errors = [*(result.errors or []), *notes]
        if mode == "warn":
            LOGGER.warning("did:kanon: VER-001/VER-002 relaxed to a warning: %s", notes)
            return result
        LOGGER.info("did:kanon: VER-001/VER-002 rejected W3C presentation: %s", notes)
        result.verified = False
        return result

    setattr(verify_presentation_w3c, _PATCH_FLAG, True)
    AnonCredsVerifier.verify_presentation_w3c = verify_presentation_w3c


def _install_past_date_hooks(client_of: Callable[[Any], Optional[tuple[KanonClient, str]]]) -> None:
    from acapy_agent.messaging.models.base import BaseModelError
    from acapy_agent.messaging.util import str_to_epoch
    from acapy_agent.protocols.present_proof.v2_0.formats.anoncreds.handler import AnonCredsPresExchangeHandler
    from acapy_agent.protocols.present_proof.v2_0.manager import V20PresManager

    if getattr(AnonCredsPresExchangeHandler.verify_pres, _PATCH_FLAG, False):
        return
    anoncreds = AnonCredsPresExchangeHandler.format
    original_free = V20PresManager.create_exchange_for_request
    original_bound = V20PresManager.create_bound_request
    original_verify = AnonCredsPresExchangeHandler.verify_pres

    def refuse(message: Any, now: Callable[[], float] = time.time) -> None:
        try:
            refuse_past_date(message.attachment(anoncreds) or {}, now)
        except ValueError as err:
            # The present-proof routes answer 400 with the reason for this error type.
            raise BaseModelError(str(err)) from err

    async def create_exchange_for_request(
        self: V20PresManager, connection_id: str, pres_request_message: Any, *args: Any, **kwargs: Any
    ) -> Any:
        refuse(pres_request_message)
        return await original_free(self, connection_id, pres_request_message, *args, **kwargs)

    async def create_bound_request(self: V20PresManager, pres_ex_record: Any, *args: Any, **kwargs: Any) -> Any:
        refuse(pres_ex_record.pres_proposal, lambda: str_to_epoch(pres_ex_record.created_at))
        return await original_bound(self, pres_ex_record, *args, **kwargs)

    async def verify_pres(self: AnonCredsPresExchangeHandler, pres_ex_record: Any) -> Any:
        pres_req = pres_ex_record.pres_request.attachment(anoncreds) or {}
        pres = pres_ex_record.pres.attachment(anoncreds) or {}
        requested_at = str_to_epoch(pres_ex_record.created_at)
        notes = Ver002Result(failures=past_date_failures(pres_req, pres, requested_at)).notes()
        record = await original_verify(self, pres_ex_record)
        if not notes:
            return record
        record.verified_msgs = [*(record.verified_msgs or []), *notes]
        bound = client_of(self.profile)
        if bound is not None and bound[1] == "warn":
            LOGGER.warning("did:kanon: VER-002 relaxed to a warning: %s", notes)
            return record
        LOGGER.info("did:kanon: VER-002 rejected presentation: %s", notes)
        record.verified = "false"
        return record

    setattr(verify_pres, _PATCH_FLAG, True)
    V20PresManager.create_exchange_for_request = create_exchange_for_request
    V20PresManager.create_bound_request = create_bound_request
    AnonCredsPresExchangeHandler.verify_pres = verify_pres
