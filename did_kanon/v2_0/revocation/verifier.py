"""VER-002: KNR-2 non-revocation check for revocable did:kanon cred defs (contracts/docs/v2/REVOCATION.md section 7)."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.contracts.chain import MAX_HEAD_LAG_SECONDS, Head
from did_kanon.v2_0.errors import KanonError
from did_kanon.v2_0.identifiers import parse_did
from did_kanon.v2_0.revocation.encoding import (
    N_ATTR,
    REFERENT,
    KanonBindingMismatch,
    KanonUnbindable,
    decode_wire,
    felt,
    map_predicate,
    reveal_digest,
    slot_of,
    slots,
)
from did_kanon.v2_0.revocation.poseidon import P

VER002_MESSAGE_PREFIX = "kanon_ver002"
STALE_RETRY_SECONDS = 6.0
STALE_RETRY_POLL_SECONDS = 0.5
RESULT_OK = 0
RESULT_ROOT_NOT_ACCEPTED = 4

MISSING = "kanon_rev_missing"
UNBINDABLE = "kanon_rev_unbindable"
BINDING = "kanon_rev_binding"
RPC = "kanon_rev_rpc"
STALE = "kanon_rev_stale"
INVALID = "kanon_rev_invalid"
PAST_DATE = "kanon_rev_past_date"
VER001 = "ver001"

PAST_DATE_GRACE_SECONDS = 60
_REQUEST_SECTIONS = ("requested_attributes", "requested_predicates")

_SUB_PROOF_SECTIONS = ("revealed_attrs", "revealed_attr_groups", "unrevealed_attrs", "predicates")


@dataclass
class Ver002Result:
    checked: list[str] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def notes(self) -> list[str]:
        return [f"{VER002_MESSAGE_PREFIX}::{reason}::{cred_def_id}" for reason, cred_def_id in self.failures]

    def serialize(self) -> dict[str, Any]:
        return {"ok": self.ok, "checked": self.checked, "failures": self.notes()}


def head_lag_failure(head: Head, now: Callable[[], float] = time.time) -> Optional[str]:
    age = now() - head.timestamp
    if age > MAX_HEAD_LAG_SECONDS:
        return f"rpc head {head.number} is {int(age)} s old, the limit is {MAX_HEAD_LAG_SECONDS} s"
    return None


def sub_proof_referents(requested_proof: Mapping[str, Any], index: int) -> set[str]:
    return {
        ref
        for section in _SUB_PROOF_SECTIONS
        for ref, item in (requested_proof.get(section) or {}).items()
        if isinstance(item, dict) and item.get("sub_proof_index") == index
    }


def statement_digest(
    pres_req: Mapping[str, Any], requested_proof: Mapping[str, Any], index: int, slot_names: Sequence[str]
) -> int:
    """revealDigest for sub-proof `index`, from the CL statement only. Never from the holder."""
    mask, masked = [0] * N_ATTR, [0] * N_ATTR
    requested_attrs = pres_req.get("requested_attributes") or {}
    requested_preds = pres_req.get("requested_predicates") or {}

    def reveal(name: str, encoded: str) -> None:
        slot, value = slot_of(slot_names, name), felt(encoded)
        if mask[slot] and masked[slot] != value:
            raise KanonUnbindable(f"attribute {name!r} is revealed with two values")
        mask[slot], masked[slot] = 1, value

    for ref, item in (requested_proof.get("revealed_attrs") or {}).items():
        if item.get("sub_proof_index") == index:
            reveal(requested_attrs[ref]["name"], item["encoded"])
    for ref, group in (requested_proof.get("revealed_attr_groups") or {}).items():
        if group.get("sub_proof_index") == index:
            for name, item in group["values"].items():
                reveal(name, item["encoded"])
    triples: list[tuple[int, int, int]] = []
    for ref, item in (requested_proof.get("predicates") or {}).items():
        if item.get("sub_proof_index") == index:
            pred = requested_preds[ref]
            op, threshold = map_predicate(pred["p_type"], pred["p_value"])
            triples.append((slot_of(slot_names, pred["name"]), op, threshold))
    return reveal_digest(mask, masked, triples)


def _has_referent(pres_req: Mapping[str, Any]) -> bool:
    spec = (pres_req.get("requested_attributes") or {}).get(REFERENT)
    return isinstance(spec, dict) and spec.get("name") == REFERENT and not spec.get("restrictions")


async def refuse_revocable(client: KanonClient, cred_def_ids: Sequence[str], head: Optional[Head] = None) -> Ver002Result:
    """VER-002 for formats that cannot carry `kanon_nonrev`: every revocable did:kanon cred def is missing it."""
    result = Ver002Result()
    for cred_def_id in cred_def_ids:
        if not cred_def_id.startswith("did:kanon:"):
            continue
        try:
            rev_reg_id = await client.revocation_of(cred_def_id, at=head)
        except KanonError:
            result.failures.append((RPC, cred_def_id))
            continue
        if rev_reg_id is not None:
            result.checked.append(cred_def_id)
            result.failures.append((MISSING, cred_def_id))
    return result


async def check_non_revocation(
    client: KanonClient,
    pres_req: Mapping[str, Any],
    pres: Mapping[str, Any],
    now: Callable[[], float] = time.time,
    head: Optional[Head] = None,
    authorize_at: Optional[Callable[[Head], Awaitable[list[str]]]] = None,
) -> Ver002Result:
    """Every read runs at one head (the one VER-001 used, when given), so one node at one block answers.

    `authorize_at` gives the VER-001 failures at the newer head a stale retry moves to. With `head` and without it
    there is no retry.
    """
    result = Ver002Result()
    may_retry = head is None or authorize_at is not None
    kanon = [
        (i, cred_def_id)
        for i, ident in enumerate(pres.get("identifiers") or [])
        for cred_def_id in [(ident or {}).get("cred_def_id")]
        if isinstance(cred_def_id, str) and cred_def_id.startswith("did:kanon:")
    ]
    if not kanon:
        return result
    if head is None:
        try:
            head = await client.head()
        except KanonError:
            result.failures.extend((RPC, cred_def_id) for _, cred_def_id in kanon)
            return result
    targets: list[tuple[int, str]] = []
    for i, cred_def_id in kanon:
        try:
            rev_reg_id = await client.revocation_of(cred_def_id, at=head)
        except KanonError:
            result.failures.append((RPC, cred_def_id))
            continue
        if rev_reg_id is not None:
            targets.append((i, cred_def_id))
    result.checked = [cred_def_id for _, cred_def_id in targets]
    if not targets:
        return result

    def fail_all(reason: str) -> Ver002Result:
        result.failures.extend((reason, cred_def_id) for _, cred_def_id in targets)
        return result

    if head_lag_failure(head, now) is not None:
        return fail_all(RPC)
    requested_proof = pres.get("requested_proof") or {}
    value = (requested_proof.get("self_attested_attrs") or {}).get(REFERENT)
    if not _has_referent(pres_req) or not isinstance(value, str):
        return fail_all(MISSING)
    try:
        wire = decode_wire(value)
    except KanonBindingMismatch:
        return fail_all(BINDING)
    except ValueError:
        return fail_all(MISSING)
    nonce_text = str(pres_req.get("nonce"))
    if not nonce_text.isdigit():
        return fail_all(INVALID)
    nonce = int(nonce_text)

    calls: list[tuple[str, tuple[Any, ...]]] = []
    for index, cred_def_id in targets:
        referents = sub_proof_referents(requested_proof, index)
        # Set equality, because one referent key can be both a requested attribute and a predicate.
        entries = [e for e in wire.entries if e.cred_def_id == cred_def_id and set(e.referents) == referents]
        if len(entries) != 1:
            result.failures.append((MISSING, cred_def_id))
            continue
        entry = entries[0]
        try:
            slot_names = slots(await client.cred_def_attr_names(cred_def_id, at=head))
            digest = statement_digest(pres_req, requested_proof, index, slot_names)
        except KanonError:
            result.failures.append((RPC, cred_def_id))
            continue
        except (KanonUnbindable, KeyError, TypeError, AttributeError):
            result.failures.append((UNBINDABLE, cred_def_id))
            continue
        public = (*entry.proof, entry.root, nonce, digest, wire.presentation_tag, wire.tag_salt)
        if any(v >= P for v in public):
            result.failures.append((INVALID, cred_def_id))
            continue
        calls.append((cred_def_id, (entry.proof, entry.root, nonce, digest, wire.presentation_tag, wire.tag_salt)))

    codes = await _verify_all(client, calls, head)
    if RESULT_ROOT_NOT_ACCEPTED in codes and may_retry:
        newer = await _newer_head(client, head, now)
        if newer is not None:
            codes = await _verify_all(client, calls, newer)
            if authorize_at is not None and await authorize_at(newer):
                result.failures.extend((VER001, cred_def_id) for cred_def_id, _ in calls)
                return result
    for (cred_def_id, _), code in zip(calls, codes):
        if code is None:
            result.failures.append((RPC, cred_def_id))
        elif code == RESULT_ROOT_NOT_ACCEPTED:
            result.failures.append((STALE, cred_def_id))
        elif code != RESULT_OK:
            result.failures.append((INVALID, cred_def_id))
    return result


async def _verify_all(
    client: KanonClient, calls: Sequence[tuple[str, tuple[Any, ...]]], head: Head
) -> list[Optional[int]]:
    codes: list[Optional[int]] = []
    for cred_def_id, (proof, root, nonce, digest, presentation_tag, tag_salt) in calls:
        try:
            codes.append(
                await client.verify_non_revocation(
                    cred_def_id, proof, root, nonce, digest, presentation_tag, tag_salt, head
                )
            )
        except KanonError:
            codes.append(None)
    return codes


async def _newer_head(client: KanonClient, head: Head, now: Callable[[], float]) -> Optional[Head]:
    """A fresh head past `head`, waited for up to STALE_RETRY_SECONDS. The holder may have synced on a node
    a block or two ahead of ours (REVOCATION.md section 7 step g). Never an older block."""
    deadline = time.monotonic() + STALE_RETRY_SECONDS
    while True:
        try:
            newer = await client.head()
        except KanonError:
            newer = None
        if newer is not None and newer.number > head.number and head_lag_failure(newer, now) is None:
            return newer
        if time.monotonic() + STALE_RETRY_POLL_SECONDS > deadline:
            return None
        await asyncio.sleep(STALE_RETRY_POLL_SECONDS)


def _names_kanon(item: Mapping[str, Any]) -> bool:
    return any(
        isinstance(value, str) and parse_did(value.split("/")[0]) is not None
        for restriction in item.get("restrictions") or []
        if isinstance(restriction, dict)
        for key, value in restriction.items()
        if not key.startswith("attr::")
    )


def _past_date(pres_req: Mapping[str, Any], item: Mapping[str, Any], requested_at: float) -> Optional[int]:
    """The `to` that applies to `item` when it is before the request. The item's own `non_revoked` wins."""
    interval = item.get("non_revoked")
    if interval is None:
        interval = pres_req.get("non_revoked")
    to = interval.get("to") if isinstance(interval, dict) else None
    return int(to) if to is not None and int(to) < requested_at - PAST_DATE_GRACE_SECONDS else None


def refuse_past_date(pres_req: Mapping[str, Any], now: Callable[[], float] = time.time) -> None:
    """Raises ValueError when an item restricted to did:kanon asks for non-revocation on a past date."""
    for section in _REQUEST_SECTIONS:
        for referent, item in (pres_req.get(section) or {}).items():
            if not isinstance(item, dict) or not _names_kanon(item):
                continue
            to = _past_date(pres_req, item, now())
            if to is not None:
                raise ValueError(
                    f"{section}.{referent} asks for non-revocation at a past date (non_revoked.to {to}). did:kanon can "
                    "only prove that a credential is not revoked now, so leave non_revoked out"
                )


def past_date_failures(
    pres_req: Mapping[str, Any], pres: Mapping[str, Any], requested_at: float
) -> list[tuple[str, str]]:
    """Presented did:kanon cred defs the request asked about a past date for, whatever its restrictions named."""
    requested_proof = pres.get("requested_proof") or {}
    failures: list[tuple[str, str]] = []
    for index, ident in enumerate(pres.get("identifiers") or []):
        cred_def_id = (ident or {}).get("cred_def_id")
        if not isinstance(cred_def_id, str) or not cred_def_id.startswith("did:kanon:"):
            continue
        items = [
            (pres_req.get(section) or {}).get(referent)
            for referent in sub_proof_referents(requested_proof, index)
            for section in _REQUEST_SECTIONS
        ]
        if any(item and _past_date(pres_req, item, requested_at) is not None for item in items):
            failures.append((PAST_DATE, cred_def_id))
    return failures


def prepare_proof_request(proof_request: Mapping[str, Any]) -> dict[str, Any]:
    """Adds the kanon_nonrev referent VER-002 needs. CrMS calls this for every proof request."""
    refuse_past_date(proof_request)
    requested = dict(proof_request.get("requested_attributes") or {})
    if REFERENT in requested and requested[REFERENT] != {"name": REFERENT}:
        raise ValueError(f"requested_attributes.{REFERENT} is reserved for Kanon non-revocation")
    requested[REFERENT] = {"name": REFERENT}
    return {**proof_request, "requested_attributes": requested}
