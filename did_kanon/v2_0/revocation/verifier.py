"""VER-002: KNR-2 non-revocation check for revocable did:kanon cred defs (contracts/docs/v2/REVOCATION.md section 7)."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.contracts.chain import MAX_HEAD_LAG_SECONDS, Head
from did_kanon.v2_0.converters import iso8601
from did_kanon.v2_0.errors import KanonError
from did_kanon.v2_0.identifiers import parse_did
from did_kanon.v2_0.revocation.encoding import (
    N_ATTR,
    NOW,
    REFERENT,
    KanonBindingMismatch,
    KanonUnbindable,
    decode_wire,
    felt,
    map_predicate,
    normalize_attr,
    reveal_digest,
    slot_of,
    slots,
)
from did_kanon.v2_0.revocation.poseidon import P

VER002_MESSAGE_PREFIX = "kanon_ver002"
STATUS_MESSAGE_PREFIX = "kanon_nonrev_status"
STALE_RETRY_SECONDS = 6.0
STALE_RETRY_POLL_SECONDS = 0.5
RESULT_OK = 0
RESULT_ROOT_NOT_ACCEPTED = 4
RESULT_INVALID_AS_OF = 7

MISSING = "kanon_rev_missing"
REQUEST = "kanon_rev_request"
UNBINDABLE = "kanon_rev_unbindable"
BINDING = "kanon_rev_binding"
RPC = "kanon_rev_rpc"
STALE = "kanon_rev_stale"
AS_OF = "kanon_rev_as_of"
INVALID = "kanon_rev_invalid"
PAST_DATE = "kanon_rev_past_date"
REVOKED = "kanon_revoked"
VER001 = "ver001"

# No cred def to name: the request asked about a date and nothing revocable was checked.
NO_CRED_DEF = "-"
_RETRIED = {RESULT_ROOT_NOT_ACCEPTED: STALE, RESULT_INVALID_AS_OF: AS_OF}

PAST_DATE_GRACE_SECONDS = 60
_DATED_NAME_RE = re.compile("kanon_nonrev_at:([1-9][0-9]{0,11})")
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
        """One note per failure, kanon_revoked last because it is the headline only when nothing else failed."""
        notes = [f"{VER002_MESSAGE_PREFIX}::{reason}::{cred_def_id}" for reason, cred_def_id in self.failures]
        return sorted(notes, key=is_revoked_note)

    def serialize(self) -> dict[str, Any]:
        return {"ok": self.ok, "checked": self.checked, "failures": self.notes()}


def is_revoked_note(note: str) -> bool:
    return note.startswith(f"{VER002_MESSAGE_PREFIX}::{REVOKED}::")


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


def _as_of_from_name(name: Any) -> Optional[int]:
    if name == REFERENT:
        return NOW
    dated = _DATED_NAME_RE.fullmatch(name) if isinstance(name, str) else None
    return int(dated[1]) if dated else None


def request_as_of(pres_req: Mapping[str, Any]) -> Optional[int]:
    """The moment `kanon_nonrev` asks about: NOW, unix seconds, or None without the referent. Raises ValueError for
    any other shape, and for a kanon_nonrev name anywhere else in the request."""
    as_of = None
    for section in _REQUEST_SECTIONS:
        for referent, item in (pres_req.get(section) or {}).items():
            spec = item if isinstance(item, dict) else {}
            if section == "requested_attributes" and referent == REFERENT:
                name = spec.get("name")
                as_of = _as_of_from_name(name)
                if as_of is None or spec not in ({"name": name}, {"name": name, "restrictions": []}):
                    raise ValueError(
                        f'{REFERENT} must be {{"name": "{REFERENT}"}} or {{"name": "{REFERENT}_at:<unix seconds>"}} '
                        "and nothing else"
                    )
                continue
            names = [spec.get("name"), *(spec.get("names") or [])]
            if any(isinstance(n, str) and normalize_attr(n).startswith(REFERENT) for n in names):
                raise ValueError(f"{section}.{referent} has a name reserved for requested_attributes.{REFERENT}")
    return as_of


def shared_as_revoked(pres_req: Mapping[str, Any], pres: Mapping[str, Any]) -> bool:
    """Whether the holder answered a request about now with a revoked entry. Needs no chain, so it also holds when
    the checks stopped before they read the entry."""
    value = ((pres.get("requested_proof") or {}).get("self_attested_attrs") or {}).get(REFERENT)
    try:
        return request_as_of(pres_req) == NOW and any(e.revoked for e in decode_wire(value).entries)
    except (ValueError, TypeError):
        return False


def unchecked(pres_req: Mapping[str, Any]) -> Ver002Result:
    """The result when no revocable did:kanon credential was presented. Only a request about now can pass."""
    try:
        as_of = request_as_of(pres_req)
    except ValueError:
        return Ver002Result(failures=[(REQUEST, NO_CRED_DEF)])
    return Ver002Result(failures=[] if as_of in (None, NOW) else [(MISSING, NO_CRED_DEF)])


def _moment(as_of: int) -> str:
    try:
        return iso8601(as_of)
    except (ValueError, OverflowError):
        return f"unix time {as_of}"


def non_revocation_status(pres_req: Mapping[str, Any], result: Ver002Result, proven: bool) -> dict[str, Any]:
    """What to show for the request. `proven` is whether the AnonCreds proof and VER-001 passed."""
    try:
        as_of = request_as_of(pres_req)
    except ValueError:
        as_of = None
    if as_of is None:
        return {"mode": None, "as_of": None, "status": None}
    passed = proven and result.ok and bool(result.checked)
    if as_of != NOW:
        text = "no revocation recorded as of" if passed else "could not confirm the status as of"
        return {"mode": "dated", "as_of": as_of, "status": f"{text} {_moment(as_of)}"}
    if passed:
        return {"mode": "now", "as_of": None, "status": "not revoked now"}
    only_revoked = proven and {reason for reason, _ in result.failures} == {REVOKED}
    return {"mode": "now", "as_of": None, "status": "revoked" if only_revoked else None}


def status_notes(pres_req: Mapping[str, Any], result: Ver002Result, proven: bool) -> list[str]:
    shown = non_revocation_status(pres_req, result, proven)
    if shown["status"] is None:
        return []
    return [f"{STATUS_MESSAGE_PREFIX}::{shown['mode']}::{shown['as_of'] or '-'}::{shown['status']}"]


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
        return unchecked(pres_req)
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
        return result if result.failures else unchecked(pres_req)

    def fail_all(reason: str) -> Ver002Result:
        result.failures.extend((reason, cred_def_id) for _, cred_def_id in targets)
        return result

    if head_lag_failure(head, now) is not None:
        return fail_all(RPC)
    requested_proof = pres.get("requested_proof") or {}
    value = (requested_proof.get("self_attested_attrs") or {}).get(REFERENT)
    try:
        as_of = request_as_of(pres_req)
    except ValueError:
        return fail_all(REQUEST)
    if as_of is None or not isinstance(value, str):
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
        if entry.revoked:
            result.failures.append((REVOKED if as_of == NOW else MISSING, cred_def_id))
            continue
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

    codes = await _verify_all(client, calls, head, as_of)
    if may_retry and any(code in _RETRIED for code in codes):
        newer = await _newer_head(client, head, now)
        if newer is not None:
            codes = await _verify_all(client, calls, newer, as_of)
            if authorize_at is not None and await authorize_at(newer):
                result.failures.extend((VER001, cred_def_id) for cred_def_id, _ in calls)
                return result
    for (cred_def_id, _), code in zip(calls, codes):
        if code is None:
            result.failures.append((RPC, cred_def_id))
        elif code != RESULT_OK:
            result.failures.append((_RETRIED.get(code, INVALID), cred_def_id))
    return result


async def _verify_all(
    client: KanonClient, calls: Sequence[tuple[str, tuple[Any, ...]]], head: Head, as_of: int
) -> list[Optional[int]]:
    codes: list[Optional[int]] = []
    for cred_def_id, (proof, root, nonce, digest, presentation_tag, tag_salt) in calls:
        try:
            codes.append(
                await client.verify_non_revocation(
                    cred_def_id, proof, root, nonce, digest, presentation_tag, tag_salt, head, as_of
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
                    f"{section}.{referent} asks for non-revocation at a past date (non_revoked.to {to}). did:kanon "
                    f"does not read non_revoked, so leave it out and ask with the name {REFERENT}_at:{to} under "
                    f"requested_attributes.{REFERENT} (as_of on /did-kanon/v2/proof-request/prepare)"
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


def refuse_unusable(pres_req: Mapping[str, Any], now: Callable[[], float] = time.time) -> None:
    """Raises ValueError when a verifier is about to send a request whose Kanon check can never answer what it asks."""
    refuse_past_date(pres_req, now)
    as_of = request_as_of(pres_req)
    if as_of is not None and as_of != NOW and as_of >= int(now()):
        raise ValueError(f"{REFERENT}_at:{as_of} is not in the past")


def prepare_proof_request(
    proof_request: Mapping[str, Any], as_of: Optional[int] = None, now: Callable[[], float] = time.time
) -> dict[str, Any]:
    """Adds the kanon_nonrev referent VER-002 needs. CrMS calls this for every proof request. `as_of` is the past
    moment to ask about in unix seconds, left out it asks about now."""
    name = REFERENT if as_of is None else f"{REFERENT}_at:{as_of}"
    asked = _as_of_from_name(name)
    if asked is None:
        raise ValueError(f"as_of must be whole unix seconds above zero, got {as_of!r}")
    if request_as_of(proof_request) not in (None, asked):
        raise ValueError(f"requested_attributes.{REFERENT} already asks about another moment")
    requested = {**(proof_request.get("requested_attributes") or {}), REFERENT: {"name": name}}
    prepared = {**proof_request, "requested_attributes": requested}
    refuse_unusable(prepared, now)
    return prepared


def answer_proposal(proposal: Mapping[str, Any], now: Callable[[], float] = time.time) -> dict[str, Any]:
    """The request a verifier sends for a holder's proposal. The holder's kanon_nonrev is dropped for our own, which
    asks about now."""
    attributes = dict(proposal.get("requested_attributes") or {})
    dropped = attributes.pop(REFERENT, None)
    request = {**proposal, "requested_attributes": attributes}
    items = [*attributes.values(), *(proposal.get("requested_predicates") or {}).values()]
    if dropped is None and not any(isinstance(item, dict) and _names_kanon(item) for item in items):
        refuse_unusable(request, now)
        return request
    return prepare_proof_request(request, now=now)
