"""KNR-2 encoding shared with the sdk, Credo and the circuit (contracts/docs/v2/REVOCATION.md section 4)."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from eth_utils.crypto import keccak

from did_kanon.v2_0.revocation.poseidon import P, poseidon

DEPTH = 24
N_ATTR = 16
N_PRED = 2
MAX_INSERT = 128
MAX_REVOKE = 32
LEAF_TAG = 1
NODE_TAG = 2
HOLDER_TAG = 3
PTAG_TAG = 4
REVEAL_TAG = 5
ENTRY_TAG = 6
# revokedAt of an entry that is not revoked, and asOf of a check for now.
LIVE = 2**64 - 1
NOW = 2**64 - 2
OP_NONE = 0
OP_GE = 1
OP_LE = 2
I32_OFFSET = 2**31
REVOC_DEF_TYPE = "KANON_NONREV_V2"
REFERENT = "kanon_nonrev"
ENTROPY_PREFIX = "kanon:hc1:"
ENTROPY_RE = re.compile("^kanon:hc1:[0-9a-f]{64}$")

_DECIMAL_RE = re.compile("-?(0|[1-9][0-9]*)")
_WIRE_DECIMAL_RE = re.compile("0|[1-9][0-9]{0,77}")
_BASE64URL_RE = re.compile("[A-Za-z0-9_-]*")
_WHITESPACE_RE = re.compile("[ \t\n\r]")
_WIRE_KEYS = {"v", "tagSalt", "presentationTag", "entries"}
_PROOF_KEYS = {"credDefId", "referents", "root", "proof"}
_REVOKED_KEYS = {"credDefId", "referents", "revoked"}
_REPEATED_KEYS = {"tagSalt", "presentationTag"}


class KanonUnbindable(ValueError):
    pass


class KanonBindingMismatch(ValueError):
    pass


def normalize_attr(name: str) -> str:
    """REVOCATION.md section 4: lower case, then remove ASCII space, tab, LF and CR only."""
    return _WHITESPACE_RE.sub("", name.lower())


def slots(attr_names: Iterable[str]) -> list[str]:
    names = sorted(normalize_attr(n) for n in attr_names)
    if len(names) > N_ATTR:
        raise KanonUnbindable(f"a revocable cred def takes at most {N_ATTR} attributes, got {len(names)}")
    if len(set(names)) != len(names):
        raise KanonUnbindable("attribute names collide after normalization")
    return names


def slot_of(slot_names: Sequence[str], name: str) -> int:
    try:
        return slot_names.index(normalize_attr(name))
    except ValueError as err:
        raise KanonUnbindable(f"unknown attribute {name!r}") from err


def felt(encoded: str) -> int:
    """REVOCATION.md section 4. Canonical decimals only, and a non-i32 value may not reduce into the i32 felt range."""
    if not isinstance(encoded, str) or _DECIMAL_RE.fullmatch(encoded) is None or encoded == "-0":
        raise KanonUnbindable(f"encoded value is not a canonical decimal integer: {encoded!r}")
    value = int(encoded)
    if -I32_OFFSET <= value < I32_OFFSET:
        return value + I32_OFFSET
    reduced = value % P
    if reduced < 2**32:
        raise KanonUnbindable(f"encoded value collides with the i32 range: {encoded!r}")
    return reduced


def map_predicate(p_type: str, p_value: int) -> tuple[int, int]:
    if isinstance(p_value, bool) or not isinstance(p_value, int):
        raise KanonUnbindable(f"predicate value is not an integer: {p_value!r}")
    mapped = {
        ">=": (OP_GE, p_value),
        ">": (OP_GE, p_value + 1),
        "<=": (OP_LE, p_value),
        "<": (OP_LE, p_value - 1),
    }.get(p_type)
    if mapped is None:
        raise KanonUnbindable(f"unknown predicate type {p_type!r}")
    op, threshold = mapped[0], mapped[1] + I32_OFFSET
    if not 0 <= threshold < 2**32:
        raise KanonUnbindable(f"predicate {p_type} {p_value} is outside the 32 bit range")
    return op, threshold


def cred_def_key(issuer_org_id: bytes, cred_def_id: bytes) -> bytes:
    return keccak(issuer_org_id.ljust(32, b"\x00") + cred_def_id.ljust(32, b"\x00"))


def cred_def_felt(issuer_org_id: bytes, cred_def_id: bytes) -> int:
    return int.from_bytes(cred_def_key(issuer_org_id, cred_def_id), "big") % P


def holder_commitment(entropy: Any) -> Optional[int]:
    if not isinstance(entropy, str) or ENTROPY_RE.fullmatch(entropy) is None:
        return None
    commitment = int(entropy[len(ENTROPY_PREFIX):], 16)
    return commitment if 0 < commitment < P else None


def attribute_felts(slot_names: Sequence[str], values: Mapping[str, Mapping[str, Any]]) -> list[int]:
    by_slot: dict[str, str] = {}
    for name, value in values.items():
        key = normalize_attr(name)
        if key in by_slot:
            raise KanonUnbindable(f"attribute {name!r} appears twice")
        by_slot[key] = value["encoded"]
    if sorted(by_slot) != list(slot_names):
        raise KanonUnbindable("credential values do not match the schema attributes")
    felts = [felt(by_slot[s]) for s in slot_names]
    return felts + [0] * (N_ATTR - len(felts))


def leaf_hash(credential_def_felt: int, attrs: Sequence[int], commitment: int) -> int:
    return poseidon([LEAF_TAG, credential_def_felt, poseidon(attrs), commitment])


def entry_hash(leaf: int, issued_at: int, revoked_at: int) -> int:
    return poseidon([ENTRY_TAG, leaf, issued_at + revoked_at * 2**64])


def reveal_digest(mask: Sequence[int], masked: Sequence[int], triples: Sequence[tuple[int, int, int]]) -> int:
    if len(mask) != N_ATTR or len(masked) != N_ATTR:
        raise ValueError(f"mask and masked values take {N_ATTR} slots")
    if len(triples) > N_PRED:
        raise KanonUnbindable(f"at most {N_PRED} predicates per credential")
    padded = sorted(triples) + [(0, 0, 0)] * (N_PRED - len(triples))
    mask_num = sum(bit << i for i, bit in enumerate(mask))
    return poseidon([REVEAL_TAG, mask_num, poseidon(masked), poseidon([v for t in padded for v in t])])


def zero_hashes() -> list[int]:
    zeros = [0]
    for _ in range(DEPTH):
        zeros.append(poseidon([NODE_TAG, zeros[-1], zeros[-1]]))
    return zeros


@dataclass(frozen=True)
class WireEntry:
    cred_def_id: str
    referents: tuple[str, ...]
    root: int = 0
    proof: tuple[int, ...] = ()
    revoked: bool = False


@dataclass(frozen=True)
class Wire:
    tag_salt: int
    presentation_tag: int
    entries: tuple[WireEntry, ...]


def _int(value: Any) -> int:
    if not isinstance(value, str) or _WIRE_DECIMAL_RE.fullmatch(value) is None:
        raise ValueError(f"not a decimal string: {value!r}")
    return int(value)


def decode_wire(value: str) -> Wire:
    if _BASE64URL_RE.fullmatch(value) is None:
        raise ValueError("a kanon_nonrev value is base64url without padding")
    padded = value + "=" * (-len(value) % 4)
    data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    if not isinstance(data, dict) or set(data) != _WIRE_KEYS or data["v"] != 2:
        raise ValueError("not a v2 kanon_nonrev value")
    if not isinstance(data["entries"], list) or not data["entries"]:
        raise ValueError("a kanon_nonrev value has at least one entry")
    tag_salt, tag = _int(data["tagSalt"]), _int(data["presentationTag"])
    entries: list[WireEntry] = []
    for e in data["entries"]:
        if not isinstance(e, dict) or not isinstance(e.get("credDefId"), str) or not isinstance(e.get("referents"), list):
            raise ValueError("malformed kanon_nonrev entry")
        if not all(isinstance(r, str) for r in e["referents"]):
            raise ValueError("a kanon_nonrev referent is a string")
        referents = tuple(e["referents"])
        if set(e) == _REVOKED_KEYS and e["revoked"] is True:
            entries.append(WireEntry(cred_def_id=e["credDefId"], referents=referents, revoked=True))
            continue
        if set(e) - _REPEATED_KEYS != _PROOF_KEYS:
            raise ValueError("a kanon_nonrev entry is either a proof or revoked")
        proof = e["proof"]
        if not isinstance(proof, list) or len(proof) != 8:
            raise ValueError("a kanon_nonrev proof has 8 words")
        if ("tagSalt" in e and e["tagSalt"] != data["tagSalt"]) or (
            "presentationTag" in e and e["presentationTag"] != data["presentationTag"]
        ):
            raise KanonBindingMismatch("entry tag or salt differs from the presentation")
        entries.append(
            WireEntry(
                cred_def_id=e["credDefId"],
                referents=referents,
                root=_int(e["root"]),
                proof=tuple(_int(w) for w in proof),
            )
        )
    return Wire(tag_salt=tag_salt, presentation_tag=tag, entries=tuple(entries))
