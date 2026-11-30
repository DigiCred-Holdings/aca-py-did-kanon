from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal, Optional, Union

KanonObjectType = Literal["SCHEMA", "CLAIM_DEF", "REV_REG_DEF"]
KanonIdErrorCode = Literal[
    "invalidDid",
    "invalidObjectId",
    "invalidVdrName",
    "reservedVdrName",
    "invalidUuid",
    "invalidFragment",
]

KANON_OBJECT_TYPES: tuple[KanonObjectType, ...] = ("SCHEMA", "CLAIM_DEF", "REV_REG_DEF")
RESERVED_VDR_NAMES: tuple[str, ...] = ("org", "user", "kanon", "did", "schema", "creddef", "revreg")

_VDR_NAME = "[a-z][a-z0-9]{2,15}"
_UUID_V4 = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
_FRAGMENT = "[A-Za-z0-9._-]{1,32}"
_DID = f"did:kanon:({_VDR_NAME}):org:({_UUID_V4})"

# Always fullmatch: `$` in re.match would accept a trailing newline.
_VDR_NAME_RE = re.compile(_VDR_NAME)
_UUID_V4_RE = re.compile(_UUID_V4)
_FRAGMENT_RE = re.compile(_FRAGMENT)
_DID_RE = re.compile(_DID)
_OBJECT_ID_RE = re.compile(f"({_DID})/anoncreds/v0/(SCHEMA|CLAIM_DEF|REV_REG_DEF)/({_UUID_V4})")
_DID_URL_RE = re.compile(f"({_DID})(?:#({_FRAGMENT}))?")
_BYTES16_RE = re.compile("0x[0-9a-fA-F]{32}")
_BYTES32_RE = re.compile("0x[0-9a-fA-F]{64}")

KANON_DID_PREFIX_RE = re.compile(r"^did:kanon:")


class KanonIdError(ValueError):
    def __init__(self, code: KanonIdErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: KanonIdErrorCode = code


@dataclass(frozen=True)
class ParsedKanonDid:
    did: str
    vdr: str
    org_uuid: str


@dataclass(frozen=True)
class ParsedKanonObjectId:
    id: str
    did: str
    vdr: str
    org_uuid: str
    type: KanonObjectType
    object_uuid: str


@dataclass(frozen=True)
class ParsedKanonDidUrl:
    did_url: str
    did: str
    vdr: str
    org_uuid: str
    fragment: Optional[str] = None


ParsedKanonId = Union[ParsedKanonDid, ParsedKanonObjectId, ParsedKanonDidUrl]


def is_reserved_vdr_name(name: str) -> bool:
    return name in RESERVED_VDR_NAMES


def is_valid_vdr_name(name: str) -> bool:
    return _VDR_NAME_RE.fullmatch(name) is not None and not is_reserved_vdr_name(name)


def is_uuid_v4(s: str) -> bool:
    return _UUID_V4_RE.fullmatch(s) is not None


def uuid_to_bytes16(uuid: str) -> bytes:
    if not is_uuid_v4(uuid):
        raise KanonIdError("invalidUuid", f"not a lowercase v4 uuid: {uuid}")
    return bytes.fromhex(uuid.replace("-", ""))


def uuid_to_hex16(uuid: str) -> str:
    return "0x" + uuid_to_bytes16(uuid).hex()


def bytes16_to_uuid(value: Union[bytes, str]) -> str:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 16:
            raise KanonIdError("invalidUuid", f"not 16 bytes: {bytes(value).hex()}")
        h = bytes(value).hex()
    else:
        if _BYTES16_RE.fullmatch(value) is None:
            raise KanonIdError("invalidUuid", f"not a bytes16 hex value: {value}")
        h = value[2:].lower()
    uuid = f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    if not is_uuid_v4(uuid):
        raise KanonIdError("invalidUuid", f"bytes16 is not a v4 uuid: 0x{h}")
    return uuid


def fragment_to_bytes32(fragment: str) -> bytes:
    if _FRAGMENT_RE.fullmatch(fragment) is None:
        raise KanonIdError("invalidFragment", f"invalid fragment: {fragment!r}")
    return fragment.encode("ascii").ljust(32, b"\x00")


def bytes32_to_fragment(value: Union[bytes, str]) -> str:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 32:
            raise KanonIdError("invalidFragment", f"not 32 bytes: {bytes(value).hex()}")
        raw = bytes(value)
    else:
        if _BYTES32_RE.fullmatch(value) is None:
            raise KanonIdError("invalidFragment", f"not a bytes32 hex value: {value}")
        raw = bytes.fromhex(value[2:])
    end = raw.find(b"\x00")
    head, tail = (raw, b"") if end < 0 else (raw[:end], raw[end:])
    fragment = head.decode("latin-1")
    if tail.strip(b"\x00") or _FRAGMENT_RE.fullmatch(fragment) is None:
        raise KanonIdError("invalidFragment", f"bytes32 is not a valid fragment: 0x{raw.hex()}")
    return fragment


def _assert_vdr_name(vdr: str) -> None:
    if _VDR_NAME_RE.fullmatch(vdr) is None:
        raise KanonIdError("invalidVdrName", f"invalid VDR name: {vdr!r}")
    if is_reserved_vdr_name(vdr):
        raise KanonIdError("reservedVdrName", f"reserved VDR name: {vdr}")


def build_org_did(vdr: str, org_uuid: str) -> str:
    _assert_vdr_name(vdr)
    if not is_uuid_v4(org_uuid):
        raise KanonIdError("invalidUuid", f"not a lowercase v4 uuid: {org_uuid}")
    return f"did:kanon:{vdr}:org:{org_uuid}"


def build_object_id(did: str, type_: str, uuid: str) -> str:
    if parse_did(did) is None:
        raise KanonIdError("invalidDid", f"invalid did:kanon org DID: {did}")
    if type_ not in KANON_OBJECT_TYPES:
        raise KanonIdError("invalidObjectId", f"unknown object type: {type_}")
    if not is_uuid_v4(uuid):
        raise KanonIdError("invalidUuid", f"not a lowercase v4 uuid: {uuid}")
    return f"{did}/anoncreds/v0/{type_}/{uuid}"


def parse_did(s: str) -> Optional[ParsedKanonDid]:
    m = _DID_RE.fullmatch(s)
    if m is None or is_reserved_vdr_name(m.group(1)):
        return None
    return ParsedKanonDid(did=s, vdr=m.group(1), org_uuid=m.group(2))


def parse_object_id(s: str) -> Optional[ParsedKanonObjectId]:
    m = _OBJECT_ID_RE.fullmatch(s)
    if m is None or is_reserved_vdr_name(m.group(2)):
        return None
    return ParsedKanonObjectId(
        id=s,
        did=m.group(1),
        vdr=m.group(2),
        org_uuid=m.group(3),
        type=m.group(4),  # type: ignore[arg-type]
        object_uuid=m.group(5),
    )


def parse_did_url(s: str) -> Optional[ParsedKanonDidUrl]:
    m = _DID_URL_RE.fullmatch(s)
    if m is None or is_reserved_vdr_name(m.group(2)):
        return None
    return ParsedKanonDidUrl(
        did_url=s, did=m.group(1), vdr=m.group(2), org_uuid=m.group(3), fragment=m.group(4)
    )


def parse_kanon_id(s: str) -> Optional[ParsedKanonId]:
    obj = parse_object_id(s)
    if obj is not None:
        return obj
    url = parse_did_url(s)
    if url is None:
        return None
    if url.fragment is None:
        return ParsedKanonDid(did=url.did, vdr=url.vdr, org_uuid=url.org_uuid)
    return url


def kind_of(parsed: ParsedKanonId) -> str:
    if isinstance(parsed, ParsedKanonObjectId):
        return "object"
    if isinstance(parsed, ParsedKanonDidUrl):
        return "didUrl"
    return "did"

