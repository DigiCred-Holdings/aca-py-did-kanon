from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from ipaddress import IPv6Address
from typing import Any, Collection, Sequence
from urllib.parse import unquote

import base58

from did_kanon.v2_0.identifiers import KanonIdError, bytes32_to_fragment, fragment_to_bytes32

STATUS_NAMES: tuple[str, ...] = ("NONE", "PENDING", "APPROVED", "SUSPENDED", "REVOKED", "ARCHIVED")
SCHEMA_KINDS: tuple[str, ...] = ("GOVERNED", "ORG_OWNED")

VM_TYPES: tuple[str, ...] = (
    "Ed25519VerificationKey2020",
    "EcdsaSecp256k1VerificationKey2019",
    "Bls12381G2Key2020",
    "JsonWebKey2020",
    "Multikey",
)

SUITE_CONTEXTS: dict[str, str] = {
    "Ed25519VerificationKey2020": "https://w3id.org/security/suites/ed25519-2020/v1",
    "EcdsaSecp256k1VerificationKey2019": "https://w3id.org/security/suites/secp256k1-2019/v1",
    "Bls12381G2Key2020": "https://w3id.org/security/suites/bls12381-2020/v1",
    "JsonWebKey2020": "https://w3id.org/security/suites/jws-2020/v1",
    "Multikey": "https://w3id.org/security/multikey/v1",
}

DID_CONTEXT = "https://www.w3.org/ns/did/v1"

RELATIONSHIPS: tuple[tuple[str, str], ...] = (
    ("authentication", "authentication"),
    ("assertionMethod", "assertionMethod"),
    ("keyAgreement", "keyAgreement"),
    ("capabilityInvocation", "capabilityInvocation"),
    ("capabilityDelegation", "capabilityDelegation"),
)

_ED25519_PREFIX = b"\xed\x01"
_BLS_G2_PREFIX = b"\xeb\x01"

# A DID document on chain is public forever, so only public JWK members are ever written.
_JWK_PRIVATE = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
_JWK_PUBLIC: dict[str, tuple[str, ...]] = {"EC": ("crv", "x", "y"), "OKP": ("crv", "x"), "RSA": ("n", "e")}
_JWK_OPTIONAL = ("kid", "alg", "use", "key_ops")

_DOCUMENT_MEMBERS = ("@context", "id", "controller", "verificationMethod", "service", *(w3c_key for _, w3c_key in RELATIONSHIPS))
_KEY_MEMBERS: dict[str, str] = {"EcdsaSecp256k1VerificationKey2019": "publicKeyHex", "JsonWebKey2020": "publicKeyJwk"}

# RFC 3986 appendix A
_PCHAR = r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})"
_REG_NAME = r"(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})*"
_USERINFO = r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*"
_URI_RE = re.compile(
    rf"[A-Za-z][A-Za-z0-9+.\-]*:"
    rf"(?://(?:{_USERINFO}@)?(?:\[[0-9A-Fa-f:.]+\]|{_REG_NAME})(?::[0-9]*)?(?:/{_PCHAR}*)*|/?(?:{_PCHAR}+(?:/{_PCHAR}*)*)?)"
    rf"(?:\?(?:{_PCHAR}|[/?])*)?(?:#(?:{_PCHAR}|[/?])*)?"
)
# `new URL` in the SDK skips any number of slashes after a web scheme, so `https:///a` has the host `a`.
_WEB_RE = re.compile(r"(?:https?|wss?):/*(?:[^/?#]*@)?(\[[^\]]*\]|[^:/?#]*)(?::([0-9]*))?(?:[/?#].*)?", re.IGNORECASE)
_WEB_SCHEME_RE = re.compile(r"(?:https?|wss?):", re.IGNORECASE)
_BAD_HOST_RE = re.compile(r"[\x00-\x20\x7f#%/:<>?@\[\\\]^|]")
_IPV4_PART_RE = re.compile(r"0[xX][0-9A-Fa-f]*|[0-9]+")
_DID_RE = re.compile(r"did:[a-z0-9]+:(?:[A-Za-z0-9._:\-]|%[0-9A-Fa-f]{2})*(?:[A-Za-z0-9._\-]|%[0-9A-Fa-f]{2})")

# KanonDidRegistry MAX_ENTRIES and MAX_ALSO_KNOWN_AS
MAX_ALSO_KNOWN_AS = 16
MAX_ALSO_KNOWN_AS_BYTES = 512


class DidDocumentError(ValueError):
    pass


def status_name(value: int) -> str:
    return STATUS_NAMES[int(value)] if 0 <= int(value) < len(STATUS_NAMES) else f"UNKNOWN({value})"


def schema_kind_name(value: int) -> str:
    return SCHEMA_KINDS[int(value)] if 0 <= int(value) < len(SCHEMA_KINDS) else f"UNKNOWN({value})"


def iso8601(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def multibase_b58(prefix: bytes, key: bytes) -> str:
    return "z" + base58.b58encode(prefix + key).decode("ascii")


def _decode_multibase_b58(value: str, prefix: bytes, length: int, what: str) -> bytes:
    if not value.startswith("z"):
        raise DidDocumentError(f"{what}: publicKeyMultibase must be base58btc (z prefix)")
    try:
        raw = base58.b58decode(value[1:])
    except ValueError as err:
        raise DidDocumentError(f"{what}: invalid base58") from err
    if not raw.startswith(prefix) or len(raw) != len(prefix) + length:
        raise DidDocumentError(f"{what}: expected multicodec 0x{prefix.hex()} and a {length} byte key")
    return raw[len(prefix):]


def _field(obj: Any, name: str) -> Any:
    return obj[name] if isinstance(obj, dict) else getattr(obj, name)


def vm_to_w3c(did: str, vm: Any) -> dict[str, Any]:
    fragment = bytes32_to_fragment(bytes(_field(vm, "id")))
    vm_type = int(_field(vm, "vmType"))
    key = bytes(_field(vm, "publicKey"))
    if not 0 <= vm_type < len(VM_TYPES):
        raise DidDocumentError(f"unknown verification method type {vm_type}")
    type_name = VM_TYPES[vm_type]
    entry: dict[str, Any] = {"id": f"{did}#{fragment}", "type": type_name, "controller": did}
    if type_name == "Ed25519VerificationKey2020":
        entry["publicKeyMultibase"] = multibase_b58(_ED25519_PREFIX, key)
    elif type_name == "EcdsaSecp256k1VerificationKey2019":
        entry["publicKeyHex"] = key.hex()
    elif type_name == "Bls12381G2Key2020":
        entry["publicKeyMultibase"] = multibase_b58(_BLS_G2_PREFIX, key)
    elif type_name == "JsonWebKey2020":
        entry["publicKeyJwk"] = json.loads(key.decode("utf-8"))
    else:
        entry["publicKeyMultibase"] = key.decode("utf-8")
    return entry


def build_did_document(did: str, doc: Any, also_known_as: Sequence[str] = ()) -> dict[str, Any]:
    vms = [vm_to_w3c(did, vm) for vm in _field(doc, "verificationMethods")]
    contexts = [DID_CONTEXT]
    for vm in vms:
        ctx = SUITE_CONTEXTS[vm["type"]]
        if ctx not in contexts:
            contexts.append(ctx)
    out: dict[str, Any] = {"@context": contexts, "id": did, "controller": did, "verificationMethod": vms}
    if also_known_as:
        out["alsoKnownAs"] = list(also_known_as)
    for chain_key, w3c_key in RELATIONSHIPS:
        refs = [f"{did}#{bytes32_to_fragment(bytes(r))}" for r in _field(doc, chain_key)]
        if refs:
            out[w3c_key] = refs
    services = [
        {
            "id": f"{did}#{bytes32_to_fragment(bytes(_field(s, 'id')))}",
            "type": _field(s, "serviceType"),
            "serviceEndpoint": _field(s, "endpoint"),
        }
        for s in _field(doc, "services")
    ]
    if services:
        out["service"] = services
    return out


def _fragment_of(did: str, ref: str, what: str) -> str:
    if ref.startswith(did + "#"):
        frag = ref[len(did) + 1:]
    elif ref.startswith("#"):
        frag = ref[1:]
    else:
        raise DidDocumentError(f"{what} {ref!r} must be '#<fragment>' or '{did}#<fragment>'")
    try:
        fragment_to_bytes32(frag)
    except KanonIdError as err:
        raise DidDocumentError(f"{what} {ref!r}: {err}") from err
    return frag


def _vm_key(vm: dict[str, Any], type_name: str, where: str) -> bytes:
    if type_name == "Ed25519VerificationKey2020":
        if "publicKeyMultibase" in vm:
            return _decode_multibase_b58(vm["publicKeyMultibase"], _ED25519_PREFIX, 32, where)
        if "publicKeyBase58" in vm:
            try:
                raw = base58.b58decode(vm["publicKeyBase58"])
            except (ValueError, TypeError) as err:
                raise DidDocumentError(f"{where}: invalid base58") from err
            if len(raw) != 32:
                raise DidDocumentError(f"{where}: Ed25519 key must be 32 bytes")
            return raw
        raise DidDocumentError(f"{where}: Ed25519 key needs publicKeyMultibase")
    if type_name == "EcdsaSecp256k1VerificationKey2019":
        try:
            raw = bytes.fromhex(str(vm.get("publicKeyHex", "")).removeprefix("0x"))
        except ValueError as err:
            raise DidDocumentError(f"{where}: invalid publicKeyHex") from err
        if len(raw) != 33 or raw[0] not in (2, 3):
            raise DidDocumentError(f"{where}: secp256k1 key must be 33 byte compressed")
        return raw
    if type_name == "Bls12381G2Key2020":
        return _decode_multibase_b58(str(vm.get("publicKeyMultibase", "")), _BLS_G2_PREFIX, 96, where)
    if type_name == "JsonWebKey2020":
        return json.dumps(_public_jwk(vm.get("publicKeyJwk"), where), separators=(",", ":")).encode("utf-8")
    value = vm.get("publicKeyMultibase")
    if not isinstance(value, str) or not value:
        raise DidDocumentError(f"{where}: Multikey needs publicKeyMultibase")
    return value.encode("utf-8")


def _public_jwk(jwk: Any, where: str) -> dict[str, Any]:
    if not isinstance(jwk, dict):
        raise DidDocumentError(f"{where}: JsonWebKey2020 needs publicKeyJwk")
    private = [m for m in _JWK_PRIVATE if m in jwk]
    if private:
        raise DidDocumentError(f"{where}: publicKeyJwk has private key members {private}, rotate that key")
    kty = jwk.get("kty")
    if kty not in _JWK_PUBLIC:
        raise DidDocumentError(f"{where}: publicKeyJwk kty must be one of {sorted(_JWK_PUBLIC)}")
    missing = [m for m in _JWK_PUBLIC[kty] if not isinstance(jwk.get(m), str) or not jwk[m]]
    if missing:
        raise DidDocumentError(f"{where}: publicKeyJwk {kty} needs {missing}")
    allowed = ("kty", *_JWK_PUBLIC[kty], *_JWK_OPTIONAL)
    return {k: v for k, v in jwk.items() if k in allowed}


def _ipv4_part(part: str) -> int:
    if _IPV4_PART_RE.fullmatch(part) is None:
        raise ValueError(part)
    if part[:2] in ("0x", "0X"):
        return int(part[2:] or "0", 16)
    return int(part, 8 if part.startswith("0") else 10)


def _is_web_host(host: str) -> bool:
    if host.startswith("["):
        IPv6Address(host[1:-1])
        return True
    host = unquote(host, errors="strict")
    if not host or _BAD_HOST_RE.search(host):
        return False
    parts = host.removesuffix(".").split(".")
    if _IPV4_PART_RE.fullmatch(parts[-1]) is None:
        return True
    *head, last = [_ipv4_part(part) for part in parts]
    return len(head) < 4 and all(n < 256 for n in head) and last < 256 ** (4 - len(head))


def _is_absolute_uri(value: str) -> bool:
    if _URI_RE.fullmatch(value) is None:
        return False
    if _WEB_SCHEME_RE.match(value) is None:
        return True
    web = _WEB_RE.fullmatch(value)
    try:
        return web is not None and int(web[2] or "0") <= 65535 and _is_web_host(web[1])
    except ValueError:
        return False


def check_uri(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _is_absolute_uri(value):
        raise DidDocumentError(f"{what} must be an absolute URI (RFC 3986): {value!r}")
    return value


def check_also_known_as(value: Any, what: str = "also_known_as") -> list[str]:
    if not isinstance(value, list):
        raise DidDocumentError(f"{what} must be a list of DIDs")
    check_also_known_as_count(value, what)
    for i, entry in enumerate(value):
        if not isinstance(entry, str) or _DID_RE.fullmatch(entry) is None:
            raise DidDocumentError(f"{what}[{i}] must be a DID (did:<method>:<id>): {entry!r}")
        if len(entry) > MAX_ALSO_KNOWN_AS_BYTES:
            raise DidDocumentError(f"{what}[{i}] is longer than {MAX_ALSO_KNOWN_AS_BYTES} bytes")
        if entry in value[:i]:
            raise DidDocumentError(f"{what} lists {entry} twice")
    return value


def check_also_known_as_count(value: Collection[str], what: str = "also_known_as") -> None:
    if len(value) > MAX_ALSO_KNOWN_AS:
        raise DidDocumentError(f"{what} would have {len(value)} entries, at most {MAX_ALSO_KNOWN_AS} fit")


def _refuse_unsupported(obj: dict[str, Any], supported: Collection[str], where: str) -> None:
    extra = sorted(str(k) for k in obj if k not in supported)
    if extra:
        raise DidDocumentError(f"{where} has members the chain cannot store: {', '.join(extra)}")


def _check_fixed_members(did: str, document: dict[str, Any]) -> None:
    """The resolver derives these from the DID and the key types, so any other value would be lost."""
    if document.get("id", did) != did:
        raise DidDocumentError(f"id must be {did}")
    if document.get("controller", did) not in (did, [did]):
        raise DidDocumentError(f"controller must be {did}")
    contexts = document.get("@context", [])
    known = (DID_CONTEXT, *SUITE_CONTEXTS.values())
    for ctx in contexts if isinstance(contexts, list) else [contexts]:
        if ctx not in known:
            raise DidDocumentError(f"unsupported @context {ctx!r}")


def did_document_to_struct(did: str, document: dict[str, Any]) -> tuple[Any, ...]:
    """W3C style input to the KanonDidRegistry.DidDocument tuple."""
    _refuse_unsupported(document, _DOCUMENT_MEMBERS, "the DID document")
    _check_fixed_members(did, document)
    vms_in = document.get("verificationMethod") or []
    if not isinstance(vms_in, list) or not vms_in:
        raise DidDocumentError("verificationMethod must be a non empty list")
    vms: list[tuple[bytes, int, bytes]] = []
    for i, vm in enumerate(vms_in):
        where = f"verificationMethod[{i}]"
        if not isinstance(vm, dict):
            raise DidDocumentError(f"{where} must be an object")
        type_name = vm.get("type")
        if type_name not in VM_TYPES:
            raise DidDocumentError(f"{where}: unsupported type {type_name!r}")
        key_member = _KEY_MEMBERS.get(type_name, "publicKeyMultibase")
        if type_name == "Ed25519VerificationKey2020" and key_member not in vm:
            key_member = "publicKeyBase58"
        _refuse_unsupported(vm, ("id", "type", "controller", key_member), where)
        if vm.get("controller", did) != did:
            raise DidDocumentError(f"{where}: controller must be {did}")
        frag = _fragment_of(did, str(vm.get("id", "")), where)
        vms.append((fragment_to_bytes32(frag), VM_TYPES.index(type_name), _vm_key(vm, type_name, where)))

    rels: list[list[bytes]] = []
    for _chain_key, w3c_key in RELATIONSHIPS:
        refs = document.get(w3c_key) or []
        if not isinstance(refs, list):
            raise DidDocumentError(f"{w3c_key} must be a list")
        out: list[bytes] = []
        for ref in refs:
            if not isinstance(ref, str):
                raise DidDocumentError(f"{w3c_key} entries must be references, embedded methods are not supported")
            out.append(fragment_to_bytes32(_fragment_of(did, ref, w3c_key)))
        rels.append(out)

    services: list[tuple[bytes, str, str]] = []
    for i, svc in enumerate(document.get("service") or []):
        where = f"service[{i}]"
        if not isinstance(svc, dict):
            raise DidDocumentError(f"{where} must be an object")
        _refuse_unsupported(svc, ("id", "type", "serviceEndpoint"), where)
        frag = _fragment_of(did, str(svc.get("id", "")), where)
        svc_type, endpoint = svc.get("type"), svc.get("serviceEndpoint")
        if not isinstance(svc_type, str) or not svc_type or not isinstance(endpoint, str) or not endpoint:
            raise DidDocumentError(f"{where}: type and serviceEndpoint must be non empty strings")
        services.append((fragment_to_bytes32(frag), svc_type, check_uri(endpoint, f"{where}: serviceEndpoint")))

    return (vms, rels[0], rels[1], rels[2], rels[3], rels[4], services)


def utf8_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
