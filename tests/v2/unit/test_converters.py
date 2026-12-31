from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any

import base58
import pytest

from did_kanon.v2_0.converters import (
    DidDocumentError,
    build_did_document,
    check_also_known_as,
    check_uri,
    did_document_to_struct,
    iso8601,
    status_name,
)
from did_kanon.v2_0.identifiers import fragment_to_bytes32

DID = "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
ED_KEY = bytes(range(32))
SECP_KEY = b"\x02" + bytes(range(1, 33))
BLS_KEY = bytes(range(96))
JWK = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
MULTIKEY = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"


def vm(fragment: str, vm_type: int, key: bytes) -> SimpleNamespace:
    return SimpleNamespace(id=fragment_to_bytes32(fragment), vmType=vm_type, publicKey=key)


def chain_doc() -> SimpleNamespace:
    return SimpleNamespace(
        verificationMethods=[
            vm("key-1", 0, ED_KEY),
            vm("k1", 1, SECP_KEY),
            vm("bls", 2, BLS_KEY),
            vm("jwk", 3, json.dumps(JWK, separators=(",", ":")).encode()),
            vm("multi", 4, MULTIKEY.encode()),
        ],
        authentication=[fragment_to_bytes32("key-1")],
        assertionMethod=[fragment_to_bytes32("key-1"), fragment_to_bytes32("bls")],
        keyAgreement=[],
        capabilityInvocation=[fragment_to_bytes32("k1")],
        capabilityDelegation=[],
        services=[SimpleNamespace(id=fragment_to_bytes32("didcomm"), serviceType="DIDCommMessaging", endpoint="https://agent.example")],
    )


def test_did_document_builder() -> None:
    doc = build_did_document(DID, chain_doc())
    assert doc["@context"] == [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/suites/ed25519-2020/v1",
        "https://w3id.org/security/suites/secp256k1-2019/v1",
        "https://w3id.org/security/suites/bls12381-2020/v1",
        "https://w3id.org/security/suites/jws-2020/v1",
        "https://w3id.org/security/multikey/v1",
    ]
    assert doc["id"] == DID and doc["controller"] == DID
    vms = {v["id"]: v for v in doc["verificationMethod"]}
    ed = vms[f"{DID}#key-1"]
    assert ed["type"] == "Ed25519VerificationKey2020"
    assert ed["controller"] == DID
    assert ed["publicKeyMultibase"] == "z" + base58.b58encode(b"\xed\x01" + ED_KEY).decode()
    assert vms[f"{DID}#k1"]["publicKeyHex"] == SECP_KEY.hex()
    assert vms[f"{DID}#bls"]["publicKeyMultibase"] == "z" + base58.b58encode(b"\xeb\x01" + BLS_KEY).decode()
    assert vms[f"{DID}#jwk"]["publicKeyJwk"] == JWK
    assert vms[f"{DID}#multi"]["publicKeyMultibase"] == MULTIKEY
    assert doc["authentication"] == [f"{DID}#key-1"]
    assert doc["assertionMethod"] == [f"{DID}#key-1", f"{DID}#bls"]
    assert doc["capabilityInvocation"] == [f"{DID}#k1"]
    assert "keyAgreement" not in doc
    assert doc["service"] == [{"id": f"{DID}#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://agent.example"}]


def test_did_document_only_used_contexts() -> None:
    d = SimpleNamespace(
        verificationMethods=[vm("key-1", 0, ED_KEY)],
        authentication=[],
        assertionMethod=[],
        keyAgreement=[],
        capabilityInvocation=[],
        capabilityDelegation=[],
        services=[],
    )
    doc = build_did_document(DID, d)
    assert doc["@context"] == ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1"]
    assert "service" not in doc


def test_also_known_as_is_shown_only_when_set() -> None:
    links = ["did:web:a.example", "https://a.example"]
    assert build_did_document(DID, chain_doc(), links)["alsoKnownAs"] == links
    assert "alsoKnownAs" not in build_did_document(DID, chain_doc(), [])


def test_struct_round_trip() -> None:
    original = chain_doc()
    doc = build_did_document(DID, original)
    vms, auth, assertion, agreement, invocation, delegation, services = did_document_to_struct(DID, doc)
    assert [(v[0], v[1], v[2]) for v in vms] == [
        (bytes(v.id), v.vmType, bytes(v.publicKey)) for v in original.verificationMethods
    ]
    assert auth == original.authentication
    assert assertion == original.assertionMethod
    assert agreement == [] and delegation == []
    assert invocation == original.capabilityInvocation
    assert services == [(fragment_to_bytes32("didcomm"), "DIDCommMessaging", "https://agent.example")]


def test_struct_accepts_relative_ids() -> None:
    doc: dict[str, Any] = {
        "verificationMethod": [
            {"id": "#key-1", "type": "Ed25519VerificationKey2020", "publicKeyBase58": base58.b58encode(ED_KEY).decode()}
        ],
        "authentication": ["#key-1"],
        "service": [{"id": "#oca", "type": "LinkedDomains", "serviceEndpoint": "https://x.example"}],
    }
    vms, auth, *_rest, services = did_document_to_struct(DID, doc)
    assert vms[0] == (fragment_to_bytes32("key-1"), 0, ED_KEY)
    assert auth == [fragment_to_bytes32("key-1")]
    assert services[0][0] == fragment_to_bytes32("oca")


@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"verificationMethod": [{"id": "#k", "type": "RsaVerificationKey2018"}]},
        {"verificationMethod": [{"id": "#k", "type": "Ed25519VerificationKey2020", "publicKeyMultibase": "zabc"}]},
        {"verificationMethod": [{"id": "#k", "type": "EcdsaSecp256k1VerificationKey2019", "publicKeyHex": "04" + "00" * 32}]},
        {"verificationMethod": [{"id": "did:kanon:other#k", "type": "Multikey", "publicKeyMultibase": "z1"}]},
        {"verificationMethod": [{"id": "#bad id", "type": "Multikey", "publicKeyMultibase": "z1"}]},
        {"verificationMethod": [{"id": "#k", "type": "Multikey", "publicKeyMultibase": "z1"}], "authentication": [{"id": "#e"}]},
        {"verificationMethod": [{"id": "#k", "type": "Multikey", "publicKeyMultibase": "z1"}], "service": [{"id": "#s", "type": ""}]},
    ],
)
def test_struct_rejects(doc: dict[str, Any]) -> None:
    with pytest.raises(DidDocumentError):
        did_document_to_struct(DID, doc)


ED_VM = {"id": "#key-1", "type": "Ed25519VerificationKey2020", "publicKeyBase58": base58.b58encode(ED_KEY).decode()}
SERVICE = {"id": "#s", "type": "LinkedDomains", "serviceEndpoint": "https://x.example"}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"alsoKnownAs": ["did:web:x.example"]}, "alsoKnownAs"),
        ({"proof": {}}, "proof"),
        ({"id": "did:web:x.example"}, "id must be"),
        ({"controller": "did:web:x.example"}, "controller must be"),
        ({"controller": [DID, "did:web:x.example"]}, "controller must be"),
        ({"@context": ["https://www.w3.org/ns/did/v1", "https://x.example/ctx"]}, "@context"),
        ({"@context": [{"x": "https://x.example/#x"}]}, "@context"),
        ({"verificationMethod": [{**ED_VM, "controller": "did:web:x.example"}]}, "controller must be"),
        ({"verificationMethod": [{**ED_VM, "revoked": "2026-01-01T00:00:00Z"}]}, "revoked"),
        ({"verificationMethod": [{**ED_VM, "publicKeyMultibase": MULTIKEY}]}, "publicKeyBase58"),
        ({"service": [{**SERVICE, "recipientKeys": ["#key-1"], "priority": 0}]}, "priority, recipientKeys"),
    ],
)
def test_struct_refuses_members_the_chain_would_lose(change: dict[str, Any], message: str) -> None:
    doc = {"@context": "https://www.w3.org/ns/did/v1", "id": DID, "controller": [DID], "verificationMethod": [ED_VM], "service": [SERVICE]}
    did_document_to_struct(DID, doc)
    with pytest.raises(DidDocumentError, match=message):
        did_document_to_struct(DID, {**doc, **change})


@pytest.mark.parametrize(
    "uri",
    [
        "did:web:a.example%3A3000:org",
        "https://user@a.example:8443/p/a;b=1?q=/?&r=%20#frag",
        "http://[2001:db8::1]:80/",
        "wss://a.example",
        "mailto:a@a.example",
        "urn:uuid:17c4485e-033f-42db-8a1d-2c8934f1b07d",
        "file:///a",
        "https:///a.example",
        "https://a.example:/",
        "https://a.example:65535/",
        "https://1.2.3.4./",
        "https://0x7f.1/",
        "https://[::ffff:1.2.3.4]/",
        "https://1.2.3.4.example/",
    ],
)
def test_check_uri_accepts(uri: str) -> None:
    assert check_uri(uri, "uri") == uri


@pytest.mark.parametrize(
    "uri",
    ["", "a.example", "/path", "//a.example/x", "#frag", "1http://a", "https://a.example/a b", "https://a.example/%zz",
     "https://a.example/\n", "https://a.example/\u00e9", "https://a.example:port", "https://a.example/[x]", "https://a.example/#a#b", None, 1,
     "https://", "https://a:99999/", "https://:80/", "wss://user@/", "https:?a", "https://[1.2]/", "https://[::::]/",
     "https://256.1.1.1/", "https://1.2.3.999/", "https://1.2.3.4.5/", "https://a.1/", "https://a%2Fb/", "https://a%FF.example/"],
)  # fmt: skip
def test_check_uri_refuses(uri: Any) -> None:
    with pytest.raises(DidDocumentError, match="absolute URI"):
        check_uri(uri, "uri")
    doc = {"verificationMethod": [ED_VM], "service": [{**SERVICE, "serviceEndpoint": uri}]}
    with pytest.raises(DidDocumentError, match="serviceEndpoint"):
        did_document_to_struct(DID, doc)


def test_status_and_time() -> None:
    assert [status_name(i) for i in range(6)] == ["NONE", "PENDING", "APPROVED", "SUSPENDED", "REVOKED", "ARCHIVED"]
    assert iso8601(0) == "1970-01-01T00:00:00Z"
    assert iso8601(1795000000) == "2026-11-18T11:06:40Z"


PRIVATE_OKP = {**JWK, "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}


@pytest.mark.parametrize(
    "jwk",
    [PRIVATE_OKP, {"kty": "oct", "k": "c2VjcmV0"}, {"kty": "RSA", "n": "x", "e": "AQAB", "p": "y"}, {"crv": "Ed25519", "x": "a"}],
    ids=["okp-d", "oct", "rsa-p", "no-kty"],
)
def test_f49_jwk_with_private_members_or_no_public_shape_is_refused(jwk: dict[str, Any]) -> None:
    doc = {"verificationMethod": [{"id": "#jwk", "type": "JsonWebKey2020", "publicKeyJwk": jwk}]}
    with pytest.raises(DidDocumentError):
        did_document_to_struct(DID, doc)


def test_f49_only_public_jwk_members_are_written() -> None:
    doc = {"verificationMethod": [{"id": "#jwk", "type": "JsonWebKey2020", "publicKeyJwk": {**JWK, "kid": "k1", "x5u": "https://x"}}]}
    (vms, *_rest) = did_document_to_struct(DID, doc)
    assert json.loads(vms[0][2]) == {**JWK, "kid": "k1"}


def test_f49_bad_base58_is_a_document_error() -> None:
    doc = {"verificationMethod": [{"id": "#k", "type": "Ed25519VerificationKey2020", "publicKeyBase58": "0OIl"}]}
    with pytest.raises(DidDocumentError):
        did_document_to_struct(DID, doc)


def test_an_unreferenced_mldsa44_multikey_round_trips_byte_exact() -> None:
    value = "u" + base64.urlsafe_b64encode(b"\x90\x24" + bytes(range(256)) * 5 + bytes(32)).decode().rstrip("=")
    doc = {
        "verificationMethod": [
            {"id": "#key-1", "type": "Ed25519VerificationKey2020", "publicKeyBase58": base58.b58encode(ED_KEY).decode()},
            {"id": "#key-pq", "type": "Multikey", "publicKeyMultibase": value},
        ],
        "authentication": ["#key-1"],
        "assertionMethod": ["#key-1"],
    }
    vms, auth, assertion, *_rest = did_document_to_struct(DID, doc)
    assert vms[1] == (fragment_to_bytes32("key-pq"), 4, value.encode())
    assert auth == assertion == [fragment_to_bytes32("key-1")]
    read = build_did_document(
        DID,
        SimpleNamespace(
            verificationMethods=[SimpleNamespace(id=i, vmType=t, publicKey=k) for i, t, k in vms],
            authentication=auth,
            assertionMethod=assertion,
            keyAgreement=[],
            capabilityInvocation=[],
            capabilityDelegation=[],
            services=[],
        ),
    )
    assert read["verificationMethod"][1] == {"id": f"{DID}#key-pq", "type": "Multikey", "controller": DID, "publicKeyMultibase": value}
    assert read["authentication"] == read["assertionMethod"] == [f"{DID}#key-1"]
    assert not {"keyAgreement", "capabilityInvocation", "capabilityDelegation"} & read.keys()
    assert did_document_to_struct(DID, read)[:3] == (vms, auth, assertion)


@pytest.mark.parametrize(
    "did", ["did:web:a.example", "did:web:a.example%3A8443:org:1", "did:kanon:wyedu:org:17c4485e", "did:x:" + "a" * 506]
)
def test_also_known_as_takes_dids(did: str) -> None:
    assert check_also_known_as([did]) == [did]


@pytest.mark.parametrize(
    "entry",
    [
        "https://a.example",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "did:web",
        "did:web:",
        "did:web:a.example:",
        "did:Web:a.example",
        "DID:web:a.example",
        "did:web:a.example/path",
        "did:web:a.example?q=1",
        "did:web:a.example#key-1",
        "did:web:a.example%3",
        "did:web:a example",
        "did:web:a.example\n",
        "did:web:é.example",
        "",
        1,
        "did:x:" + "a" * 507,
    ],
)
def test_also_known_as_refuses_anything_else(entry: Any) -> None:
    with pytest.raises(DidDocumentError):
        check_also_known_as([entry])


def test_also_known_as_refuses_duplicates_and_a_17th_entry() -> None:
    dids = [f"did:web:{i}.example" for i in range(17)]
    assert check_also_known_as(dids[:16]) == dids[:16]
    with pytest.raises(DidDocumentError, match="at most 16"):
        check_also_known_as(dids)
    with pytest.raises(DidDocumentError, match="twice"):
        check_also_known_as([dids[0], dids[1], dids[0]])
