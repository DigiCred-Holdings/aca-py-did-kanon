from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Callable

import pytest

from did_kanon.v2_0.identifiers import (
    KanonIdError,
    ParsedKanonDid,
    ParsedKanonDidUrl,
    ParsedKanonObjectId,
    build_object_id,
    build_org_did,
    bytes16_to_uuid,
    bytes32_to_fragment,
    fragment_to_bytes32,
    is_reserved_vdr_name,
    is_uuid_v4,
    is_valid_vdr_name,
    kind_of,
    parse_did,
    parse_did_url,
    parse_kanon_id,
    parse_object_id,
    uuid_to_bytes16,
    uuid_to_hex16,
)

# tests/v2/data/identifiers.json is a verbatim copy of sdk/test/vectors/identifiers.json (the shared
# grammar vectors). Re-copy it when the sdk vectors change, do not edit it here.
VECTORS: dict[str, Any] = json.loads((Path(__file__).parent.parent / "data" / "identifiers.json").read_text())
VALID: list[dict[str, Any]] = VECTORS["valid"]
INVALID: list[dict[str, Any]] = VECTORS["invalid"]


def expect_code(fn: Callable[[], object], code: str) -> None:
    with pytest.raises(KanonIdError) as info:
        fn()
    assert info.value.code == code


def test_vector_coverage() -> None:
    assert len(VALID) >= 25
    assert len(INVALID) >= 50
    assert {v["kind"] for v in VALID} == {"did", "object", "didUrl"}


@pytest.mark.parametrize("v", VALID, ids=[v["input"] for v in VALID])
def test_valid_vector(v: dict[str, Any]) -> None:
    parsed = parse_kanon_id(v["input"])
    assert parsed is not None
    assert kind_of(parsed) == v["kind"]
    assert parsed.vdr == v["vdr"]
    assert parsed.org_uuid == v["orgUuid"]
    assert parsed.did == v["did"]
    assert uuid_to_hex16(v["orgUuid"]) == v["orgBytes16"]
    assert bytes16_to_uuid(v["orgBytes16"]) == v["orgUuid"]
    assert bytes16_to_uuid(uuid_to_bytes16(v["orgUuid"])) == v["orgUuid"]
    assert build_org_did(v["vdr"], v["orgUuid"]) == v["did"]
    assert parse_did(v["did"]) == ParsedKanonDid(did=v["did"], vdr=v["vdr"], org_uuid=v["orgUuid"])

    if v["kind"] == "did":
        assert parsed == ParsedKanonDid(did=v["did"], vdr=v["vdr"], org_uuid=v["orgUuid"])
        assert parse_object_id(v["input"]) is None
        assert parse_did_url(v["input"]) == ParsedKanonDidUrl(
            did_url=v["input"], did=v["did"], vdr=v["vdr"], org_uuid=v["orgUuid"]
        )
    if v["kind"] == "object":
        assert parsed == ParsedKanonObjectId(
            id=v["input"],
            did=v["did"],
            vdr=v["vdr"],
            org_uuid=v["orgUuid"],
            type=v["type"],
            object_uuid=v["objectUuid"],
        )
        assert parse_did(v["input"]) is None
        assert parse_did_url(v["input"]) is None
        assert uuid_to_hex16(v["objectUuid"]) == v["objectBytes16"]
        assert bytes16_to_uuid(v["objectBytes16"]) == v["objectUuid"]
        assert build_object_id(v["did"], v["type"], v["objectUuid"]) == v["input"]
    if v["kind"] == "didUrl":
        assert parsed == ParsedKanonDidUrl(
            did_url=v["input"], did=v["did"], vdr=v["vdr"], org_uuid=v["orgUuid"], fragment=v["fragment"]
        )
        assert parse_did(v["input"]) is None
        assert parse_object_id(v["input"]) is None
        assert "0x" + fragment_to_bytes32(v["fragment"]).hex() == v["fragmentBytes32"]
        assert bytes32_to_fragment(v["fragmentBytes32"]) == v["fragment"]


@pytest.mark.parametrize("v", INVALID, ids=[f"{v['reason']}:{v['input']!r}" for v in INVALID])
def test_invalid_vector(v: dict[str, Any]) -> None:
    s = v["input"]
    assert parse_kanon_id(s) is None
    assert parse_did(s) is None
    assert parse_object_id(s) is None
    assert parse_did_url(s) is None


def test_invalid_vectors_include_trailing_newline() -> None:
    assert any(v["input"].endswith("\n") for v in INVALID)


@pytest.mark.parametrize("name", VECTORS["vdrNames"]["valid"])
def test_valid_vdr_names(name: str) -> None:
    assert is_valid_vdr_name(name)
    assert not is_reserved_vdr_name(name)


@pytest.mark.parametrize("name", VECTORS["vdrNames"]["invalid"])
def test_invalid_vdr_names(name: str) -> None:
    assert not is_valid_vdr_name(name)
    expect_code(lambda: build_org_did(name, VALID[0]["orgUuid"]), "invalidVdrName")


@pytest.mark.parametrize("name", VECTORS["vdrNames"]["reserved"])
def test_reserved_vdr_names(name: str) -> None:
    assert not is_valid_vdr_name(name)
    assert is_reserved_vdr_name(name)
    expect_code(lambda: build_org_did(name, VALID[0]["orgUuid"]), "reservedVdrName")


def test_uuid_round_trip() -> None:
    for _ in range(200):
        u = str(uuid.uuid4())
        assert is_uuid_v4(u)
        assert bytes16_to_uuid(uuid_to_hex16(u)) == u
        assert bytes16_to_uuid(uuid_to_bytes16(u)) == u


def test_uuid_canonical_lowercase_from_upper_hex() -> None:
    v = VALID[0]
    assert bytes16_to_uuid("0x" + v["orgBytes16"][2:].upper()) == v["orgUuid"]


def test_uuid_rejects_non_v4_text() -> None:
    expect_code(lambda: uuid_to_bytes16("6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "invalidUuid")
    expect_code(lambda: uuid_to_bytes16(VALID[0]["orgUuid"].upper()), "invalidUuid")
    expect_code(lambda: uuid_to_bytes16(VALID[0]["orgUuid"] + "\n"), "invalidUuid")


@pytest.mark.parametrize(
    "value",
    [
        "0x6ba7b8109dad11d180b400c04fd430c8",
        "0x17c4485e033f42dbca1d2c8934f1b07d",
        "0x00000000000000000000000000000000",
        "17c4485e033f42db8a1d2c8934f1b07d",
        "0x17c4485e033f42db8a1d2c8934f1b0",
        "0x17c4485e033f42db8a1d2c8934f1b07d\n",
        b"\x00" * 15,
    ],
)
def test_bytes16_rejects(value: Any) -> None:
    expect_code(lambda: bytes16_to_uuid(value), "invalidUuid")


def test_fragment_round_trip() -> None:
    for f in ["a", "key-1", "x" * 32, "A.b_C-9"]:
        b = fragment_to_bytes32(f)
        assert len(b) == 32
        assert bytes32_to_fragment(b) == f
        assert bytes32_to_fragment("0x" + b.hex()) == f


@pytest.mark.parametrize("f", ["", "x" * 33, "a b", "a/b", "a#b", "kеy", "key-1\n"])
def test_fragment_rejects(f: str) -> None:
    expect_code(lambda: fragment_to_bytes32(f), "invalidFragment")


@pytest.mark.parametrize(
    "value",
    ["0x" + "0" * 64, "0x61006200" + "0" * 56, "0x2f" + "0" * 62, "0x61" + "0" * 60, "0xff" + "0" * 62],
)
def test_bytes32_rejects(value: str) -> None:
    expect_code(lambda: bytes32_to_fragment(value), "invalidFragment")


def test_builders() -> None:
    vdr = "ncedu"
    org = str(uuid.uuid4())
    did = build_org_did(vdr, org)
    assert parse_kanon_id(did) == ParsedKanonDid(did=did, vdr=vdr, org_uuid=org)
    for t in ("SCHEMA", "CLAIM_DEF", "REV_REG_DEF"):
        obj = str(uuid.uuid4())
        oid = build_object_id(did, t, obj)
        assert parse_kanon_id(oid) == ParsedKanonObjectId(
            id=oid, did=did, vdr=vdr, org_uuid=org, type=t, object_uuid=obj  # type: ignore[arg-type]
        )


def test_builders_reject() -> None:
    org = VALID[0]["orgUuid"]
    did = build_org_did("ncedu", org)
    expect_code(lambda: build_org_did("ncedu", org.upper()), "invalidUuid")
    expect_code(lambda: build_object_id(f"{did}#key-1", "SCHEMA", org), "invalidDid")
    expect_code(lambda: build_object_id("did:kanon:org:org:" + org, "SCHEMA", org), "invalidDid")
    expect_code(lambda: build_object_id(did, "CREDDEF", org), "invalidObjectId")
    expect_code(lambda: build_object_id(did, "SCHEMA", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "invalidUuid")
