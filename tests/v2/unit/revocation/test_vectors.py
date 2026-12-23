from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from did_kanon.v2_0.revocation import encoding as enc
from did_kanon.v2_0.revocation.poseidon import P, poseidon
from did_kanon.v2_0.revocation.verifier import request_as_of, statement_digest, sub_proof_referents

DATA = Path(__file__).resolve().parents[2] / "data" / "revocation-v2.json"
SDK_COPY = Path(__file__).resolve().parents[5] / "sdk" / "test" / "vectors" / "revocation-v2.json"
V: dict[str, Any] = json.loads(DATA.read_text())


@pytest.mark.skipif(not SDK_COPY.exists(), reason="sdk is not checked out next to aca-py-did-kanon")
def test_vector_copy_matches_sdk() -> None:
    assert json.loads(SDK_COPY.read_text()) == V


def test_constants() -> None:
    c = V["constants"]
    assert int(c["p"]) == P
    assert (c["depth"], c["nAttr"], c["nPred"]) == (enc.DEPTH, enc.N_ATTR, enc.N_PRED)
    assert c["tags"] == {
        "LEAF_TAG": enc.LEAF_TAG,
        "NODE_TAG": enc.NODE_TAG,
        "HOLDER_TAG": enc.HOLDER_TAG,
        "PTAG_TAG": enc.PTAG_TAG,
        "REVEAL_TAG": enc.REVEAL_TAG,
        "ENTRY_TAG": enc.ENTRY_TAG,
    }
    assert (c["maxInsert"], int(c["live"]), int(c["now"])) == (enc.MAX_INSERT, enc.LIVE, enc.NOW)
    assert c["wireVersion"] == V["presentation"]["wire"]["object"]["v"] == 2
    assert c["predicateOps"] == {"NONE": enc.OP_NONE, "GE": enc.OP_GE, "LE": enc.OP_LE}
    assert int(c["i32Offset"]) == enc.I32_OFFSET
    assert c["entropyPrefix"] == enc.ENTROPY_PREFIX
    assert c["entropyPattern"] == enc.ENTROPY_RE.pattern
    assert c["revocDefType"] == enc.REVOC_DEF_TYPE


def test_poseidon_t4_and_zero_hashes() -> None:
    assert str(poseidon(V["poseidonT4"]["inputs"])) == V["poseidonT4"]["hash"]
    zeros = enc.zero_hashes()
    assert [str(z) for z in zeros] == V["zeros"]
    assert str(zeros[enc.DEPTH]) == V["zeroRoot"]


@pytest.mark.parametrize("case", V["entryHashes"])
def test_entry_hash(case: dict[str, Any]) -> None:
    assert str(enc.entry_hash(int(case["leaf"]), int(case["issuedAt"]), int(case["revokedAt"]))) == case["entry"]


def test_poseidon_rejects_non_field_inputs() -> None:
    with pytest.raises(ValueError):
        poseidon([P])
    with pytest.raises(ValueError):
        poseidon([])


@pytest.mark.parametrize("case", V["credDefFeltCases"])
def test_cred_def_felt(case: dict[str, Any]) -> None:
    org, cid = bytes.fromhex(case["issuerOrgId"][2:]), bytes.fromhex(case["credDefId"][2:])
    assert "0x" + enc.cred_def_key(org, cid).hex() == case["credDefKey"]
    assert str(enc.cred_def_felt(org, cid)) == case["credDefFelt"]


def test_slots() -> None:
    s = V["slots"]
    assert [enc.normalize_attr(n) for n in s["attrNames"]] == s["normalized"]
    assert enc.slots(s["attrNames"]) == s["sorted"]
    for case in s["normalizationCases"]:
        assert enc.normalize_attr(case["input"]) == case["normalized"]
    with pytest.raises(enc.KanonUnbindable):
        enc.slots([f"a{i}" for i in range(17)])
    with pytest.raises(enc.KanonUnbindable):
        enc.slots(["First Name", "firstname"])


@pytest.mark.parametrize("case", V["slots"]["orderCases"])
def test_slot_order_is_code_point_order(case: dict[str, Any]) -> None:
    assert enc.slots(case["attrNames"]) == case["sorted"]


@pytest.mark.parametrize("case", V["felt"])
def test_felt(case: dict[str, Any]) -> None:
    assert str(enc.felt(case["encoded"])) == case["felt"]


def test_invalid_felt_vectors_cover_the_known_cases() -> None:
    assert {"007", "00", "-0", "+7", "2147483648"} <= set(V["feltInvalid"])


@pytest.mark.parametrize("encoded", V["feltInvalid"])
def test_felt_refuses_non_canonical_and_colliding(encoded: str) -> None:
    with pytest.raises(enc.KanonUnbindable):
        enc.felt(encoded)


@pytest.mark.parametrize("case", V["predicates"])
def test_predicates(case: dict[str, Any]) -> None:
    if case["bindable"]:
        assert enc.map_predicate(case["pType"], case["pValue"]) == (case["op"], int(case["thr"]))
    else:
        with pytest.raises(enc.KanonUnbindable):
            enc.map_predicate(case["pType"], case["pValue"])


@pytest.mark.parametrize("holder", V["holders"])
def test_holder_leaf(holder: dict[str, Any]) -> None:
    commitment = enc.holder_commitment(holder["entropy"])
    assert commitment is not None and str(commitment) == holder["holderCommit"]
    assert str(poseidon([enc.HOLDER_TAG, int(holder["lsLo"]), int(holder["lsHi"]), int(holder["blind"])])) == holder["holderCommit"]
    attrs = enc.attribute_felts(V["slots"]["sorted"], holder["values"])
    assert [str(a) for a in attrs] == holder["attrs"]
    assert str(poseidon(attrs)) == holder["attrHash"]
    leaf = enc.leaf_hash(int(V["credDefFelt"]["credDefFelt"]), attrs, commitment)
    assert str(leaf) == holder["leaf"]


@pytest.mark.parametrize(
    "entropy",
    [
        "holder-entropy",
        "kanon:hc1:" + "0" * 64,
        "kanon:hc1:" + "F" * 64,
        "kanon:hc1:" + "f" * 63,
        "kanon:hc1:" + hex(P)[2:].rjust(64, "0"),
        None,
    ],
)
def test_entropy_without_a_commitment(entropy: Any) -> None:
    assert enc.holder_commitment(entropy) is None


def _root(entries: dict[int, tuple[int, int, int]], zeros: list[int]) -> int:
    level = {index: enc.entry_hash(*entry) for index, entry in entries.items()}
    for depth in range(enc.DEPTH):
        parents: dict[int, int] = {}
        for index in {i >> 1 for i in level}:
            left = level.get(2 * index, zeros[depth])
            right = level.get(2 * index + 1, zeros[depth])
            parents[index] = poseidon([enc.NODE_TAG, left, right])
        level = parents
    return level.get(0, zeros[enc.DEPTH])


def test_tree_steps() -> None:
    zeros = enc.zero_hashes()
    entries: dict[int, tuple[int, int, int]] = {}
    for step in V["tree"]["steps"]:
        if step["op"] == "insert":
            for offset, leaf in enumerate(step["leaves"]):
                entries[step["firstIndex"] + offset] = (int(leaf), step["time"], enc.LIVE)
        else:
            for index in step["indices"]:
                leaf, issued_at, revoked_at = entries[index]
                if revoked_at == enc.LIVE:
                    entries[index] = (leaf, issued_at, step["time"])
        assert str(_root(entries, zeros)) == step["root"]
    assert str(_root(entries, zeros)) == V["tree"]["final"]["root"]


def test_presentation_digest() -> None:
    pv = V["presentation"]
    referents = sub_proof_referents(pv["requestedProof"], 0)
    assert referents == {"attr1_referent", "attr2_referent", "pred1_referent", "pred2_referent"}
    digest = statement_digest(pv["proofRequest"], pv["requestedProof"], 0, V["slots"]["sorted"])
    assert str(digest) == pv["revealDigest"]
    tag_input = [enc.PTAG_TAG, int(V["holders"][5]["lsLo"]), int(V["holders"][5]["lsHi"]), int(pv["nonce"]), int(pv["tagSalt"])]
    assert str(poseidon(tag_input)) == pv["presentationTag"]
    assert pv["publicSignals"] == [
        V["tree"]["final"]["root"],
        V["credDefFelt"]["credDefFelt"],
        pv["nonce"],
        pv["revealDigest"],
        pv["presentationTag"],
        pv["tagSalt"],
        str(enc.NOW),
    ]


def test_dated_presentation_digest() -> None:
    pv = V["datedPresentation"]
    digest = statement_digest(pv["proofRequest"], pv["requestedProof"], 0, V["slots"]["sorted"])
    assert str(digest) == pv["revealDigest"]
    assert pv["publicSignals"][-1] == pv["asOf"] == str(request_as_of(pv["proofRequest"]))


@pytest.mark.parametrize("case", V["requestCases"]["valid"])
def test_request_names(case: dict[str, Any]) -> None:
    expected = enc.NOW if case["asOf"] is None else int(case["asOf"])
    for spec in ({"name": case["name"]}, {"name": case["name"], "restrictions": []}):
        assert request_as_of({"requested_attributes": {"kanon_nonrev": spec}}) == expected


@pytest.mark.parametrize("name", V["requestCases"]["invalidNames"])
def test_request_refuses_the_name(name: str) -> None:
    with pytest.raises(ValueError):
        request_as_of({"requested_attributes": {"kanon_nonrev": {"name": name}}})


def test_wire_decodes() -> None:
    wire = V["presentation"]["wire"]
    decoded = enc.decode_wire(wire["encoded"])
    obj = wire["object"]
    assert decoded.tag_salt == int(obj["tagSalt"]) and decoded.presentation_tag == int(obj["presentationTag"])
    assert decoded.entries[0].cred_def_id == obj["entries"][0]["credDefId"]
    assert list(decoded.entries[0].referents) == obj["entries"][0]["referents"]
    assert decoded.entries[0].proof == tuple(range(1, 9)) and not decoded.entries[0].revoked


def test_wire_decodes_a_revoked_entry() -> None:
    obj = V["wireCases"]["revoked"]["object"]
    decoded = enc.decode_wire(V["wireCases"]["revoked"]["encoded"])
    assert decoded.presentation_tag == int(obj["presentationTag"])
    (entry,) = decoded.entries
    assert entry.revoked and list(entry.referents) == obj["entries"][0]["referents"]


@pytest.mark.parametrize("case", V["wireCases"]["invalid"], ids=lambda c: c["why"])
def test_wire_refuses(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        enc.decode_wire(case["encoded"])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.update(v="2"),
        lambda o: o.pop("tagSalt"),
        lambda o: o["entries"][0].update(revoked=None),
        lambda o: o.update(tagSalt=12),
        lambda o: o["entries"][0].update(proof=["1"] * 7),
        lambda o: o["entries"][0].update(root="-1"),
        lambda o: o["entries"][0].update(root="01"),
        lambda o: o["entries"][0].update(root="\u0661\u0662"),
        lambda o: o["entries"][0].update(root="1" * 79),
        lambda o: o["entries"][0].update(referents=[1]),
    ],
)
def test_wire_rejects_malformed(mutate: Any) -> None:
    import base64

    obj = json.loads(json.dumps(V["presentation"]["wire"]["object"]))
    mutate(obj)
    raw = base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    with pytest.raises(ValueError):
        enc.decode_wire(raw)


@pytest.mark.parametrize("extra", ["!", "\n", " ", "+", "/", "=", "===="])
def test_wire_rejects_characters_outside_base64url(extra: str) -> None:
    encoded = V["presentation"]["wire"]["encoded"]
    for raw in (encoded + extra, encoded[:8] + extra + encoded[8:]):
        with pytest.raises(ValueError, match="base64url"):
            enc.decode_wire(raw)


def test_wire_rejects_entry_with_its_own_tag() -> None:
    import base64

    obj = json.loads(json.dumps(V["presentation"]["wire"]["object"]))
    obj["entries"][0]["presentationTag"] = "7"
    raw = base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    with pytest.raises(enc.KanonBindingMismatch):
        enc.decode_wire(raw)
