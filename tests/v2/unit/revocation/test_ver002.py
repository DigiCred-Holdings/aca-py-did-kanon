from __future__ import annotations

import base64
import copy
import json
import time
from pathlib import Path
from typing import Any, Callable, Optional

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier

from did_kanon.v2_0.anoncreds import verifier as ver
from did_kanon.v2_0.contracts.chain import Head
from did_kanon.v2_0.errors import KanonInternalError
from did_kanon.v2_0.revocation import verifier as v2
from did_kanon.v2_0.revocation.poseidon import P

V: dict[str, Any] = json.loads((Path(__file__).resolve().parents[2] / "data" / "revocation-v2.json").read_text())
PV = V["presentation"]
CRED_DEF = V["ids"]["credDefId"]
REV_REG = V["ids"]["revRegDefId"]
OTHER = CRED_DEF.replace("62c1c4a9", "05d74a90")
ROOT = int(V["tree"]["final"]["root"])
DIGEST = int(PV["revealDigest"])


def wire(**top: Any) -> str:
    obj = copy.deepcopy(PV["wire"]["object"])
    obj.update(top)
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def entries_wire(entries: list[dict[str, Any]]) -> str:
    return wire(entries=entries)


def entry(**over: Any) -> dict[str, Any]:
    out: dict[str, Any] = copy.deepcopy(PV["wire"]["object"]["entries"][0])
    out.update(over)
    return out


def pres_req() -> dict[str, Any]:
    return copy.deepcopy(PV["proofRequest"])


def presentation(value: Optional[str] = None) -> dict[str, Any]:
    rp = copy.deepcopy(PV["requestedProof"])
    rp["self_attested_attrs"] = {"kanon_nonrev": wire() if value is None else value}
    return {"identifiers": [{"schema_id": V["ids"]["schemaId"], "cred_def_id": CRED_DEF}], "requested_proof": rp}


class FakeClient:
    def __init__(
        self,
        revocable: Optional[dict[str, Optional[str]]] = None,
        result: Callable[[int, int], int] = lambda digest, root: 0 if (digest, root) == (DIGEST, ROOT) else 6,
        head_lag: float = 2,
    ) -> None:
        self.revocable = {CRED_DEF: REV_REG} if revocable is None else revocable
        self.result = result
        self.head_lag = head_lag
        self.verify_calls: list[tuple[Any, ...]] = []
        self.heads = 0
        self.read_blocks: list[Optional[int]] = []

    async def revocation_of(self, cred_def_id: str, at: Optional[Head] = None) -> Optional[str]:
        self.read_blocks.append(at.number if at else None)
        value = self.revocable.get(cred_def_id)
        if isinstance(value, Exception):
            raise value
        return value

    async def cred_def_attr_names(self, cred_def_id: str, at: Optional[Head] = None) -> list[str]:
        self.read_blocks.append(at.number if at else None)
        return list(V["slots"]["attrNames"])

    async def head(self) -> Head:
        self.heads += 1
        return Head(number=77, timestamp=int(time.time() - self.head_lag))

    async def verify_non_revocation(self, cred_def_id: str, proof: Any, root: int, nonce: int, digest: int, tag: int, salt: int, at: Head) -> int:
        self.verify_calls.append((cred_def_id, tuple(proof), root, nonce, digest, tag, salt, at.number))
        return self.result(digest, root)

    async def cred_def_authorization(self, cred_def_id: str, at: Optional[Head] = None) -> dict[str, Any]:
        self.read_blocks.append(at.number if at else None)
        auth = {k: "APPROVED" for k in ("credDef", "issuerOrg", "did", "schema", "grant", "schemaOwnerOrg")}
        return {"vdr": "ncedu", "vdrActive": True, "authorization": {**auth, "schemaKind": "ORG_OWNED", "authorized": True}}

    async def cred_def_schema_id(self, cred_def_id: str, at: Optional[Head] = None) -> str:
        self.read_blocks.append(at.number if at else None)
        return str(V["ids"]["schemaId"])


@pytest.fixture(autouse=True)
def no_stale_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 0)


async def check(client: FakeClient, req: dict[str, Any], p: dict[str, Any]) -> v2.Ver002Result:
    return await v2.check_non_revocation(client, req, p)  # type: ignore[arg-type]


def reasons(result: v2.Ver002Result) -> list[str]:
    return [r for r, _ in result.failures]


async def test_ok_passes_contract_inputs_from_the_cl_statement() -> None:
    client = FakeClient()
    result = await check(client, pres_req(), presentation())
    assert result.ok and result.checked == [CRED_DEF]
    (call,) = client.verify_calls
    assert call == (
        CRED_DEF,
        tuple(range(1, 9)),
        ROOT,
        int(PV["nonce"]),
        DIGEST,
        int(PV["presentationTag"]),
        int(PV["tagSalt"]),
        77,
    )


async def test_not_revocable_and_other_methods_are_skipped() -> None:
    client = FakeClient(revocable={CRED_DEF: None})
    p = presentation()
    p["identifiers"].append({"schema_id": "s", "cred_def_id": "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"})
    req = pres_req()
    del req["requested_attributes"]["kanon_nonrev"]
    result = await check(client, req, p)
    assert result.ok and result.checked == [] and client.verify_calls == []


async def test_request_without_referent_is_missing() -> None:
    req = pres_req()
    del req["requested_attributes"]["kanon_nonrev"]
    result = await check(FakeClient(), req, presentation())
    assert reasons(result) == [v2.MISSING]
    assert result.notes() == [f"kanon_ver002::kanon_rev_missing::{CRED_DEF}"]


async def test_referent_with_restrictions_is_missing() -> None:
    req = pres_req()
    req["requested_attributes"]["kanon_nonrev"]["restrictions"] = [{"cred_def_id": CRED_DEF}]
    assert reasons(await check(FakeClient(), req, presentation())) == [v2.MISSING]


async def test_presentation_without_value_is_missing() -> None:
    p = presentation()
    del p["requested_proof"]["self_attested_attrs"]
    assert reasons(await check(FakeClient(), pres_req(), p)) == [v2.MISSING]


@pytest.mark.parametrize(
    "value",
    [
        "not base64 json",
        entries_wire([entry(referents=["attr1_referent", "attr2_referent", "pred1_referent"])]),
        entries_wire([entry(), entry()]),
        entries_wire([entry(credDefId=OTHER)]),
        entries_wire([]),
    ],
    ids=["garbage", "referent-set-differs", "two-entries", "other-cred-def", "no-entries"],
)
async def test_entry_for_sub_proof_missing(value: str) -> None:
    client = FakeClient()
    assert reasons(await check(client, pres_req(), presentation(value))) == [v2.MISSING]
    assert client.verify_calls == []


async def test_missing_entry_for_one_of_two_sub_proofs() -> None:
    client = FakeClient(revocable={CRED_DEF: REV_REG, OTHER: REV_REG.replace("c35aeefa", "aa5aeefa")})
    p = presentation()
    p["identifiers"].append({"schema_id": V["ids"]["schemaId"], "cred_def_id": OTHER})
    p["requested_proof"]["revealed_attrs"]["other"] = {"sub_proof_index": 1, "raw": "x", "encoded": "1"}
    req = pres_req()
    req["requested_attributes"]["other"] = {"name": "degree"}
    result = await check(client, req, p)
    assert result.failures == [(v2.MISSING, OTHER)]


async def test_other_revealed_values_do_not_fit_the_snark() -> None:
    p = presentation()
    p["requested_proof"]["revealed_attrs"]["attr1_referent"]["encoded"] = "21483818018955649365863048700787072627046506391404155974139225494156519983005"
    client = FakeClient()
    assert reasons(await check(client, pres_req(), p)) == [v2.INVALID]
    assert client.verify_calls[0][4] != DIGEST


async def test_other_predicate_does_not_fit_the_snark() -> None:
    req = pres_req()
    req["requested_predicates"]["pred1_referent"]["p_value"] = 301
    assert reasons(await check(FakeClient(), req, presentation())) == [v2.INVALID]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda req, p: (
            req["requested_predicates"].update(pred3={"name": "gpa", "p_type": "<=", "p_value": 400}),
            p["requested_proof"]["predicates"].update(pred3={"sub_proof_index": 0}),
        ),
        lambda req, p: req["requested_attributes"]["attr1_referent"].update(name="nickname"),
        lambda req, p: req["requested_predicates"]["pred1_referent"].update(p_type=">", p_value=2**31 - 1),
        lambda req, p: req["requested_predicates"]["pred1_referent"].update(p_type="!="),
    ],
    ids=["three-predicates", "unknown-attribute", "threshold-out-of-range", "unknown-operator"],
)
async def test_unbindable(mutate: Any) -> None:
    req, p = pres_req(), presentation()
    mutate(req, p)
    refs = set(PV["wire"]["object"]["entries"][0]["referents"]) | set(p["requested_proof"]["predicates"])
    p["requested_proof"]["self_attested_attrs"]["kanon_nonrev"] = entries_wire([entry(referents=sorted(refs))])
    client = FakeClient()
    assert reasons(await check(client, req, p)) == [v2.UNBINDABLE]
    assert client.verify_calls == []


async def test_entry_with_its_own_tag_is_a_binding_failure() -> None:
    value = entries_wire([entry(presentationTag="12345")])
    assert reasons(await check(FakeClient(), pres_req(), presentation(value))) == [v2.BINDING]


async def test_stale_rpc_head_is_rejected() -> None:
    client = FakeClient(head_lag=31)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.RPC]
    assert client.verify_calls == []


async def test_rpc_error_is_reported_as_rpc() -> None:
    client = FakeClient(revocable={CRED_DEF: KanonInternalError("down")})  # type: ignore[dict-item]
    assert reasons(await check(client, pres_req(), presentation())) == [v2.RPC]


async def test_root_not_accepted_is_stale() -> None:
    client = FakeClient(result=lambda digest, root: 4)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.STALE]


@pytest.mark.parametrize("code", [1, 2, 3, 5, 6])
async def test_other_contract_results_are_invalid(code: int) -> None:
    client = FakeClient(result=lambda digest, root: code)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.INVALID]


async def test_out_of_field_inputs_never_reach_the_contract() -> None:
    client = FakeClient()
    value = entries_wire([entry(proof=[str(P)] + ["1"] * 7)])
    assert reasons(await check(client, pres_req(), presentation(value))) == [v2.INVALID]
    assert client.verify_calls == []


async def test_non_decimal_nonce_is_invalid() -> None:
    req = pres_req()
    req["nonce"] = "0x10"
    assert reasons(await check(FakeClient(), req, presentation())) == [v2.INVALID]


def test_prepare_proof_request() -> None:
    req = pres_req()
    del req["requested_attributes"]["kanon_nonrev"]
    prepared = v2.prepare_proof_request(req)
    assert prepared["requested_attributes"]["kanon_nonrev"] == {"name": "kanon_nonrev"}
    assert "kanon_nonrev" not in req["requested_attributes"]
    assert v2.prepare_proof_request(prepared) == prepared
    req["requested_attributes"]["kanon_nonrev"] = {"name": "degree"}
    with pytest.raises(ValueError):
        v2.prepare_proof_request(req)


class _Profile:
    pass


@pytest.fixture
def stub_cl(monkeypatch: pytest.MonkeyPatch) -> None:
    async def stub(self: Any, pres_req: dict, p: dict, *rest: Any) -> tuple[bool, list]:
        return True, []

    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", stub)


async def _hook(client: FakeClient, mode: str, req: dict[str, Any], p: dict[str, Any]) -> tuple[bool, list]:
    ver.install_verifier_hook(lambda profile: (client, mode))  # type: ignore[arg-type,return-value]
    return await AnonCredsVerifier(_Profile()).verify_presentation(req, p, {}, {}, {}, {})  # type: ignore[arg-type]


async def test_hook_rejects_presentation_without_referent(stub_cl: None) -> None:
    req = pres_req()
    del req["requested_attributes"]["kanon_nonrev"]
    ok, msgs = await _hook(FakeClient(), "reject", req, presentation())
    assert ok is False and msgs == [f"kanon_ver002::kanon_rev_missing::{CRED_DEF}"]


async def test_hook_accepts_bound_presentation(stub_cl: None) -> None:
    ok, msgs = await _hook(FakeClient(), "reject", pres_req(), presentation())
    assert ok is True and msgs == []


async def test_hook_warn_mode_keeps_result(stub_cl: None) -> None:
    ok, msgs = await _hook(FakeClient(result=lambda d, r: 4), "warn", pres_req(), presentation())
    assert ok is True and msgs == [f"kanon_ver002::kanon_rev_stale::{CRED_DEF}"]


class MovingHeadClient(FakeClient):
    """The first head is 77, every later head read is one block newer."""

    async def head(self) -> Head:
        self.heads += 1
        return Head(number=76 + self.heads, timestamp=int(time.time() - self.head_lag))


async def test_f7_root_not_accepted_is_checked_again_at_a_newer_head(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = MovingHeadClient(result=lambda digest, root: 4)
    calls = {"n": 0}

    def result(digest: int, root: int) -> int:
        calls["n"] += 1
        return 4 if calls["n"] == 1 else 0

    client.result = result
    assert (await check(client, pres_req(), presentation())).ok
    assert [c[-1] for c in client.verify_calls] == [77, 78]


async def test_f7_still_not_accepted_at_the_newer_head_is_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = MovingHeadClient(result=lambda digest, root: 4)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.STALE]
    assert [c[-1] for c in client.verify_calls] == [77, 78]


async def test_f7_a_head_that_never_moves_gives_up_and_never_goes_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 0.05)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = FakeClient(result=lambda digest, root: 4)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.STALE]
    assert [c[-1] for c in client.verify_calls] == [77]


class AuthChangesClient(MovingHeadClient):
    """Root accepted only from block 78. The issuer layers from block 78 are `later`."""

    def __init__(self, later: dict[str, str]) -> None:
        super().__init__(result=lambda digest, root: 0)
        self.later = later
        self.result = self._result

    def _result(self, digest: int, root: int) -> int:
        return 0 if self.verify_calls[-1][-1] >= 78 else 4

    async def cred_def_authorization(self, cred_def_id: str, at: Optional[Head] = None) -> dict[str, Any]:
        state = await super().cred_def_authorization(cred_def_id, at)
        if at is not None and at.number >= 78 and self.later:
            state["authorization"] = {**state["authorization"], **self.later, "authorized": False}
        return state


@pytest.mark.parametrize("later", [{"issuerOrg": "REVOKED"}, {"credDef": "ARCHIVED"}])
async def test_f7_retry_fails_when_the_issuer_is_not_authorized_at_the_newer_head(
    monkeypatch: pytest.MonkeyPatch, later: dict[str, str]
) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = AuthChangesClient(later)
    notes = await ver.kanon_notes(client, pres_req(), presentation())  # type: ignore[arg-type]
    assert notes == [f"kanon_ver002::ver001::{CRED_DEF}"]
    assert [c[-1] for c in client.verify_calls] == [77, 78]


async def test_f7_retry_passes_when_the_issuer_is_authorized_at_both_heads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = AuthChangesClient({})
    assert await ver.kanon_notes(client, pres_req(), presentation()) == []  # type: ignore[arg-type]
    assert [c[-1] for c in client.verify_calls] == [77, 78]
    assert 78 in client.read_blocks


async def test_f7_no_retry_at_a_given_head_without_authorize_at(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = AuthChangesClient({})
    head = await client.head()
    result = await v2.check_non_revocation(client, pres_req(), presentation(), head=head)  # type: ignore[arg-type]
    assert reasons(result) == [v2.STALE]
    assert [c[-1] for c in client.verify_calls] == [77]


async def test_f7_only_root_not_accepted_is_retried() -> None:
    client = MovingHeadClient(result=lambda digest, root: 6)
    assert reasons(await check(client, pres_req(), presentation())) == [v2.INVALID]
    assert len(client.verify_calls) == 1


def overlapping() -> tuple[dict[str, Any], dict[str, Any]]:
    """The predicate referent renamed to the key of a revealed attribute of the same credential."""
    req, p = pres_req(), presentation()
    req["requested_predicates"]["attr1_referent"] = req["requested_predicates"].pop("pred1_referent")
    rp = p["requested_proof"]
    rp["predicates"]["attr1_referent"] = rp["predicates"].pop("pred1_referent")
    return req, p


@pytest.mark.parametrize("credo_style", [True, False])
async def test_f37_a_referent_key_that_is_both_attribute_and_predicate_matches_as_a_set(credo_style: bool) -> None:
    req, p = overlapping()
    refs = sorted(set(entry()["referents"]) - {"pred1_referent"})
    referents = sorted(refs + ["attr1_referent"]) if credo_style else refs
    p["requested_proof"]["self_attested_attrs"]["kanon_nonrev"] = entries_wire([entry(referents=referents)])
    client = FakeClient()
    result = await check(client, req, p)
    assert result.ok, result.failures
    assert client.verify_calls[0][4] == DIGEST


async def test_f37_a_different_referent_set_still_misses() -> None:
    req, p = overlapping()
    refs = sorted(set(entry()["referents"]) - {"pred1_referent"}) + ["other"]
    p["requested_proof"]["self_attested_attrs"]["kanon_nonrev"] = entries_wire([entry(referents=refs)])
    assert reasons(await check(FakeClient(), req, p)) == [v2.MISSING]


async def test_f5_kanon_notes_reads_one_head_for_ver001_and_ver002() -> None:
    client = FakeClient()
    assert await ver.kanon_notes(client, pres_req(), presentation()) == []  # type: ignore[arg-type]
    assert client.heads == 1
    assert set(client.read_blocks) == {77} and [c[-1] for c in client.verify_calls] == [77]


async def test_f5_a_stale_head_fails_both_checks() -> None:
    client = FakeClient(head_lag=31)
    notes = await ver.kanon_notes(client, pres_req(), presentation())  # type: ignore[arg-type]
    assert notes[0].startswith(f"kanon_ver001::{CRED_DEF}: rpc head 77 is")
    assert notes[1:] == [f"kanon_ver002::kanon_rev_rpc::{CRED_DEF}"]
    assert client.verify_calls == []
