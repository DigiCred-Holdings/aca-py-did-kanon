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
from did_kanon.v2_0.revocation.encoding import NOW
from did_kanon.v2_0.revocation.poseidon import P

V: dict[str, Any] = json.loads((Path(__file__).resolve().parents[2] / "data" / "revocation-v2.json").read_text())
PV = V["presentation"]
DATED = V["datedPresentation"]
AS_OF = int(DATED["asOf"])
CRED_DEF = V["ids"]["credDefId"]
REV_REG = V["ids"]["revRegDefId"]
OTHER = CRED_DEF.replace("62c1c4a9", "05d74a90")
ROOT = int(V["tree"]["final"]["root"])
DIGEST = int(PV["revealDigest"])
NOT_REVOKED = "kanon_nonrev_status::now::-::not revoked now"
AS_OF_TIME = "2033-05-18T03:44:10Z"
COULD_NOT_CONFIRM = f"kanon_nonrev_status::dated::{AS_OF}::could not confirm the status as of {AS_OF_TIME}"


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
        self.as_of: list[int] = []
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

    async def verify_non_revocation(self, cred_def_id: str, proof: Any, root: int, nonce: int, digest: int, tag: int, salt: int, at: Head, as_of: int) -> int:
        self.as_of.append(as_of)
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
    assert client.as_of == [NOW]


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


def malformed_requests() -> list[Any]:
    def spec(value: Any) -> dict[str, Any]:
        req = pres_req()
        req["requested_attributes"]["kanon_nonrev"] = value
        return req

    def stray(section: str, item: dict[str, Any]) -> dict[str, Any]:
        req = pres_req()
        req[section]["stray"] = item
        return req

    return [
        *(pytest.param(spec({"name": name}), id=repr(name)) for name in V["requestCases"]["invalidNames"]),
        pytest.param(spec({"name": "kanon_nonrev", "restrictions": [{"cred_def_id": CRED_DEF}]}), id="restrictions"),
        pytest.param(spec({"name": "kanon_nonrev", "non_revoked": {"to": 1}}), id="non_revoked"),
        pytest.param(spec({"names": ["kanon_nonrev"]}), id="names"),
        pytest.param(stray("requested_attributes", {"name": "Kanon _nonrev_at:5"}), id="stray-name"),
        pytest.param(stray("requested_attributes", {"names": ["degree", "kanon_nonrev"]}), id="stray-names"),
        pytest.param(stray("requested_predicates", {"name": "kanon_nonrev", "p_type": ">=", "p_value": 1}), id="stray-predicate"),
    ]


@pytest.mark.parametrize("req", malformed_requests())
async def test_a_malformed_referent_is_our_own_bad_request(req: dict[str, Any]) -> None:
    client = FakeClient()
    result = await check(client, req, presentation())
    assert result.notes() == [f"kanon_ver002::kanon_rev_request::{CRED_DEF}"]
    assert client.verify_calls == []
    with pytest.raises(ValueError):
        v2.prepare_proof_request(req)
    with pytest.raises(ValueError):
        v2.refuse_unusable(req)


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
    assert ok is True and msgs == [NOT_REVOKED]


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
    notes, status = await ver.kanon_notes(client, pres_req(), presentation())  # type: ignore[arg-type]
    assert status == []
    assert notes == [f"kanon_ver002::ver001::{CRED_DEF}"]
    assert [c[-1] for c in client.verify_calls] == [77, 78]


async def test_f7_retry_passes_when_the_issuer_is_authorized_at_both_heads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    client = AuthChangesClient({})
    assert await ver.kanon_notes(client, pres_req(), presentation()) == ([], [NOT_REVOKED])  # type: ignore[arg-type]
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
    assert await ver.kanon_notes(client, pres_req(), presentation()) == ([], [NOT_REVOKED])  # type: ignore[arg-type]
    assert client.heads == 1
    assert set(client.read_blocks) == {77} and [c[-1] for c in client.verify_calls] == [77]


async def test_f5_a_stale_head_fails_both_checks() -> None:
    client = FakeClient(head_lag=31)
    notes, status = await ver.kanon_notes(client, pres_req(), presentation())  # type: ignore[arg-type]
    assert status == []
    assert notes[0].startswith(f"kanon_ver001::{CRED_DEF}: rpc head 77 is")
    assert notes[1:] == [f"kanon_ver002::kanon_rev_rpc::{CRED_DEF}"]
    assert client.verify_calls == []


# --- past dates and knowingly shared revoked credentials ---


def dated_req() -> dict[str, Any]:
    return copy.deepcopy(DATED["proofRequest"])


def dated_presentation(value: Optional[str] = None) -> dict[str, Any]:
    p = presentation(DATED["wire"]["encoded"] if value is None else value)
    p["requested_proof"] = {**copy.deepcopy(DATED["requestedProof"]), "self_attested_attrs": p["requested_proof"]["self_attested_attrs"]}
    return p


REVOKED_VALUE = V["wireCases"]["revoked"]["encoded"]


def accepts(code: int = 0) -> Callable[[int, int], int]:
    return lambda digest, root: code


async def test_the_date_comes_from_the_request_and_goes_to_the_contract() -> None:
    client = FakeClient(result=lambda digest, root: 0 if digest == int(DATED["revealDigest"]) else 6)
    result = await check(client, dated_req(), dated_presentation())
    assert result.ok and result.checked == [CRED_DEF]
    assert client.as_of == [AS_OF] and len(client.verify_calls) == 1


async def test_hook_shows_the_date_of_a_dated_pass(stub_cl: None) -> None:
    ok, msgs = await _hook(FakeClient(result=accepts()), "reject", dated_req(), dated_presentation())
    assert ok is True
    assert msgs == [f"kanon_nonrev_status::dated::{AS_OF}::no revocation recorded as of {AS_OF_TIME}"]


@pytest.mark.parametrize("mode,expected", [("reject", False), ("warn", True)])
async def test_hook_shows_a_dated_failure_and_never_tries_it_as_now(stub_cl: None, mode: str, expected: bool) -> None:
    client = FakeClient(result=accepts(6))
    ok, msgs = await _hook(client, mode, dated_req(), dated_presentation())
    assert ok is expected
    assert msgs == [f"kanon_ver002::kanon_rev_invalid::{CRED_DEF}", COULD_NOT_CONFIRM]
    assert client.as_of == [AS_OF]


async def test_a_failed_now_check_is_never_tried_with_a_date() -> None:
    client = FakeClient(result=accepts(6))
    assert reasons(await check(client, pres_req(), presentation())) == [v2.INVALID]
    assert client.as_of == [NOW]


async def test_invalid_as_of_is_checked_again_at_a_newer_head(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v2, "STALE_RETRY_SECONDS", 2)
    monkeypatch.setattr(v2, "STALE_RETRY_POLL_SECONDS", 0.01)
    codes = iter([7, 0])
    client = MovingHeadClient(result=lambda digest, root: next(codes))
    assert (await check(client, dated_req(), dated_presentation())).ok
    assert [c[-1] for c in client.verify_calls] == [77, 78] and client.as_of == [AS_OF, AS_OF]
    client = MovingHeadClient(result=accepts(7))
    assert reasons(await check(client, dated_req(), dated_presentation())) == [v2.AS_OF]
    assert len(client.verify_calls) == 2


async def test_a_dated_root_not_accepted_is_stale() -> None:
    assert reasons(await check(FakeClient(result=accepts(4)), dated_req(), dated_presentation())) == [v2.STALE]


@pytest.mark.parametrize("mode", ["reject", "warn"])
async def test_a_shared_revoked_credential_never_verifies(stub_cl: None, mode: str) -> None:
    client = FakeClient()
    ok, msgs = await _hook(client, mode, pres_req(), presentation(REVOKED_VALUE))
    assert ok is False
    assert msgs == [f"kanon_ver002::kanon_revoked::{CRED_DEF}", "kanon_nonrev_status::now::-::revoked"]
    assert client.verify_calls == []


class NoHeadClient(FakeClient):
    async def head(self) -> Head:
        raise KanonInternalError("rpc down")


@pytest.mark.parametrize("mode", ["reject", "warn"])
@pytest.mark.parametrize(
    "client",
    [
        NoHeadClient(),
        FakeClient(head_lag=600),
        FakeClient(revocable={CRED_DEF: KanonInternalError("rpc down")}),  # type: ignore[dict-item]
        FakeClient(revocable={CRED_DEF: RuntimeError("bug")}),  # type: ignore[dict-item]
    ],
    ids=["no-head", "old-head", "no-revocation-read", "check-errored"],
)
async def test_a_shared_revoked_credential_never_verifies_when_the_chain_cannot_be_read(
    stub_cl: None, client: FakeClient, mode: str
) -> None:
    ok, _ = await _hook(client, mode, pres_req(), presentation(REVOKED_VALUE))
    assert ok is False


async def test_a_revoked_entry_on_a_dated_request_is_missing() -> None:
    client = FakeClient(result=accepts())
    assert reasons(await check(client, dated_req(), dated_presentation(REVOKED_VALUE))) == [v2.MISSING]
    assert client.verify_calls == []


def two_credentials(first: dict[str, Any]) -> tuple[FakeClient, dict[str, Any], dict[str, Any]]:
    """`first` answers sub-proof 0, and a proof entry answers sub-proof 1."""
    client = FakeClient(revocable={CRED_DEF: REV_REG, OTHER: REV_REG.replace("c35aeefa", "aa5aeefa")})
    second = entry(credDefId=OTHER, referents=["other"])
    p = presentation(entries_wire([first, second]))
    p["identifiers"].append({"schema_id": V["ids"]["schemaId"], "cred_def_id": OTHER})
    p["requested_proof"]["revealed_attrs"]["other"] = {"sub_proof_index": 1, "raw": "x", "encoded": "1"}
    req = pres_req()
    req["requested_attributes"]["other"] = {"name": "degree"}
    return client, req, p


@pytest.mark.parametrize("mode", ["reject", "warn"])
async def test_revoked_comes_after_every_other_failure_and_is_not_the_headline(stub_cl: None, mode: str) -> None:
    client, req, p = two_credentials(V["wireCases"]["revoked"]["object"]["entries"][0])
    client.result = accepts(6)
    ok, msgs = await _hook(client, mode, req, p)
    assert ok is False
    assert msgs == [f"kanon_ver002::kanon_rev_invalid::{OTHER}", f"kanon_ver002::kanon_revoked::{CRED_DEF}"]


async def test_revoked_is_the_headline_when_the_other_credential_passes(stub_cl: None) -> None:
    client, req, p = two_credentials(V["wireCases"]["revoked"]["object"]["entries"][0])
    client.result = accepts()
    ok, msgs = await _hook(client, "reject", req, p)
    assert ok is False and [c[0] for c in client.verify_calls] == [OTHER]
    assert msgs == [f"kanon_ver002::kanon_revoked::{CRED_DEF}", "kanon_nonrev_status::now::-::revoked"]


async def test_revoked_is_not_the_headline_when_ver001_fails() -> None:
    client = AuthChangesClient({"issuerOrg": "REVOKED"})
    client.heads = 1
    notes, status = await ver.kanon_notes(client, pres_req(), presentation(REVOKED_VALUE))  # type: ignore[arg-type]
    assert notes[0].startswith("kanon_ver001::") and notes[1:] == [f"kanon_ver002::kanon_revoked::{CRED_DEF}"]
    assert status == []


INDY_CRED_DEF = "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"


@pytest.mark.parametrize("bound", [True, False], ids=["kanon-service", "no-kanon-service"])
async def test_a_dated_request_answered_without_kanon_fails(stub_cl: None, bound: bool) -> None:
    p = dated_presentation("none")
    p["identifiers"] = [{"schema_id": "s", "cred_def_id": INDY_CRED_DEF}]
    ver.install_verifier_hook(lambda profile: (FakeClient(), "reject") if bound else None)  # type: ignore[arg-type,return-value]
    ok, msgs = await AnonCredsVerifier(_Profile()).verify_presentation(dated_req(), p, {}, {}, {}, {})  # type: ignore[arg-type]
    assert ok is False and msgs == ["kanon_ver002::kanon_rev_missing::-", COULD_NOT_CONFIRM]


async def test_a_dated_request_answered_with_a_non_revocable_credential_fails(stub_cl: None) -> None:
    ok, msgs = await _hook(FakeClient(revocable={CRED_DEF: None}), "reject", dated_req(), dated_presentation("none"))
    assert ok is False and msgs == ["kanon_ver002::kanon_rev_missing::-", COULD_NOT_CONFIRM]


async def test_a_now_request_answered_without_kanon_shows_no_status(stub_cl: None) -> None:
    ok, msgs = await _hook(FakeClient(revocable={CRED_DEF: None}), "reject", pres_req(), presentation("none"))
    assert ok is True and msgs == []


async def test_a_dated_request_shows_the_date_when_the_anoncreds_proof_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    async def refused(self: Any, *args: Any) -> tuple[bool, list]:
        return False, ["VERIFY_ERROR"]

    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", refused)
    client = FakeClient(result=accepts())
    ok, msgs = await _hook(client, "reject", dated_req(), dated_presentation())
    assert ok is False and msgs == ["VERIFY_ERROR", COULD_NOT_CONFIRM]
    assert client.verify_calls == []


async def test_a_date_past_the_calendar_still_fails_cleanly(stub_cl: None) -> None:
    req = dated_req()
    req["requested_attributes"]["kanon_nonrev"] = {"name": "kanon_nonrev_at:999999999999"}
    ok, msgs = await _hook(FakeClient(result=accepts(7)), "reject", req, dated_presentation())
    assert ok is False and msgs == [
        f"kanon_ver002::kanon_rev_as_of::{CRED_DEF}",
        "kanon_nonrev_status::dated::999999999999::could not confirm the status as of unix time 999999999999",
    ]


def test_prepare_with_a_date() -> None:
    def now() -> float:
        return AS_OF + 1

    req = pres_req()
    del req["requested_attributes"]["kanon_nonrev"]
    prepared = v2.prepare_proof_request(req, AS_OF, now)
    assert prepared["requested_attributes"]["kanon_nonrev"] == {"name": f"kanon_nonrev_at:{AS_OF}"}
    assert v2.prepare_proof_request(prepared, AS_OF, now) == prepared
    for other in (None, AS_OF - 1):
        with pytest.raises(ValueError, match="another moment"):
            v2.prepare_proof_request(prepared, other, now)
    with pytest.raises(ValueError, match="another moment"):
        v2.prepare_proof_request(pres_req(), AS_OF, now)
    for as_of in (AS_OF + 1, AS_OF + 2):
        with pytest.raises(ValueError, match="not in the past"):
            v2.prepare_proof_request(req, as_of, now)
    for bad in (0, -1, 10**12, True):
        with pytest.raises(ValueError, match="whole unix seconds"):
            v2.prepare_proof_request(req, bad, now)
    with pytest.raises(ValueError, match="kanon_nonrev_at:5 under requested_attributes.kanon_nonrev"):
        v2.prepare_proof_request({**req, "non_revoked": {"to": 5}}, AS_OF, now)
