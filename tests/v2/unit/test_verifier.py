from __future__ import annotations

import time
from typing import Any, Optional

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier

from did_kanon.v2_0.anoncreds import verifier as ver
from did_kanon.v2_0.contracts.chain import Head
from did_kanon.v2_0.errors import KanonInternalError, KanonNotFound

DID = "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"
CRED_DEF = f"{DID}/anoncreds/v0/CLAIM_DEF/d31f5d9a-b7a4-4baf-a8ef-7e17ba73417d"
OTHER_CRED_DEF = f"{DID}/anoncreds/v0/CLAIM_DEF/05d74a90-32f1-4a09-bf12-3723fda35f5b"
SCHEMA = f"{DID}/anoncreds/v0/SCHEMA/9a1f5d9a-b7a4-4baf-a8ef-7e17ba73417d"
INDY_CRED_DEF = "WgWxqztrNooG92RXvxSTWv:3:CL:20:tag"

AUTHORIZED = {
    "credDef": "APPROVED",
    "issuerOrg": "APPROVED",
    "did": "APPROVED",
    "schema": "APPROVED",
    "grant": "APPROVED",
    "schemaOwnerOrg": "APPROVED",
    "schemaKind": "ORG_OWNED",
    "authorized": True,
}


class FakeClient:
    def __init__(self, states: dict[str, Any], head_age: float = 2) -> None:
        self.states = states
        self.calls: list[str] = []
        self.head_age = head_age
        self.heads = 0
        self.blocks: list[Optional[int]] = []

    async def head(self) -> Head:
        self.heads += 1
        return Head(number=10, timestamp=int(time.time() - self.head_age))

    async def revocation_of(self, cred_def_id: str, at: Optional[Head] = None) -> Optional[str]:
        self.blocks.append(at.number if at else None)
        return None

    async def cred_def_authorization(self, cred_def_id: str, at: Optional[Head] = None) -> dict[str, Any]:
        self.calls.append(cred_def_id)
        self.blocks.append(at.number if at else None)
        state = self.states[cred_def_id]
        if isinstance(state, Exception):
            raise state
        return state

    async def cred_def_schema_id(self, cred_def_id: str, at: Optional[Head] = None) -> str:
        self.blocks.append(at.number if at else None)
        return SCHEMA


def pres(*cred_def_ids: str) -> dict[str, Any]:
    return {"identifiers": [{"schema_id": SCHEMA if c.startswith("did:kanon:") else "s", "cred_def_id": c} for c in cred_def_ids]}


def state(vdr_active: bool = True, **auth: Any) -> dict[str, Any]:
    return {"vdr": "ncedu", "vdrActive": vdr_active, "authorization": {**AUTHORIZED, **auth}}


def test_collects_kanon_ids_only_once() -> None:
    p = pres(CRED_DEF, INDY_CRED_DEF, CRED_DEF, OTHER_CRED_DEF)
    p["verifiableCredential"] = [{"proof": {"verificationMethod": OTHER_CRED_DEF}}]
    assert ver.kanon_cred_def_ids(p) == [CRED_DEF, OTHER_CRED_DEF]


async def test_authorized_passes_and_other_methods_are_ignored() -> None:
    client = FakeClient({CRED_DEF: state()})
    result = await ver.check_presentation(client, pres(CRED_DEF, INDY_CRED_DEF))  # type: ignore[arg-type]
    assert result.ok
    assert client.calls == [CRED_DEF]


@pytest.mark.parametrize(
    "st,needle",
    [
        (state(issuerOrg="REVOKED", authorized=False), "issuerOrg=REVOKED"),
        (state(did="PENDING", authorized=False), "did=PENDING"),
        (state(schema="REVOKED", authorized=False), "schema=REVOKED"),
        (state(vdr_active=False), "not active"),
        (KanonNotFound("credential definition not found"), "not found"),
        (KanonInternalError("rpc down"), "could not be read"),
    ],
)
async def test_rejects(st: Any, needle: str) -> None:
    result = await ver.check_presentation(FakeClient({CRED_DEF: st}), pres(CRED_DEF))  # type: ignore[arg-type]
    assert not result.ok
    assert needle in result.failures[0]


async def test_suspended_issuer_and_did_pass_when_the_chain_says_authorized() -> None:
    st = state(issuerOrg="SUSPENDED", did="SUSPENDED", schemaOwnerOrg="SUSPENDED")
    assert (await ver.check_presentation(FakeClient({CRED_DEF: st}), pres(CRED_DEF))).ok  # type: ignore[arg-type]


async def test_failure_text_leaves_out_the_grant() -> None:
    st = state(schema="REVOKED", grant="REVOKED", authorized=False)
    result = await ver.check_presentation(FakeClient({CRED_DEF: st}), pres(CRED_DEF))  # type: ignore[arg-type]
    assert not result.ok and "grant" not in result.failures[0]


async def test_rejects_malformed_kanon_id() -> None:
    result = await ver.check_presentation(FakeClient({}), pres(f"{DID}/anoncreds/v0/SCHEMA/x"))  # type: ignore[arg-type]
    assert not result.ok


class _Profile:
    pass


@pytest.fixture
def stub_verifier(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    calls: list[Any] = []

    async def stub(self: Any, pres_req: dict, p: dict, *rest: Any) -> tuple[bool, list]:
        calls.append(p)
        return p.get("cl_ok", True), ["base"]

    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation", stub)
    return calls


async def _run(client_of: Any, p: dict) -> tuple[bool, list]:
    ver.install_verifier_hook(client_of)
    v = AnonCredsVerifier(_Profile())  # type: ignore[arg-type]
    return await v.verify_presentation({}, p, {}, {}, {}, {})


async def test_hook_rejects_revoked_issuer(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state(issuerOrg="REVOKED", authorized=False)})
    ok, msgs = await _run(lambda profile: (client, "reject"), pres(CRED_DEF))
    assert ok is False
    assert msgs[0] == "base"
    assert msgs[1].startswith("kanon_ver001::")


async def test_hook_warn_mode_keeps_result(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state(authorized=False)})
    ok, msgs = await _run(lambda profile: (client, "warn"), pres(CRED_DEF))
    assert ok is True
    assert any(m.startswith("kanon_ver001::") for m in msgs)


async def test_hook_passes_authorized_non_revocable(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state()})
    ok, msgs = await _run(lambda profile: (client, "reject"), pres(CRED_DEF))
    assert ok is True and msgs == ["base"]


async def test_hook_skips_when_cl_failed(stub_verifier: list[Any]) -> None:
    client = FakeClient({})
    ok, _ = await _run(lambda profile: (client, "reject"), {**pres(CRED_DEF), "cl_ok": False})
    assert ok is False and client.calls == []


def _unbound(profile: Any) -> Optional[tuple[Any, str]]:
    return None


async def test_f36_hook_rejects_did_kanon_when_the_profile_has_no_service(stub_verifier: list[Any]) -> None:
    ok, msgs = await _run(_unbound, pres(CRED_DEF))
    assert ok is False and msgs == ["base", f"kanon_ver001::{ver.NOT_CONFIGURED}"]
    ok, msgs = await _run(_unbound, {"identifiers": [{"schema_id": SCHEMA, "cred_def_id": INDY_CRED_DEF}]})
    assert ok is False


async def test_hook_without_service_leaves_other_methods_alone(stub_verifier: list[Any]) -> None:
    ok, msgs = await _run(_unbound, pres(INDY_CRED_DEF))
    assert ok is True and msgs == ["base"]


class RevocableClient(FakeClient):
    def __init__(self, states: dict[str, Any], revocable: set[str]) -> None:
        super().__init__(states)
        self.revocable = revocable

    async def revocation_of(self, cred_def_id: str, at: Optional[Head] = None) -> Optional[str]:
        self.blocks.append(at.number if at else None)
        return f"{cred_def_id}/rev" if cred_def_id in self.revocable else None


class _Result:
    def __init__(self, verified: bool) -> None:
        self.verified = verified
        self.errors: list[str] = []


def w3c_pres(*cred_def_ids: str) -> dict[str, Any]:
    return {
        "presentation_submission": {"id": "s"},
        "verifiableCredential": [
            {"proof": {"type": "DataIntegrityProof", "cryptosuite": "anoncreds-2023", "verificationMethod": c}}
            for c in cred_def_ids
        ],
    }


@pytest.fixture
def stub_w3c(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    calls: list[Any] = []

    async def stub(self: Any, pres_req: dict, p: dict, cred_metadata: list) -> _Result:
        calls.append(dict(p))
        cl_ok = p.get("cl_ok", True)
        del p["presentation_submission"]
        return _Result(cl_ok)

    monkeypatch.setattr(AnonCredsVerifier, "verify_presentation_w3c", stub)
    return calls


async def _run_w3c(client_of: Any, p: dict, cred_metadata: Optional[list] = None) -> _Result:
    ver.install_verifier_hook(client_of)
    v = AnonCredsVerifier(_Profile())  # type: ignore[arg-type]
    return await v.verify_presentation_w3c({}, p, cred_metadata or [])  # type: ignore[return-value]


async def test_w3c_hook_rejects_revocable_kanon_cred_def(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state()}, {CRED_DEF})
    result = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF))
    assert result.verified is False
    assert result.errors == [f"kanon_ver002::kanon_rev_missing::{CRED_DEF}"]


async def test_w3c_hook_runs_ver001_and_reads_cred_metadata(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state(did="PENDING", authorized=False)}, set())
    result = await _run_w3c(lambda profile: (client, "reject"), {"presentation_submission": {}}, [{"cred_def_id": CRED_DEF}])
    assert result.verified is False
    assert result.errors[0].startswith("kanon_ver001::") and "did=PENDING" in result.errors[0]


async def test_w3c_hook_passes_non_revocable(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state()}, set())
    ok = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF, INDY_CRED_DEF))
    assert ok.verified is True and ok.errors == []


async def test_w3c_hook_warn_mode_keeps_result(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state()}, {CRED_DEF})
    warned = await _run_w3c(lambda profile: (client, "warn"), w3c_pres(CRED_DEF))
    assert warned.verified is True and warned.errors == [f"kanon_ver002::kanon_rev_missing::{CRED_DEF}"]


async def test_w3c_hook_skips_when_cl_failed(stub_w3c: list[Any]) -> None:
    client = RevocableClient({}, {CRED_DEF})
    result = await _run_w3c(lambda profile: (client, "reject"), {**w3c_pres(CRED_DEF), "cl_ok": False})
    assert result.verified is False and client.calls == []
