from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, Optional

import pytest
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.utils.testing import create_test_profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_info import DIDInfo
from acapy_agent.wallet.did_method import DIDMethods
from acapy_agent.wallet.key_type import ED25519, KeyTypes
from aiohttp import web
from eth_abi import encode
from eth_account import Account
from eth_utils import keccak

from did_kanon.v2_0 import routes
from did_kanon.v2_0.client import Resolved, RevocationEntry
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import TxResult
from did_kanon.v2_0.converters import did_document_to_struct
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.did.pq_key import PQ_UNAVAILABLE, KanonPqKeyRecord
from did_kanon.v2_0.did.registrar import initial_document
from did_kanon.v2_0.errors import KanonContractError, KanonNotFound, decode_revert
from did_kanon.v2_0.service import KanonService
from tests.v2.pq import requires_mldsa
from tests.v2.unit.test_registrar import DID, _chain_doc, _from_struct

KEY = "0x" + "44" * 32
SETTINGS: dict[str, Any] = {
    "chain_id": 31337,
    "rpc_urls": ["https://user:secret@rpc.example/v3/apikey"],
    "resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "vdr": "wyedu",
    "org_id": "17c4485e-033f-42db-8a1d-2c8934f1b07d",
    "operator_key": KEY,
}


class FakeRequest(dict):  # type: ignore[type-arg]
    def __init__(self, context: AdminRequestContext, body: Optional[dict[str, Any]] = None, **match: str) -> None:
        super().__init__(context=context)
        self.headers: dict[str, str] = {}
        self.method = "POST"
        self.path = "/did-kanon/v2/test"
        self.match_info = match
        self._body = body

    @property
    def body_exists(self) -> bool:
        return self._body is not None

    async def json(self) -> Any:
        return self._body


async def make_context(service: KanonService, insecure: bool = True) -> AdminRequestContext:
    profile = await create_test_profile(settings={"admin.admin_insecure_mode": insecure})
    profile.settings["admin.admin_insecure_mode"] = insecure
    profile.context.injector.bind_instance(KanonService, service)
    return AdminRequestContext(profile)


def body(resp: web.StreamResponse) -> dict[str, Any]:
    assert isinstance(resp, web.Response) and resp.text is not None
    out: dict[str, Any] = json.loads(resp.text)
    return out


@pytest.fixture
def service() -> KanonService:
    return KanonService(KanonV2Config.from_settings(SETTINGS))


async def test_config_route_hides_secrets(service: KanonService) -> None:
    resp = await routes.get_config(FakeRequest(await make_context(service)))
    out = body(resp)
    assert out["vdr"] == "wyedu" and out["org_id"] == SETTINGS["org_id"]
    assert "secret" not in resp.text and "apikey" not in resp.text and KEY[2:] not in resp.text  # type: ignore[operator]


@pytest.mark.parametrize(
    "handler",
    [routes.get_config, routes.set_did_pq_key, routes.set_did_also_known_as, routes.change_did_also_known_as],
)
async def test_routes_require_auth(service: KanonService, handler: Any) -> None:
    with pytest.raises(web.HTTPUnauthorized):
        await handler(FakeRequest(await make_context(service, insecure=False)))


async def test_invite_rejects_bad_address(service: KanonService) -> None:
    resp = await routes.invite_member(FakeRequest(await make_context(service), {"address": "nope"}))
    assert resp.status == 400 and body(resp)["error"] == "writeRejected"


async def test_contract_revert_maps_to_status(service: KanonService, monkeypatch: pytest.MonkeyPatch) -> None:
    async def add_member(signer: Any, member: str) -> Any:
        data = keccak(text="NotOrgAdmin(bytes16,address)")[:4] + encode(["bytes16", "address"], [b"\x01" * 16, member])
        raise KanonContractError(decode_revert(data))

    monkeypatch.setattr(service.client, "add_member", add_member)
    resp = await routes.invite_member(
        FakeRequest(await make_context(service), {"address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"})
    )
    assert resp.status == 403
    assert body(resp)["error"] == "contractRevert" and "NotOrgAdmin" in body(resp)["message"]


async def test_shared_backend_cannot_set_tenant_key(service: KanonService) -> None:
    resp = await routes.put_key(FakeRequest(await make_context(service), {"private_key": KEY}))
    assert resp.status == 400


async def test_accept_requires_uuid(service: KanonService) -> None:
    resp = await routes.accept_membership(FakeRequest(await make_context(service), {"org_id": "ABC"}))
    assert resp.status == 400


async def test_no_governance_routes() -> None:
    app = web.Application()
    await routes.register(app)
    paths = {r.resource.canonical for r in app.router.routes() if r.resource is not None}
    assert all(p.startswith("/did-kanon/v2/") for p in paths)
    assert not any("gov" in p or "status" in p or "grant" in p for p in paths)


async def test_no_deactivate_route() -> None:
    app = web.Application()
    await routes.register(app)
    paths = {r.resource.canonical for r in app.router.routes() if r.resource is not None}
    assert not any("deactivate" in p for p in paths)
    assert "/did-kanon/v2/revocation/revoke" in paths and "/did-kanon/v2/proof-request/prepare" in paths


@pytest.mark.parametrize(
    "payload",
    [{}, {"cred_ex_ids": []}, {"cred_ex_ids": [1]}, {"cred_ex_ids": ["a"], "indices": [1]}, {"cred_def_id": "x"}],
)
async def test_revoke_body_validation(service: KanonService, payload: dict[str, Any]) -> None:
    resp = await routes.revoke(FakeRequest(await make_context(service), payload))
    assert resp.status == 400 and body(resp)["error"] == "writeRejected"


async def test_revoke_caps_cred_ex_ids(service: KanonService) -> None:
    async def revoke(count: int) -> web.Response:
        ids = [f"cex-{i}" for i in range(count)]
        return await routes.revoke(FakeRequest(await make_context(service), {"cred_ex_ids": ids}))

    resp = await revoke(routes.MAX_REVOKE_CRED_EX_IDS + 1)
    assert resp.status == 400 and body(resp)["error"] == "writeRejected"
    assert (await revoke(routes.MAX_REVOKE_CRED_EX_IDS)).status == 404


async def test_revoke_unknown_cred_ex_is_not_found(service: KanonService) -> None:
    resp = await routes.revoke(FakeRequest(await make_context(service), {"cred_ex_ids": ["nope"]}))
    assert resp.status == 404


async def test_revocation_status_unknown(service: KanonService) -> None:
    resp = await routes.revocation_status(FakeRequest(await make_context(service), cred_ex_id="nope"))
    assert resp.status == 404


async def test_prepare_proof_request_route_with_a_date(service: KanonService) -> None:
    async def prepare(as_of: Any) -> web.Response:
        sent = {"proof_request": {"nonce": "1", "requested_attributes": {}}, "as_of": as_of}
        return await routes.prepare_proof_request_route(FakeRequest(await make_context(service), sent))

    resp = await prepare(1_700_000_000)
    asked = body(resp)["proof_request"]["requested_attributes"]["kanon_nonrev"]
    assert resp.status == 200 and asked == {"name": "kanon_nonrev_at:1700000000"}
    for bad in ("1700000000", 1.5, 0, True, 999_999_999_999):
        resp = await prepare(bad)
        assert resp.status == 400 and body(resp)["error"] == "writeRejected"


async def test_prepare_proof_request_route(service: KanonService) -> None:
    req = {"nonce": "1", "name": "n", "version": "1", "requested_attributes": {}, "requested_predicates": {}}
    resp = await routes.prepare_proof_request_route(FakeRequest(await make_context(service), {"proof_request": req}))
    assert body(resp)["proof_request"]["requested_attributes"] == {"kanon_nonrev": {"name": "kanon_nonrev"}}
    bad = {**req, "requested_attributes": {"kanon_nonrev": {"name": "x"}}}
    resp = await routes.prepare_proof_request_route(FakeRequest(await make_context(service), {"proof_request": bad}))
    assert resp.status == 400


class _Attached:
    def __init__(self, anoncreds: Optional[dict[str, Any]]) -> None:
        self.anoncreds = anoncreds

    def attachment(self, fmt: Any) -> Optional[dict[str, Any]]:
        from acapy_agent.protocols.present_proof.v2_0.messages.pres_format import V20PresFormat

        return self.anoncreds if fmt == V20PresFormat.Format.ANONCREDS else {"indy": True}


class _PresEx:
    def __init__(self, verified: Optional[str], anoncreds: bool = True) -> None:
        self.pres_ex_id = "pe-1"
        self.verified = verified
        self.verified_msgs: list[str] = []
        self.created_at = "2026-01-01T00:00:00Z"
        self.pres = _Attached({"identifiers": []} if anoncreds else None)
        self.pres_request = _Attached({"nonce": "1"} if anoncreds else None)


def _check_route(service: KanonService, monkeypatch: pytest.MonkeyPatch, record: Any, ver002_ok: bool, reason: str = "kanon_rev_stale") -> None:
    from did_kanon.v2_0.anoncreds.verifier import Ver001Result
    from did_kanon.v2_0.contracts.chain import Head
    from did_kanon.v2_0.revocation.verifier import Ver002Result

    async def retrieve(session: Any, pres_ex_id: str) -> Any:
        if isinstance(record, Exception):
            raise record
        return record

    async def head() -> Head:
        return Head(number=1, timestamp=0)

    async def ver001(client: Any, pres: Any, at: Any = None) -> Ver001Result:
        return Ver001Result(checked=["c"])

    async def ver002(client: Any, req: Any, pres: Any, head: Any = None, authorize_at: Any = None) -> Ver002Result:
        assert callable(authorize_at)
        return Ver002Result(checked=["c"], failures=[] if ver002_ok else [(reason, "c")])

    monkeypatch.setattr(routes.V20PresExRecord, "retrieve_by_id", retrieve)
    monkeypatch.setattr(service.client, "head", head)
    monkeypatch.setattr(routes, "check_presentation", ver001)
    monkeypatch.setattr(routes, "check_non_revocation", ver002)


@pytest.mark.parametrize(
    "verified,ver002_ok,expected",
    [("true", False, False), (None, True, False), ("false", True, False), ("true", True, True)],
)
async def test_f38_check_route_ok_needs_the_cl_result_and_both_checks(
    service: KanonService, monkeypatch: pytest.MonkeyPatch, verified: Optional[str], ver002_ok: bool, expected: bool
) -> None:
    _check_route(service, monkeypatch, _PresEx(verified), ver002_ok)
    out = body(await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1")))
    assert out["ok"] is expected
    assert out["ver001"]["ok"] is True and out["ver002"]["ok"] is ver002_ok and out["verified"] == verified


async def test_check_route_reports_a_past_date(service: KanonService, monkeypatch: pytest.MonkeyPatch) -> None:
    cred_def_id = "did:kanon:ncedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d/anoncreds/v0/CLAIM_DEF/x"
    record = _PresEx("true")
    record.pres = _Attached(
        {"identifiers": [{"cred_def_id": cred_def_id}], "requested_proof": {"predicates": {"p": {"sub_proof_index": 0}}}}
    )
    record.pres_request = _Attached({"nonce": "1", "requested_predicates": {"p": {"non_revoked": {"to": 1_700_000_000}}}})
    _check_route(service, monkeypatch, record, True)
    out = body(await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1")))
    assert out["ok"] is False
    assert out["ver002"]["failures"] == [f"kanon_ver002::kanon_rev_past_date::{cred_def_id}"]


CHECK_AS_OF = 1780272000


@pytest.mark.parametrize(
    "name,verified,reason,shown",
    [
        ("kanon_nonrev", "true", None, ("now", None, "not revoked now")),
        ("kanon_nonrev", "false", "kanon_revoked", ("now", None, "revoked")),
        ("kanon_nonrev", "true", "kanon_rev_stale", ("now", None, None)),
        (f"kanon_nonrev_at:{CHECK_AS_OF}", "true", None, ("dated", CHECK_AS_OF, "no revocation recorded as of 2026-06-01T00:00:00Z")),
        (
            f"kanon_nonrev_at:{CHECK_AS_OF}",
            "false",
            None,
            ("dated", CHECK_AS_OF, "could not confirm the status as of 2026-06-01T00:00:00Z"),
        ),
        (
            f"kanon_nonrev_at:{CHECK_AS_OF}",
            "true",
            "kanon_rev_invalid",
            ("dated", CHECK_AS_OF, "could not confirm the status as of 2026-06-01T00:00:00Z"),
        ),
    ],
)
async def test_check_route_shows_mode_date_and_wording(
    service: KanonService, monkeypatch: pytest.MonkeyPatch, name: str, verified: str, reason: Optional[str], shown: Any
) -> None:
    record = _PresEx(verified)
    record.pres_request = _Attached({"nonce": "1", "requested_attributes": {"kanon_nonrev": {"name": name}}})
    if reason == "kanon_revoked":
        record.verified_msgs = ["kanon_ver002::kanon_revoked::c"]
    _check_route(service, monkeypatch, record, reason is None, reason or "")
    out = body(await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1")))
    assert (out["mode"], out["as_of"], out["status"]) == shown
    assert out["ok"] is (verified == "true" and reason is None)


async def test_check_route_does_not_show_revoked_before_the_anoncreds_proof_passed(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _PresEx("false")
    record.pres_request = _Attached({"nonce": "1", "requested_attributes": {"kanon_nonrev": {"name": "kanon_nonrev"}}})
    _check_route(service, monkeypatch, record, False, "kanon_revoked")
    out = body(await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1")))
    assert out["ok"] is False and out["status"] is None


async def test_f38_check_route_refuses_indy_presentations(service: KanonService, monkeypatch: pytest.MonkeyPatch) -> None:
    from acapy_agent.messaging.models.base import BaseModelError

    _check_route(service, monkeypatch, _PresEx("true", anoncreds=False), True)
    resp = await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1"))
    assert resp.status == 409 and body(resp)["error"] == "unsupportedFormat"
    _check_route(service, monkeypatch, BaseModelError("V20Pres schema validation failed"), True)
    resp = await routes.check_presentation_route(FakeRequest(await make_context(service), pres_ex_id="pe-1"))
    assert resp.status == 409


async def test_f74_admin_handover_routes() -> None:
    app = web.Application()
    await routes.register(app)
    methods = {(r.method, r.resource.canonical) for r in app.router.routes() if r.resource is not None}
    assert ("POST", "/did-kanon/v2/org/admin") in methods
    assert ("POST", "/did-kanon/v2/org/admin/accept") in methods
    assert ("DELETE", "/did-kanon/v2/org/admin") in methods
    assert ("POST", "/did-kanon/v2/revocation/flush") in methods


async def test_f74_accept_admin_signs_with_the_tenant_key(service: KanonService, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[Any] = []

    class _Tx:
        tx_hash, block_number, block_timestamp = "0x1", 1, 1

    async def accept_admin(account: Any, org_uuid: str) -> Any:
        sent.append((account.address, org_uuid))
        return _Tx()

    monkeypatch.setattr(service.client, "accept_admin", accept_admin)
    resp = await routes.accept_admin(FakeRequest(await make_context(service), {"org_id": SETTINGS["org_id"]}))
    assert resp.status == 200 and sent == [(Account.from_key(KEY).address, SETTINGS["org_id"])]
    resp = await routes.accept_admin(FakeRequest(await make_context(service), {"org_id": "nope"}))
    assert resp.status == 400


DIGEST = "0x35fe75d4437a06c896a940d52544f46ce8aa2268eef6e1778b4fb5f7827a71b7"


async def test_next_admin_routes_and_no_admin_rotation_route() -> None:
    app = web.Application()
    await routes.register(app)
    methods = {(r.method, r.resource.canonical) for r in app.router.routes() if r.resource is not None}
    assert {("GET", "/did-kanon/v2/org/admin/next"), ("POST", "/did-kanon/v2/org/admin/next")} <= methods
    assert not any("admin" in path and "rotate" in path for _, path in methods)


@pytest.mark.parametrize(
    "digest",
    [None, 7, DIGEST[2:], "0x" + "zz" * 32, DIGEST[:-2], DIGEST + "00"],
    ids=["missing", "int", "no-0x", "not-hex", "short", "long"],
)
async def test_commit_next_admin_refuses_a_bad_digest_unsent(
    service: KanonService, monkeypatch: pytest.MonkeyPatch, digest: Any
) -> None:
    async def write(*args: Any) -> Any:
        raise AssertionError("a bad digest reached the chain")

    monkeypatch.setattr(service.chain, "write", write)
    resp = await routes.commit_next_admin(FakeRequest(await make_context(service), {"digest": digest}))
    assert resp.status == 400 and body(resp)["error"] == "writeRejected"


async def test_commit_next_admin_signs_with_the_tenant_key_and_answers_the_sent_digest(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[Any] = []

    class _Tx:
        tx_hash, block_number, block_timestamp = "0x1", 1, 1

    async def commit_next_admin(signer: Any, digest: bytes) -> Any:
        sent.append((signer.account.address, signer.org_uuid, digest))
        return _Tx()

    async def next_admin_digest_of(org_uuid: str) -> Optional[str]:
        raise AssertionError("a read after the commit can fail or lag a commit that was mined")

    monkeypatch.setattr(service.client, "commit_next_admin", commit_next_admin)
    monkeypatch.setattr(service.client, "next_admin_digest_of", next_admin_digest_of)
    resp = await routes.commit_next_admin(FakeRequest(await make_context(service), {"digest": DIGEST}))
    assert sent == [(Account.from_key(KEY).address, SETTINGS["org_id"], bytes.fromhex(DIGEST[2:]))]
    assert body(resp) == {
        "org_id": SETTINGS["org_id"],
        "next_admin_digest": DIGEST,
        "tx_hash": "0x1",
        "block_number": 1,
        "block_timestamp": 1,
    }


async def test_get_next_admin_never_loads_the_private_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from did_kanon.v2_0.contracts.chain import VdrContracts

    service = KanonService(
        KanonV2Config.from_settings({k: v for k, v in SETTINGS.items() if k not in ("operator_key", "org_id")})
    )
    address = Account.from_key(KEY).address
    org_registry = "0x" + "0e" * 20

    class Keys:
        shared = False

        async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]:
            return address

        async def get_private_key(self, tenant_ref: Optional[str]) -> str:
            raise AssertionError("GET /org/admin/next read the private key")

    async def org_of(addr: str, vdr: Optional[str] = None) -> Optional[str]:
        return SETTINGS["org_id"] if addr == address else None

    async def vdr(name: str) -> VdrContracts:
        return VdrContracts(name, "0x" + "0a" * 20, org_registry, *(["0x" + "0b" * 20] * 4))

    async def next_admin_digest_of(org_uuid: str) -> Optional[str]:
        return None

    service.keys = Keys()  # type: ignore[assignment]
    monkeypatch.setattr(service.client, "org_of", org_of)
    monkeypatch.setattr(service.chain, "vdr", vdr)
    monkeypatch.setattr(service.client, "next_admin_digest_of", next_admin_digest_of)
    out = body(await routes.get_next_admin(FakeRequest(await make_context(service))))
    assert out == {"org_id": SETTINGS["org_id"], "next_admin_digest": None, "chain_id": 31337, "org_registry": org_registry}


async def test_handover_routes_surface_pre_rotation_active_as_409(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def refused(*args: Any) -> Any:
        data = keccak(text="PreRotationActive(bytes16)")[:4] + encode(["bytes16"], [b"\x01" * 16])
        raise KanonContractError(decode_revert(data))

    monkeypatch.setattr(service.client, "transfer_admin", refused)
    monkeypatch.setattr(service.client, "accept_admin", refused)
    context = await make_context(service)
    for resp in (
        await routes.transfer_admin(FakeRequest(context, {"new_admin": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"})),
        await routes.accept_admin(FakeRequest(context, {"org_id": SETTINGS["org_id"]})),
    ):
        assert resp.status == 409
        assert body(resp)["error"] == "contractRevert" and body(resp)["message"].startswith("PreRotationActive(")


async def test_get_org_never_loads_the_private_key(monkeypatch: pytest.MonkeyPatch) -> None:
    service = KanonService(
        KanonV2Config.from_settings({k: v for k, v in SETTINGS.items() if k not in ("operator_key", "org_id")})
    )
    address = Account.from_key(KEY).address
    org_uuid = SETTINGS["org_id"]

    class Keys:
        shared = False

        async def get_address(self, tenant_ref: Optional[str]) -> Optional[str]:
            return address

        async def get_private_key(self, tenant_ref: Optional[str]) -> str:
            raise AssertionError("get_org read the private key")

    async def org_of(addr: str, vdr: Optional[str] = None) -> Optional[str]:
        return org_uuid if addr == address else None

    async def get_org(uuid: str, vdr: Optional[str] = None) -> dict[str, Any]:
        return {"org_id": uuid}

    async def membership(uuid: str, addr: str) -> dict[str, bool]:
        return {"member": True, "admin": True, "invited": False}

    async def pending_admin(uuid: str) -> Optional[str]:
        return None

    service.keys = Keys()  # type: ignore[assignment]
    for name, fn in (("org_of", org_of), ("get_org", get_org), ("membership", membership), ("pending_admin", pending_admin)):
        monkeypatch.setattr(service.client, name, fn)
    out = body(await routes.get_org(FakeRequest(await make_context(service))))
    assert out == {
        "org_id": org_uuid,
        "signer": {"address": address, "member": True, "admin": True, "invited": False},
        "pending_admin": None,
    }


async def _status_with_chain(
    service: KanonService, monkeypatch: pytest.MonkeyPatch, entry: Optional[RevocationEntry]
) -> dict[str, Any]:
    from did_kanon.v2_0.revocation.records import KanonLeafRecord

    context = await make_context(service)
    async with context.profile.session() as session:
        await KanonLeafRecord(cred_ex_id="cx", cred_def_id="cd", state="revoked", leaf="7", index=3).save(session)
    head = object()

    async def get_head() -> Any:
        return head

    async def get_entry(cred_def_id: str, index: int, at: Any = None) -> Optional[RevocationEntry]:
        assert (cred_def_id, index, at) == ("cd", 3, head)
        return entry

    monkeypatch.setattr(service.client, "head", get_head)
    monkeypatch.setattr(service.client, "entry_at", get_entry)
    monkeypatch.setattr(service.listener, "ensure_resumed", lambda profile: _noop())
    return body(await routes.revocation_status(FakeRequest(context, cred_ex_id="cx")))


async def _noop() -> None:
    return None


@pytest.mark.parametrize(
    "entry,issued_at,revoked_at",
    [
        (RevocationEntry(leaf=7, issued_at=100, revoked_at=200), 100, 200),
        (RevocationEntry(leaf=7, issued_at=100, revoked_at=None), 100, None),
        (None, None, None),
        (RevocationEntry(leaf=8, issued_at=100, revoked_at=200), None, None),
    ],
    ids=["revoked", "live", "node-without-the-insert", "another-leaf"],
)
async def test_revocation_status_shows_the_dates_on_chain(
    service: KanonService,
    monkeypatch: pytest.MonkeyPatch,
    entry: Optional[RevocationEntry],
    issued_at: Optional[int],
    revoked_at: Optional[int],
) -> None:
    out = await _status_with_chain(service, monkeypatch, entry)
    assert (out["issued_at"], out["revoked_at"]) == (issued_at, revoked_at)
    assert out["state"] == "revoked" and out["index"] == 3


async def _did_context(service: KanonService) -> AdminRequestContext:
    context = await make_context(service)
    methods = DIDMethods()
    methods.register(KANON)
    context.profile.context.injector.bind_instance(DIDMethods, methods)
    context.profile.context.injector.bind_instance(KeyTypes, KeyTypes())
    return context


def _fake_did_chain(service: KanonService, monkeypatch: pytest.MonkeyPatch, struct: Any = None) -> dict[str, Any]:
    chain: dict[str, Any] = {"struct": struct, "writes": 0}

    async def resolve_did(did: str) -> Resolved:
        if chain["struct"] is None:
            raise KanonNotFound(f"DID not found: {did}")
        return Resolved(_from_struct(chain["struct"]), {"kanon": {"didStatus": "APPROVED"}})

    async def get_did_record(did: str) -> Any:
        return SimpleNamespace(doc=_chain_doc(chain["struct"]))

    async def write(signer: Any, struct: Any) -> TxResult:
        chain["struct"], chain["writes"] = struct, chain["writes"] + 1
        return TxResult("0x1", 2, 3)

    for name, fake in (("resolve_did", resolve_did), ("get_did_record", get_did_record), ("register_did", write), ("update_did", write)):
        monkeypatch.setattr(service.client, name, fake)
    return chain


@requires_mldsa
async def test_key_pq_route_adds_the_key_and_never_returns_the_seed(
    service: KanonService, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    app = web.Application()
    await routes.register(app)
    assert ("POST", "/did-kanon/v2/did/key-pq") in {(r.method, r.resource.canonical) for r in app.router.routes() if r.resource}

    context = await _did_context(service)
    async with context.profile.session() as session:
        wallet = session.inject(BaseWallet)
        verkey = (await wallet.create_key(ED25519)).verkey
        await wallet.store_did(DIDInfo(did=DID, verkey=verkey, metadata={}, method=KANON, key_type=ED25519))
    _fake_did_chain(service, monkeypatch, did_document_to_struct(DID, initial_document(verkey, None)))
    with caplog.at_level("DEBUG"):
        resp = await routes.set_did_pq_key(FakeRequest(context))
    out = body(resp)
    assert resp.status == 200 and (out["did"], out["tx_hash"], out["did_status"]) == (DID, "0x1", "APPROVED")
    assert [vm["id"] for vm in out["did_document"]["verificationMethod"]] == [f"{DID}#key-1", f"{DID}#key-pq"]
    assert out["did_document"]["authentication"] == out["did_document"]["assertionMethod"] == [f"{DID}#key-1"]
    async with context.profile.session() as session:
        record = await KanonPqKeyRecord.retrieve(session, DID)
    assert record is not None and record.seed and record.next_seed is None
    assert record.seed not in resp.text and record.seed not in caplog.text  # type: ignore[operator]


@pytest.mark.usefixtures("no_mldsa")
async def test_did_routes_work_without_mldsa_and_key_pq_says_what_to_install(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = await _did_context(service)
    chain = _fake_did_chain(service, monkeypatch)
    registered = await routes.register_did(FakeRequest(context, {}))
    assert registered.status == 201
    assert [vm["id"] for vm in body(registered)["did_document"]["verificationMethod"]] == [f"{DID}#key-1"]
    rotated = await routes.rotate_did_key(FakeRequest(context))
    assert rotated.status == 200 and body(rotated)["verkey"] != body(registered)["verkey"]
    services = [{"id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://agent.example"}]
    updated = await routes.update_did(FakeRequest(context, {"services": services}))
    assert updated.status == 200 and body(updated)["did_document"]["service"][0]["id"] == f"{DID}#didcomm"
    assert chain["writes"] == 3

    resp = await routes.set_did_pq_key(FakeRequest(context))
    assert resp.status == 501 and body(resp) == {"error": "pqUnavailable", "message": PQ_UNAVAILABLE}
    assert chain["writes"] == 3


async def test_also_known_as_route_sets_the_list_and_refuses_a_bad_one(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = web.Application()
    await routes.register(app)
    path = ("PUT", "/did-kanon/v2/did/also-known-as")
    assert path in {(r.method, r.resource.canonical) for r in app.router.routes() if r.resource}

    context = await _did_context(service)
    _fake_did_chain(service, monkeypatch, did_document_to_struct(DID, initial_document("8HH5gYEeNc3z7PYXmd54d4x6qAfCNrqQqEB3nS7Zfu7K", None)))
    written: list[Any] = []

    async def set_also_known_as(signer: Any, uris: list[str]) -> TxResult:
        written.append(uris)
        return TxResult("0x5", 6, 7)

    monkeypatch.setattr(service.client, "set_also_known_as", set_also_known_as)
    resp = await routes.set_did_also_known_as(FakeRequest(context, {"also_known_as": ["did:web:a.example"]}))
    assert resp.status == 200 and body(resp)["tx_hash"] == "0x5" and written == [["did:web:a.example"]]
    for bad in (None, {}, {"also_known_as": None}, {"also_known_as": ["a.example"]}, {"also_known_as": ["did:web:a.example"] * 2}):
        resp = await routes.set_did_also_known_as(FakeRequest(context, bad))
        assert resp.status == 400 and body(resp)["error"] == "writeRejected"
    assert len(written) == 1


async def test_also_known_as_change_route_reports_what_changed(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = web.Application()
    await routes.register(app)
    path = ("POST", "/did-kanon/v2/did/also-known-as")
    assert path in {(r.method, r.resource.canonical) for r in app.router.routes() if r.resource}

    context = await _did_context(service)
    _fake_did_chain(service, monkeypatch, did_document_to_struct(DID, initial_document("8HH5gYEeNc3z7PYXmd54d4x6qAfCNrqQqEB3nS7Zfu7K", None)))
    written: list[Any] = []

    async def set_also_known_as(signer: Any, uris: list[str]) -> TxResult:
        written.append(uris)
        return TxResult("0x5", 6, 7)

    monkeypatch.setattr(service.client, "set_also_known_as", set_also_known_as)
    resp = await routes.change_did_also_known_as(FakeRequest(context, {"add": ["did:web:a.example"]}))
    assert resp.status == 200 and written == [["did:web:a.example"]]
    assert (body(resp)["tx_hash"], body(resp)["added"], body(resp)["removed"]) == ("0x5", ["did:web:a.example"], [])
    resp = await routes.change_did_also_known_as(FakeRequest(context, {"remove": ["did:web:unlisted.example"]}))
    assert resp.status == 200 and body(resp)["tx_hash"] is None and body(resp)["removed"] == []
    for bad in (None, {}, {"add": None}, {"add": "did:web:a.example"}, {"add": ["javascript:alert(1)"]}, {"remove": [1]}):
        resp = await routes.change_did_also_known_as(FakeRequest(context, bad))
        assert resp.status == 400 and body(resp)["error"] == "writeRejected"
    assert len(written) == 1
