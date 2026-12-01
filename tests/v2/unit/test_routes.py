from __future__ import annotations

import json
from typing import Any, Optional

import pytest
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.utils.testing import create_test_profile
from aiohttp import web
from eth_abi import encode
from eth_account import Account
from eth_utils import keccak

from did_kanon.v2_0 import routes
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.errors import KanonContractError, decode_revert
from did_kanon.v2_0.service import KanonService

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


async def test_routes_require_auth(service: KanonService) -> None:
    with pytest.raises(web.HTTPUnauthorized):
        await routes.get_config(FakeRequest(await make_context(service, insecure=False)))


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


async def test_revoke_unknown_cred_ex_is_not_found(service: KanonService) -> None:
    resp = await routes.revoke(FakeRequest(await make_context(service), {"cred_ex_ids": ["nope"]}))
    assert resp.status == 404


async def test_revocation_status_unknown(service: KanonService) -> None:
    resp = await routes.revocation_status(FakeRequest(await make_context(service), cred_ex_id="nope"))
    assert resp.status == 404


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
        self.pres = _Attached({"identifiers": []} if anoncreds else None)
        self.pres_request = _Attached({"nonce": "1"} if anoncreds else None)


def _check_route(service: KanonService, monkeypatch: pytest.MonkeyPatch, record: Any, ver002_ok: bool) -> None:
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
        return Ver002Result(checked=["c"], failures=[] if ver002_ok else [("kanon_rev_stale", "c")])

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
    service: KanonService, monkeypatch: pytest.MonkeyPatch, leaf_at: int, found: Optional[int]
) -> tuple[dict[str, Any], list[Any]]:
    from did_kanon.v2_0.revocation.records import KanonLeafRecord

    context = await make_context(service)
    async with context.profile.session() as session:
        await KanonLeafRecord(cred_ex_id="cx", cred_def_id="cd", state="active", leaf="7", index=3).save(session)
    head = object()
    seen: list[Any] = []

    async def get_head() -> Any:
        return head

    async def get_leaf(cred_def_id: str, index: int, at: Any = None) -> int:
        seen.append(at)
        return leaf_at

    async def get_index(cred_def_id: str, leaf: int, at: Any = None) -> Optional[int]:
        seen.append(at)
        assert leaf == 7
        return found

    monkeypatch.setattr(service.client, "head", get_head)
    monkeypatch.setattr(service.client, "leaf_at", get_leaf)
    monkeypatch.setattr(service.client, "leaf_index_of", get_index)
    monkeypatch.setattr(service.listener, "ensure_resumed", lambda profile: _noop())
    resp = await routes.revocation_status(FakeRequest(context, cred_ex_id="cx"))
    return body(resp), [s is head for s in seen]


async def _noop() -> None:
    return None


async def test_revocation_status_unknown_until_the_node_has_the_insert(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, pinned = await _status_with_chain(service, monkeypatch, leaf_at=0, found=None)
    assert out["onChainLeafIsZero"] is None and out["state"] == "active"
    assert pinned == [True, True]


async def test_revocation_status_zero_leaf_is_revoked_when_the_insert_is_on_chain(
    service: KanonService, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, pinned = await _status_with_chain(service, monkeypatch, leaf_at=0, found=3)
    assert out["onChainLeafIsZero"] is True
    assert pinned == [True, True]


async def test_revocation_status_live_leaf(service: KanonService, monkeypatch: pytest.MonkeyPatch) -> None:
    out, pinned = await _status_with_chain(service, monkeypatch, leaf_at=7, found=None)
    assert out["onChainLeafIsZero"] is False
    assert pinned == [True]
