from __future__ import annotations

import asyncio
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Optional

import pytest
from aiohttp import web
from eth_abi.abi import encode as abi_encode
from eth_utils.crypto import keccak

from did_kanon.v2_0 import explorer as explorer_module
from did_kanon.v2_0 import routes
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import Head, VdrContracts
from did_kanon.v2_0.identifiers import uuid_to_bytes16
from did_kanon.v2_0.keys.provider import KanonKeyError
from did_kanon.v2_0.service import KanonService
from tests.v2.unit.test_routes import SETTINGS, FakeRequest, body, make_context

ORG_REGISTRY = "0x" + "0e" * 20
SCHEMA_REGISTRY = "0x" + "5c" * 20
CHAIN_HEAD = 7_095_000
APPROVED, SUSPENDED, REVOKED, ARCHIVED = 2, 3, 4, 5
STATE = "11111111-1111-4111-8111-111111111111"
COLLEGE = "22222222-2222-4222-8222-222222222222"
SCHOOL = "33333333-3333-4333-8333-333333333333"
ORGS = {STATE: "State of Wyoming", COLLEGE: "Casper College", SCHOOL: "Laramie High School"}


def schema_uuid(n: int) -> str:
    return f"{n:08x}-0000-4000-8000-000000000000"


def schema_id(owner: str, n: int) -> str:
    return f"did:kanon:wyedu:org:{owner}/anoncreds/v0/SCHEMA/{schema_uuid(n)}"


class Explorer:
    """Blockscout: 1000 rows for a range with more, the missing ones are inside the range. The order is not promised."""

    def __init__(self) -> None:
        self.url = ""
        self.head = CHAIN_HEAD - 2
        self.block = CHAIN_HEAD - 400_000
        self.rows: list[dict[str, Any]] = []
        self.calls = 0
        self.failure: Optional[Callable[[], Awaitable[web.Response]]] = None
        for registry in (ORG_REGISTRY, SCHEMA_REGISTRY):
            self.emit(registry, "Upgraded(address)", [b"\x01".rjust(32, b"\0")])
            self.emit(registry, "AddedByALaterUpgrade(uint256)", [], abi_encode(["uint256"], [1]))
        for org, name in ORGS.items():
            self.emit(
                ORG_REGISTRY,
                "OrgRegistered(bytes16,address,string,uint8,(bool,bool,bool))",
                [uuid_to_bytes16(org), b"\x02".rjust(32, b"\0")],
                abi_encode(["string", "uint8", "(bool,bool,bool)"], [name, APPROVED, (True, True, True)]),
            )

    def emit(self, registry: str, event: str, topics: list[bytes], data: bytes = b"", same_block: bool = False) -> None:
        self.block += not same_block
        block = hex(self.block)
        words = [keccak(text=event), *(t.ljust(32, b"\0") for t in topics)]
        self.rows.append(
            {
                "address": registry,
                "blockNumber": block,
                "data": "0x" + data.hex(),
                "gasPrice": "0x0",
                "gasUsed": "0x4a979",
                "logIndex": hex(sum(r["blockNumber"] == block for r in self.rows)),
                "timeStamp": "0x6b2a7669",
                "topics": ["0x" + w.hex() for w in words] + [None] * (4 - len(words)),
                "transactionHash": "0x" + "11" * 32,
                "transactionIndex": "0x0",
            }
        )

    def org_status(self, org: str, *to: int) -> None:
        for before, after in zip((APPROVED, *to), to):
            self.emit(
                ORG_REGISTRY,
                "OrgStatusChanged(bytes16,uint8,uint8)",
                [uuid_to_bytes16(org)],
                abi_encode(["uint8", "uint8"], [before, after]),
                same_block=True,
            )

    def schema(self, owner: str, n: int, name: str | bytes, version: str = "1.0", same_block: bool = False) -> None:
        self.emit(
            SCHEMA_REGISTRY,
            "SchemaRegistered(bytes16,bytes16,uint8,string,string)",
            [uuid_to_bytes16(owner), uuid_to_bytes16(schema_uuid(n))],
            abi_encode(
                ["uint8", "bytes", "string"],
                [0 if owner == STATE else 1, name if isinstance(name, bytes) else name.encode(), version],
            ),
            same_block,
        )

    def status(self, owner: str, n: int, *to: int) -> None:
        for before, after in zip((APPROVED, *to), to):
            self.emit(
                SCHEMA_REGISTRY,
                "SchemaStatusChanged(bytes16,bytes16,uint8,uint8)",
                [uuid_to_bytes16(owner), uuid_to_bytes16(schema_uuid(n))],
                abi_encode(["uint8", "uint8"], [before, after]),
                same_block=True,
            )

    def grant(self, owner: str, n: int, grantee: str, *to: int) -> None:
        for before, after in zip((0, *to), to):
            self.emit(
                SCHEMA_REGISTRY,
                "GrantChanged(bytes16,bytes16,bytes16,uint8,uint8,address)",
                [uuid_to_bytes16(owner), uuid_to_bytes16(schema_uuid(n)), uuid_to_bytes16(grantee)],
                abi_encode(["uint8", "uint8", "address"], [before, after, "0x" + "02" * 20]),
                same_block=True,
            )

    async def answer(self, request: web.Request) -> web.Response:
        self.calls += 1
        if self.failure is not None:
            return await self.failure()
        q = request.query
        if (q["module"], q["action"]) == ("block", "eth_block_number"):
            return web.json_response({"jsonrpc": "2.0", "result": hex(self.head), "id": 1})
        assert (q["module"], q["action"]) == ("logs", "getLogs")
        first, last = int(q["fromBlock"]), int(q["toBlock"])
        rows = [
            r for r in self.rows if r["address"] == q["address"].lower() and first <= int(r["blockNumber"], 16) <= last
        ]
        if len(rows) > 1000:
            rows = rows[:600] + rows[-400:]
        message = "OK" if rows else "No logs found"
        return web.json_response({"message": message, "result": rows[::-1], "status": "1" if rows else "0"})


@pytest.fixture
async def explorer() -> AsyncIterator[Explorer]:
    fake = Explorer()
    app = web.Application()
    app.router.add_get("/api", fake.answer)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    fake.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"  # type: ignore[union-attr]
    yield fake
    await runner.cleanup()


def make_service(monkeypatch: pytest.MonkeyPatch, org: Optional[str], explorer_url: Optional[str]) -> KanonService:
    service = KanonService(KanonV2Config.from_settings({**SETTINGS, "explorer_url": explorer_url}))
    registries = VdrContracts("wyedu", "0x1", ORG_REGISTRY, "0x2", SCHEMA_REGISTRY, "0x3", "0x4")
    service.chain._vdr_cache["wyedu"] = (time.monotonic() + 60, registries)

    async def head() -> Head:
        return Head(number=CHAIN_HEAD, timestamp=0)

    async def org_of(address: str) -> Optional[str]:
        return org

    async def get_org(org_uuid: str) -> dict[str, Any]:
        return {"status": "APPROVED", "capabilities": {"canIssue": True}}

    monkeypatch.setattr(service.client, "head", head)
    monkeypatch.setattr(service.client, "org_of", org_of)
    monkeypatch.setattr(service.client, "get_org", get_org)
    return service


async def get_schemas(service: KanonService) -> tuple[int, dict[str, Any]]:
    resp = await routes.get_schemas(FakeRequest(await make_context(service)))
    return resp.status, body(resp)


def fill(explorer: Explorer) -> None:
    explorer.schema(STATE, 1, "Transcript", "2.0")
    explorer.grant(STATE, 1, COLLEGE, APPROVED, REVOKED)
    explorer.schema(STATE, 2, "Transcript", "1.0")
    explorer.grant(STATE, 2, SCHOOL, APPROVED)
    explorer.grant(STATE, 2, COLLEGE, APPROVED)
    explorer.schema(STATE, 3, "Diploma")
    explorer.grant(STATE, 3, SCHOOL, APPROVED)
    explorer.schema(SCHOOL, 4, "Hall Pass")
    explorer.schema(COLLEGE, 5, "badge")
    explorer.schema(SCHOOL, 6, "Attendance")
    explorer.grant(SCHOOL, 6, COLLEGE, APPROVED, SUSPENDED, APPROVED)
    explorer.status(SCHOOL, 6, SUSPENDED, APPROVED)
    explorer.schema(COLLEGE, 7, "Archived")
    explorer.status(COLLEGE, 7, ARCHIVED)
    explorer.schema(STATE, 8, "Suspended")
    explorer.grant(STATE, 8, COLLEGE, APPROVED)
    explorer.status(STATE, 8, SUSPENDED)
    explorer.schema(SCHOOL, 9, "Revoked")
    explorer.status(SCHOOL, 9, SUSPENDED, REVOKED)


async def test_lists_the_approved_schemas_governed_first(explorer: Explorer, monkeypatch: pytest.MonkeyPatch) -> None:
    fill(explorer)
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url + "/"))

    def row(n: int, owner: str, name: str, version: str, allowed: bool) -> dict[str, Any]:
        return {
            "schema_id": schema_id(owner, n),
            "name": name,
            "version": version,
            "kind": "GOVERNED" if owner == STATE else "ORG_OWNED",
            "owner": {"org_id": owner, "name": ORGS[owner]},
            "allowed": allowed,
        }

    assert status == 200
    assert out == {
        "results": [
            row(3, STATE, "Diploma", "1.0", False),
            row(2, STATE, "Transcript", "1.0", True),
            row(1, STATE, "Transcript", "2.0", False),
            row(6, SCHOOL, "Attendance", "1.0", True),
            row(5, COLLEGE, "badge", "1.0", True),
            row(4, SCHOOL, "Hall Pass", "1.0", False),
        ]
    }


@pytest.mark.parametrize(
    "org", [STATE, None], ids=["the-owner-of-a-governed-schema-without-a-grant", "a-tenant-without-an-org"]
)
async def test_nothing_is_allowed_without_a_grant(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch, org: Optional[str]
) -> None:
    fill(explorer)
    status, out = await get_schemas(make_service(monkeypatch, org, explorer.url))
    assert status == 200 and [s["allowed"] for s in out["results"]] == [False] * 6


@pytest.mark.parametrize(
    "statuses,listed",
    [((SUSPENDED,), False), ((SUSPENDED, REVOKED), False), ((SUSPENDED, APPROVED), True)],
    ids=["suspended", "revoked", "approved-again"],
)
async def test_the_schemas_of_an_org_that_is_not_approved_are_left_out(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch, statuses: tuple[int, ...], listed: bool
) -> None:
    fill(explorer)
    explorer.org_status(SCHOOL, *statuses)
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url))
    school = ["Attendance", "Hall Pass"] if listed else []
    assert status == 200
    assert [s["name"] for s in out["results"] if s["owner"]["org_id"] == SCHOOL] == school
    assert len(out["results"]) == 4 + len(school)


@pytest.mark.parametrize("org_status,can_issue", [("SUSPENDED", True), ("APPROVED", False)])
async def test_nothing_is_allowed_for_an_org_that_cannot_issue(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch, org_status: str, can_issue: bool
) -> None:
    fill(explorer)
    service = make_service(monkeypatch, COLLEGE, explorer.url)

    async def get_org(org_uuid: str) -> dict[str, Any]:
        return {"status": org_status, "capabilities": {"canIssue": can_issue}}

    monkeypatch.setattr(service.client, "get_org", get_org)
    status, out = await get_schemas(service)
    assert status == 200 and [s["allowed"] for s in out["results"]] == [False] * 6


async def test_a_tenant_without_a_key_gets_the_list_and_a_key_store_that_is_down_does_not(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch
) -> None:
    fill(explorer)
    service = make_service(monkeypatch, COLLEGE, explorer.url)

    async def no_address(tenant_ref: Optional[str]) -> None:
        return None

    async def no_key(tenant_ref: Optional[str]) -> bool:
        return False

    async def down(tenant_ref: Optional[str]) -> bool:
        raise KanonKeyError("cannot tell whether tenant t has a key: EndpointConnectionError")

    monkeypatch.setattr(service.keys, "get_address", no_address)
    monkeypatch.setattr(service.keys, "has_key", no_key)
    status, out = await get_schemas(service)
    assert status == 200 and [s["allowed"] for s in out["results"]] == [False] * 6
    monkeypatch.setattr(service.keys, "has_key", down)
    status, out = await get_schemas(service)
    assert (status, out["error"]) == (400, "keyError")


async def test_more_logs_than_one_answer_holds_are_all_read(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n in range(2500):
        explorer.schema(SCHOOL, n, f"Course {n:04}", same_block=n % 3 > 0)
        if n % 100 == 0:
            explorer.grant(SCHOOL, n, COLLEGE, APPROVED)
    explorer.status(SCHOOL, 610, REVOKED)
    explorer.grant(SCHOOL, 100, COLLEGE, REVOKED)
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url))
    assert status == 200
    assert [s["name"] for s in out["results"]] == [f"Course {n:04}" for n in range(2500) if n != 610]
    assert [s["name"] for s in out["results"] if s["allowed"]] == [
        f"Course {n:04}" for n in range(0, 2500, 100) if n != 100
    ]
    assert explorer.calls < 15


async def test_a_name_that_is_not_utf8_does_not_fail_the_list(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch
) -> None:
    explorer.schema(SCHOOL, 1, b"Caf\xe9 card")
    explorer.grant(SCHOOL, 1, COLLEGE, APPROVED)
    explorer.schema(SCHOOL, 2, "Caf\u00e9 pass")
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url))
    assert status == 200
    assert [(s["name"], s["allowed"]) for s in out["results"]] == [("Caf\u00e9 pass", False), ("Caf\ufffd card", True)]


async def test_no_explorer_is_a_501(monkeypatch: pytest.MonkeyPatch) -> None:
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, None))
    assert (status, out["error"]) == (501, "explorerNotConfigured") and "KANON_EXPLORER_URL" in out["message"]


async def html() -> web.Response:
    return web.Response(text="<html>starting</html>", content_type="text/html")


async def bad_gateway() -> web.Response:
    return web.json_response({"message": "Something went wrong", "result": [], "status": "0"}, status=502)


async def refused() -> web.Response:
    return web.json_response({"message": "Invalid address format", "result": None, "status": "0"})


async def hangs() -> web.Response:
    await asyncio.sleep(1)
    return await html()


@pytest.mark.parametrize(
    "failure,reason",
    [
        (html, "ContentTypeError"),
        (bad_gateway, "ClientResponseError"),
        (refused, "Invalid address format"),
        (hangs, "TimeoutError"),
    ],
)
async def test_an_explorer_that_is_down_is_an_error(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch, failure: Callable[[], Awaitable[web.Response]], reason: str
) -> None:
    fill(explorer)
    explorer.failure = failure
    monkeypatch.setattr(explorer_module, "TIMEOUT_SECONDS", 0.5)
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url))
    assert (status, out["error"]) == (502, "internalError") and reason in out["message"]


async def test_an_explorer_that_cannot_be_reached_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, "http://127.0.0.1:1"))
    assert (status, out["error"]) == (502, "internalError")


async def test_an_error_does_not_show_the_path_of_the_url(explorer: Explorer, monkeypatch: pytest.MonkeyPatch) -> None:
    status, out = await get_schemas(make_service(monkeypatch, COLLEGE, explorer.url + "/secret"))
    assert (status, out["message"]) == (502, f"explorer {explorer.url} failed: ClientResponseError")


def behind(e: Explorer) -> None:
    e.head = CHAIN_HEAD - explorer_module.MAX_LAG_BLOCKS - 1


def of_another_chain(e: Explorer) -> None:
    e.rows = []


def still_indexing_old_blocks(e: Explorer) -> None:
    e.rows = [r for r in e.rows if int(r["blockNumber"], 16) > int(e.rows[2]["blockNumber"], 16)]


def cut_off_row(e: Explorer) -> None:
    e.grant(STATE, 2, COLLEGE, REVOKED)
    e.rows[-1]["data"] = e.rows[-1]["data"][:-64]


def unknown_schema(e: Explorer) -> None:
    e.grant(STATE, 99, SCHOOL, APPROVED)


def unknown_owner(e: Explorer) -> None:
    e.rows = [
        r for r in e.rows if uuid_to_bytes16(SCHOOL).hex() not in str(r["topics"][1]) or r["address"] != ORG_REGISTRY
    ]


def too_many_logs_in_one_block(e: Explorer) -> None:
    for n in range(1000):
        e.schema(SCHOOL, 100 + n, "Course", same_block=n > 0)


@pytest.mark.parametrize(
    "spoil,reason",
    [
        (behind, "the chain at 7095000"),
        (of_another_chain, "does not have every block"),
        (still_indexing_old_blocks, "does not have every block"),
        (cut_off_row, "InsufficientDataBytes"),
        (unknown_schema, "KeyError"),
        (unknown_owner, "KeyError"),
        (too_many_logs_in_one_block, "has more logs"),
    ],
)
async def test_a_list_that_could_miss_something_is_an_error(
    explorer: Explorer, monkeypatch: pytest.MonkeyPatch, spoil: Callable[[Explorer], None], reason: str
) -> None:
    fill(explorer)
    service = make_service(monkeypatch, COLLEGE, explorer.url)
    assert (await get_schemas(service))[0] == 200
    spoil(explorer)
    status, out = await get_schemas(service)
    assert (status, out["error"]) == (502, "internalError") and reason in out["message"]
