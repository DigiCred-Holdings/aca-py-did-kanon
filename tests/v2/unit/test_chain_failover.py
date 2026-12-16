from __future__ import annotations

import asyncio
import time
from typing import Any, AsyncIterator, Callable, Optional

import pytest
from aiohttp import ClientConnectionError, web
from eth_abi.abi import encode as abi_encode
from eth_account import Account
from eth_utils.crypto import keccak

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts import chain as chain_module
from did_kanon.v2_0.contracts.chain import Head, KanonChain
from did_kanon.v2_0.errors import KanonContractError, KanonInternalError, KanonTxUnconfirmed
from tests.v2.unit.test_chain import QBFT_EXTRA_DATA

CHAIN_ID = 55056
ADDRESS = "0x" + "cd" * 20
KEY = "0x" + "44" * 32
CRED_DEF = "did:kanon:wyedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d/anoncreds/v0/CLAIM_DEF/d31f5d9a-b7a4-4baf-a8ef-7e17ba73417d"
INTERNAL = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "Internal error"}}


def ok(result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "result": result}


def block(number: int, timestamp: int) -> dict[str, Any]:
    return {
        "number": hex(number),
        "hash": "0x" + "11" * 32,
        "parentHash": "0x" + "22" * 32,
        "timestamp": hex(timestamp),
        "extraData": QBFT_EXTRA_DATA,
        "miner": "0x" + "00" * 20,
        "gasLimit": hex(100_000_000),
        "gasUsed": "0x0",
        "baseFeePerGas": "0x0",
        "transactions": [],
    }


def receipt(tx_hash: str) -> dict[str, Any]:
    return {
        "transactionHash": tx_hash,
        "transactionIndex": "0x0",
        "blockHash": "0x" + "33" * 32,
        "blockNumber": "0x2a",
        "from": Account.from_key(KEY).address,
        "to": ADDRESS,
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x0",
        "contractAddress": None,
        "logs": [],
        "logsBloom": "0x" + "00" * 256,
        "status": "0x1",
        "type": "0x2",
    }


def make_chain(urls: tuple[str, ...], **over: Any) -> KanonChain:
    chain = KanonChain(KanonV2Config(chain_id=CHAIN_ID, rpc_urls=urls, resolver_registry="0x" + "ab" * 20, vdr="wyedu", **over))
    for ep in chain._endpoints + chain._write_endpoints:
        ep.checked = True
    return chain


Node = Callable[[str, Any], Any]


def serve(chain: KanonChain, *nodes: Optional[Node]) -> list[list[str]]:
    """Replace each endpoint's transport with an in-process node (None keeps the real one), and record the
    methods each one served."""
    seen: list[list[str]] = [[] for _ in nodes]
    for i, node in enumerate(nodes):
        if node is None:
            continue

        async def request(method: str, params: Any, i: int = i, node: Node = node) -> Any:
            seen[i].append(method)
            if method == "eth_chainId":
                return ok(hex(CHAIN_ID))
            return node(method, params)

        chain._endpoints[i].w3.provider.make_request = request  # type: ignore[method-assign,assignment]
    return seen


def down(method: str, params: Any) -> Any:
    raise ClientConnectionError("connection refused")


def status_two(method: str, params: Any) -> Any:
    return ok("0x" + "00" * 31 + "02")


def head_at(number: int, age: float) -> Node:
    def node(method: str, params: Any) -> Any:
        if method == "eth_getBlockByNumber":
            return ok(block(number, int(time.time() - age)))
        return status_two(method, params)

    return node


async def read_status(chain: KanonChain, **kw: Any) -> Any:
    return await chain.read("KanonOrgRegistry", ADDRESS, "statusOf", b"\x00" * 16, **kw)


async def test_f31_a_failed_primary_cools_down_and_is_used_again_after(monkeypatch: pytest.MonkeyPatch) -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    primary: dict[str, Node] = {"node": down}
    seen = serve(chain, lambda m, p: primary["node"](m, p), status_two)
    assert await read_status(chain) == 2
    assert await read_status(chain) == 2
    assert seen[0].count("eth_call") == 1 and seen[1].count("eth_call") == 2

    primary["node"] = status_two
    chain._endpoints[0].cooldown_until = 0
    assert await read_status(chain) == 2
    assert seen[0].count("eth_call") == 2 and seen[1].count("eth_call") == 2


async def test_f31_head_skips_a_lagging_endpoint_and_pins_reads_to_the_one_that_served_it() -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    seen = serve(chain, head_at(70, age=120), head_at(90, age=2))
    head = await chain.head()
    assert (head.number, head.endpoint) == (90, 1)
    assert await read_status(chain, at=head) == 2
    assert seen[0].count("eth_call") == 0 and seen[1].count("eth_call") == 1
    assert chain._endpoints[0].cooldown_until > time.monotonic()


async def test_f31_when_every_endpoint_lags_the_freshest_head_comes_back_for_the_lag_check() -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    serve(chain, head_at(70, age=300), head_at(80, age=100))
    head = await chain.head()
    assert (head.number, head.endpoint) == (80, 1)


async def test_f5_a_pinned_read_never_fails_over() -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    seen = serve(chain, status_two, down)
    with pytest.raises(KanonInternalError):
        await read_status(chain, at=Head(number=5, timestamp=0, endpoint=1))
    assert seen[0].count("eth_call") == 0


def failing_once(method: str, error: Callable[[], Any], node: Node) -> Node:
    left = [1]

    def flaky(m: str, params: Any) -> Any:
        if m == method and left[0]:
            left[0] -= 1
            return error()
        return node(m, params)

    return flaky


def drop() -> Any:
    raise ClientConnectionError("connection lost")


async def test_a_pinned_read_survives_one_lost_connection(fast: None) -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    seen = serve(chain, status_two, failing_once("eth_call", drop, status_two))
    assert await read_status(chain, at=Head(number=5, timestamp=0, endpoint=1)) == 2
    assert seen[0] == [] and seen[1].count("eth_call") == 2
    assert chain._endpoints[1].cooldown_until == 0


async def test_a_pinned_read_gives_up_after_the_second_lost_connection(fast: None) -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    seen = serve(chain, down)
    with pytest.raises(KanonInternalError):
        await read_status(chain, at=Head(number=5, timestamp=0, endpoint=0))
    assert seen[0].count("eth_call") == 2
    assert chain._endpoints[0].cooldown_until > time.monotonic()


async def test_the_chain_id_check_of_a_pinned_read_survives_one_lost_connection(
    fast: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    chain._endpoints[0].checked = False
    serve(chain, status_two)
    provider = chain._endpoints[0].w3.provider
    answer = provider.make_request
    left = [1]

    async def request(method: str, params: Any) -> Any:
        if method == "eth_chainId" and left[0]:
            left[0] -= 1
            drop()
        return await answer(method, params)

    monkeypatch.setattr(provider, "make_request", request)
    assert await read_status(chain, at=Head(number=5, timestamp=0, endpoint=0)) == 2


@pytest.mark.parametrize("error", [drop, lambda: ok(None)], ids=["lost_connection", "null_block"])
async def test_the_head_of_an_only_endpoint_survives_one_failed_read(fast: None, error: Callable[[], Any]) -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    serve(chain, failing_once("eth_getBlockByNumber", error, head_at(90, age=2)))
    assert (await chain.head()).number == 90


async def test_f16_verify_non_revocation_sends_explicit_gas_at_the_pinned_block() -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    calls: list[Any] = []

    def node(method: str, params: Any) -> Any:
        if method == "eth_call":
            calls.append(params)
            to = params[0]["to"].lower()
            if to == chain.config.resolver_registry.lower():
                return ok("0x" + "00" * 32)
            return ok("0x" + "00" * 32)
        return status_two(method, params)

    serve(chain, node)
    chain._vdr_cache["wyedu"] = (time.monotonic() + 60, chain_module.VdrContracts("wyedu", ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS))
    client = KanonClient(chain)
    code = await client.verify_non_revocation(CRED_DEF, [1] * 8, 1, 2, 3, 4, 5, Head(number=42, timestamp=0, endpoint=0))
    assert code == 0
    (tx, block_tag) = calls[-1]
    assert int(tx["gas"], 16) == chain_module.VERIFY_GAS == 1_000_000 and block_tag == "0x2a"


@pytest.fixture
async def html_node() -> AsyncIterator[str]:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="<html>bad gateway</html>", content_type="text/html")

    app = web.Application()
    app.router.add_post("/", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    yield f"http://127.0.0.1:{port}/"
    await runner.cleanup()


async def test_f43_a_200_html_answer_fails_over_to_the_next_endpoint(html_node: str) -> None:
    chain = make_chain((html_node, "http://127.0.0.1:2"))
    seen = serve(chain, None, status_two)
    assert await read_status(chain) == 2
    assert seen[1].count("eth_call") == 1


async def test_f43_a_200_html_answer_from_the_only_endpoint_is_a_kanon_error(html_node: str) -> None:
    chain = make_chain((html_node,))
    with pytest.raises(KanonInternalError):
        await read_status(chain)


class WriteNode:
    def __init__(self, receipt_errors: int = 0, block_errors: int = 0) -> None:
        self.receipt_errors = receipt_errors
        self.block_errors = block_errors
        self.sent: list[str] = []

    def __call__(self, method: str, params: Any) -> Any:
        if method == "eth_estimateGas":
            return ok("0x5208")
        if method == "eth_getBlockByNumber":
            if params[0] != "latest" and self.block_errors:
                self.block_errors -= 1
                return INTERNAL
            return ok(block(42, int(time.time())))
        if method == "eth_getTransactionCount":
            return ok("0x0")
        if method in ("eth_gasPrice", "eth_maxPriorityFeePerGas"):
            return ok("0x0")
        if method == "eth_sendRawTransaction":
            from eth_utils import keccak

            tx_hash = "0x" + keccak(hexstr=params[0]).hex()
            self.sent.append(tx_hash)
            return ok(tx_hash)
        if method == "eth_getTransactionReceipt":
            if self.receipt_errors:
                self.receipt_errors -= 1
                return INTERNAL
            return ok(receipt(self.sent[-1]))
        raise AssertionError(method)


async def write(chain: KanonChain) -> Any:
    return await chain.write(Account.from_key(KEY), "KanonOrgRegistry", ADDRESS, "leaveOrg")


@pytest.fixture
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(chain_module, "_READ_RETRY_DELAY", 0)


async def test_f41_a_receipt_poll_failing_with_32603_once_is_retried(fast: None) -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    node = WriteNode(receipt_errors=1)
    serve(chain, node)
    tx = await write(chain)
    assert tx.block_number == 42 and len(node.sent) == 1


@pytest.mark.parametrize("errors", [{"receipt_errors": 10**6}, {"block_errors": 10**6}], ids=["receipt", "get_block"])
async def test_f41_rpc_errors_after_the_send_are_kanon_errors(fast: None, errors: dict[str, int]) -> None:
    chain = make_chain(("http://127.0.0.1:1",), tx_timeout_seconds=1)
    node = WriteNode(**errors)
    serve(chain, node)
    with pytest.raises(KanonInternalError):
        await write(chain)
    assert len(node.sent) == 1


@pytest.fixture
async def hung_node() -> AsyncIterator[tuple[str, list[int]]]:
    hits = [0]

    async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hits[0] += 1
        await asyncio.sleep(3600)

    server = await asyncio.start_server(hang, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", hits
    server.close()


async def test_a_hung_primary_costs_one_request_timeout_before_failover(hung_node: tuple[str, list[int]]) -> None:
    url, hits = hung_node
    chain = make_chain((url, "http://127.0.0.1:2"), rpc_timeout_seconds=1)
    serve(chain, None, status_two)
    start = time.monotonic()
    assert await read_status(chain) == 2
    assert time.monotonic() - start < 2.5 and hits[0] == 1


async def test_concurrent_callers_do_not_each_probe_a_hung_unchecked_primary(hung_node: tuple[str, list[int]]) -> None:
    url, hits = hung_node
    chain = make_chain((url, "http://127.0.0.1:2"), rpc_timeout_seconds=1)
    chain._endpoints[0].checked = False
    serve(chain, None, status_two)
    start = time.monotonic()
    assert await asyncio.gather(*(read_status(chain) for _ in range(4))) == [2] * 4
    assert time.monotonic() - start < 2.5 and hits[0] == 1


async def test_a_receipt_poll_that_times_out_fails_over(fast: None) -> None:
    chain = make_chain(("http://127.0.0.1:1", "http://127.0.0.1:2"))
    node = WriteNode()

    def primary(method: str, params: Any) -> Any:
        if method == "eth_getTransactionReceipt":
            raise asyncio.TimeoutError()
        return node(method, params)

    seen = serve(chain, primary, node)
    tx = await write(chain)
    assert tx.block_number == 42 and len(node.sent) == 1
    assert "eth_getTransactionReceipt" in seen[1]


def test_providers_do_not_retry_on_their_own() -> None:
    chain = make_chain(("http://127.0.0.1:1",), rpc_timeout_seconds=7)
    provider = chain._endpoints[0].w3.provider
    assert provider.exception_retry_configuration is None
    assert provider._request_kwargs["timeout"].total == 7


class SameBlockRevertNode(WriteNode):
    """The tx is mined with status 0 in block 42 because an earlier tx in that block inserted the same leaf."""

    def __init__(self) -> None:
        super().__init__()
        self.replayed_at: list[str] = []

    def __call__(self, method: str, params: Any) -> Any:
        if method == "eth_getTransactionReceipt":
            r = receipt(self.sent[-1])
            r["status"] = "0x0"
            return ok(r)
        if method == "eth_call":
            self.replayed_at.append(params[1])
            if params[1] != hex(42):
                return ok("0x")
            selector = keccak(text="DuplicateLeaf(uint256,uint32)")[:4]
            data = "0x" + (selector + abi_encode(["uint256", "uint32"], [5, 7])).hex()
            return {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": data}}
        return super().__call__(method, params)


async def test_a_same_block_revert_is_decoded_at_the_receipt_block() -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    node = SameBlockRevertNode()
    serve(chain, node)
    with pytest.raises(KanonContractError) as caught:
        await chain.write(
            Account.from_key(KEY), "KanonRevocationRegistry", ADDRESS, "insertLeaves", b"\x01" * 16, b"\x02" * 16, [5]
        )
    assert node.replayed_at == [hex(42)]
    assert caught.value.error_name == "DuplicateLeaf" and caught.value.revert is not None
    assert caught.value.revert.args == (5, 7)


WRITE_TOKEN = "w" * 40


@pytest.fixture
async def write_gateway() -> AsyncIterator[tuple[str, list[tuple[str, Optional[str]]]]]:
    """A write host like the genesis Caddy block: 403 unless the bearer token is sent."""
    calls: list[tuple[str, Optional[str]]] = []
    node = WriteNode()

    async def handler(request: web.Request) -> web.Response:
        body = await request.json()
        auth = request.headers.get("Authorization")
        calls.append((body["method"], auth))
        if auth != f"Bearer {WRITE_TOKEN}":
            return web.Response(status=403, text="forbidden")
        if body["method"] == "eth_chainId":
            answer: Any = ok(hex(CHAIN_ID))
        else:
            answer = node(body["method"], body["params"])
        return web.json_response({**answer, "id": body["id"]})

    app = web.Application()
    app.router.add_post("/", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    yield f"http://127.0.0.1:{port}/", calls
    await runner.cleanup()


async def test_writes_go_to_the_write_rpc_with_the_bearer_token_and_reads_do_not(
    write_gateway: tuple[str, list[tuple[str, Optional[str]]]],
) -> None:
    url, calls = write_gateway
    chain = make_chain(("http://127.0.0.1:1",), rpc_write_urls=(url,), rpc_write_token=WRITE_TOKEN)
    chain._write_endpoints[0].checked = False
    reads = serve(chain, status_two)
    assert await read_status(chain) == 2
    assert reads[0].count("eth_call") == 1 and calls == []
    tx = await write(chain)
    assert tx.block_number == 42
    methods = [m for m, _ in calls]
    assert {"eth_estimateGas", "eth_sendRawTransaction", "eth_getTransactionReceipt"} <= set(methods)
    assert all(auth == f"Bearer {WRITE_TOKEN}" for _, auth in calls)
    assert reads[0].count("eth_call") == 1 and "eth_sendRawTransaction" not in reads[0]


async def test_the_write_rpc_refuses_a_request_without_the_token(
    write_gateway: tuple[str, list[tuple[str, Optional[str]]]],
) -> None:
    url, calls = write_gateway
    chain = make_chain(("http://127.0.0.1:1",), rpc_write_urls=(url,))
    reads = serve(chain, status_two)
    with pytest.raises(KanonInternalError):
        await write(chain)
    assert calls and all(auth is None for _, auth in calls)
    assert "eth_estimateGas" not in reads[0]


async def test_a_failed_write_rpc_never_falls_back_to_the_read_rpc() -> None:
    chain = make_chain(("http://127.0.0.1:1",), rpc_write_urls=("http://127.0.0.1:2",))
    node = WriteNode()
    reads = serve(chain, node)
    chain._write_endpoints[0].w3.provider.make_request = lambda m, p: down(m, p)  # type: ignore[method-assign,assignment,misc]
    with pytest.raises(KanonInternalError):
        await write(chain)
    assert "eth_estimateGas" not in reads[0] and node.sent == []


async def test_without_write_urls_the_token_goes_to_rpc_urls(
    write_gateway: tuple[str, list[tuple[str, Optional[str]]]],
) -> None:
    url, calls = write_gateway
    chain = make_chain((url,), rpc_write_token=WRITE_TOKEN)
    chain._endpoints[0].checked = False
    assert chain._write_endpoints is chain._endpoints
    tx = await write(chain)
    assert tx.block_number == 42 and all(auth == f"Bearer {WRITE_TOKEN}" for _, auth in calls)


async def test_a_lost_receipt_is_reported_with_the_tx_hash(fast: None) -> None:
    chain = make_chain(("http://127.0.0.1:1",), tx_timeout_seconds=1)
    node = WriteNode(receipt_errors=10**6)
    serve(chain, node)
    with pytest.raises(KanonTxUnconfirmed) as caught:
        await write(chain)
    assert caught.value.tx_hash == node.sent[0]
    node.receipt_errors = 0
    tx = await chain.confirmed(caught.value.tx_hash)
    assert tx is not None and tx.tx_hash == node.sent[0] and tx.block_number == 42


async def test_a_refused_estimate_is_not_unconfirmed() -> None:
    chain = make_chain(("http://127.0.0.1:1",))

    def refuse(method: str, params: Any) -> Any:
        if method == "eth_estimateGas":
            return {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": "0x"}}
        return WriteNode()(method, params)

    serve(chain, refuse)
    with pytest.raises(KanonContractError):
        await write(chain)
