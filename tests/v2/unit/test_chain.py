from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import KanonChain
from did_kanon.v2_0.errors import KanonInternalError

QBFT_EXTRA_DATA = (
    "0xf87ea00000000000000000000000000000000000000000626573752032352e31322e30d594f0b8e8a3d702957128706c1a3dfd7eda1d"
    "aa5fd4c080f843b841ad3ecfaafcfc935e1849725428427b8d0948912e83f1b6a49d991dfd1e3b56035e0dd86a76feaa1c759f21f656b6af"
    "c6856e16d55bb5afbf06e65909979010f200"
)


def _block() -> dict[str, Any]:
    return {
        "number": "0x2a",
        "hash": "0x" + "11" * 32,
        "parentHash": "0x" + "22" * 32,
        "timestamp": "0x6566f000",
        "extraData": QBFT_EXTRA_DATA,
        "miner": "0x" + "00" * 20,
        "gasLimit": "0x1fffffffffffff",
        "gasUsed": "0x0",
        "transactions": [],
    }


async def test_head_reads_a_besu_qbft_block() -> None:
    chain = KanonChain(
        KanonV2Config(chain_id=55056, rpc_urls=("http://127.0.0.1:1",), resolver_registry="0x" + "ab" * 20, vdr="wyedu")
    )
    endpoint = chain._endpoints[0]
    endpoint.checked = True
    endpoint.w3.provider.make_request = AsyncMock(return_value={"jsonrpc": "2.0", "id": 1, "result": _block()})  # type: ignore[method-assign]
    head = await chain.head()
    assert (head.number, head.timestamp) == (42, 0x6566F000)


def _chain() -> KanonChain:
    chain = KanonChain(
        KanonV2Config(chain_id=55056, rpc_urls=("http://127.0.0.1:1",), resolver_registry="0x" + "ab" * 20, vdr="wyedu")
    )
    chain._endpoints[0].checked = True
    return chain


_INTERNAL = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "Internal error"}}
_CHAIN_ID = {"jsonrpc": "2.0", "id": 1, "result": hex(55056)}
_OK = {"jsonrpc": "2.0", "id": 1, "result": "0x" + "00" * 31 + "02"}


async def test_read_retries_once_on_internal_rpc_error(monkeypatch: Any) -> None:
    monkeypatch.setattr("did_kanon.v2_0.contracts.chain._READ_RETRY_DELAY", 0)
    chain = _chain()
    calls: list[str] = []

    async def request(method: str, params: Any) -> dict[str, Any]:
        calls.append(method)
        if method == "eth_chainId":
            return _CHAIN_ID
        return _INTERNAL if calls.count("eth_call") == 1 else _OK

    chain._endpoints[0].w3.provider.make_request = request  # type: ignore[method-assign,assignment]
    assert await chain.read("KanonOrgRegistry", "0x" + "cd" * 20, "statusOf", b"\x00" * 16) == 2
    assert calls.count("eth_call") == 2


async def test_read_gives_up_after_one_retry(monkeypatch: Any) -> None:
    monkeypatch.setattr("did_kanon.v2_0.contracts.chain._READ_RETRY_DELAY", 0)
    chain = _chain()
    calls: list[str] = []

    async def request(method: str, params: Any) -> dict[str, Any]:
        calls.append(method)
        if method == "eth_chainId":
            return _CHAIN_ID
        return _INTERNAL

    chain._endpoints[0].w3.provider.make_request = request  # type: ignore[method-assign,assignment]
    with pytest.raises(KanonInternalError):
        await chain.read("KanonOrgRegistry", "0x" + "cd" * 20, "statusOf", b"\x00" * 16)
    assert calls.count("eth_call") == 2
