from __future__ import annotations

import asyncio
from typing import Any

import pytest
from eth_abi.abi import encode as abi_encode
from eth_utils.crypto import keccak

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.errors import KanonContractError, KanonInternalError, decode_revert
from tests.v2.unit.test_chain_failover import fast, ok  # noqa: F401
from tests.v2.unit.test_pre_rotation import ORG, RegistryNode, client_on, did_node, selector, signer

DID = f"did:kanon:wyedu:org:{ORG}"
VERSION = (["uint64", "uint64"], [3, 42])
LINKS = ["did:web:a.example", "https://a.example"]
GETTER = selector("alsoKnownAsOf(bytes16)")


class GetterNode:
    """Answers the alsoKnownAsOf call with `reply` as is, and everything else like a healthy node."""

    def __init__(self, reply: Any) -> None:
        self.reply = reply
        self.node = did_node(VERSION)
        self.blocks: list[Any] = []

    def __call__(self, method: str, params: Any) -> Any:
        if method == "eth_call":
            self.blocks.append(params[1])
            if params[0]["data"].startswith(GETTER):
                if isinstance(self.reply, Exception):
                    raise self.reply
                return self.reply
        return self.node(method, params)


def error(code: int, message: str, **data: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message, **data}}


def client(node: Any) -> KanonClient:
    return client_on(node)


async def test_resolve_shows_the_list_and_leaves_it_out_when_empty() -> None:
    resolved = await client(did_node(VERSION, (["string[]"], [LINKS]))).resolve_did(DID)
    assert resolved.value["alsoKnownAs"] == LINKS
    assert "alsoKnownAs" not in (await client(did_node(VERSION)).resolve_did(DID)).value


async def test_every_read_of_a_resolve_is_at_one_block() -> None:
    node = GetterNode(ok("0x" + abi_encode(["string[]"], [LINKS]).hex()))
    await client(node).resolve_did(DID)
    assert node.blocks == [hex(42)] * 6


@pytest.mark.parametrize("message", ["Execution reverted", "execution reverted"], ids=["besu", "anvil"])
async def test_a_registry_without_the_getter_still_resolves(message: str) -> None:
    resolved = await client(GetterNode(error(3, message, data="0x"))).resolve_did(DID)
    assert resolved.value["id"] == DID and "alsoKnownAs" not in resolved.value


@pytest.mark.parametrize(
    "reply",
    [
        error(3, "execution reverted"),
        error(3, "execution reverted", data="0x" + (keccak(text="DidNotFound(bytes16)")[:4] + bytes(32)).hex()),
        error(-32000, "Transaction processing could not be completed due to an exception (Out of gas)"),
        error(-32603, "Internal error"),
        error(-32601, "Method not found"),
        ok("0x"),
        ok("0x1234"),
        asyncio.TimeoutError(),
    ],
    ids=["revert-no-data", "revert-with-data", "out-of-gas", "internal", "method", "empty-result", "undecodable", "timeout"],
)
@pytest.mark.usefixtures("fast")
async def test_any_other_getter_failure_fails_the_resolve(reply: Any) -> None:
    with pytest.raises(KanonInternalError):
        await client(GetterNode(reply)).resolve_did(DID)


async def test_set_also_known_as_sends_the_full_list() -> None:
    node = RegistryNode()
    tx = await client_on(node).set_also_known_as(signer(), LINKS)
    assert node.sent == [tx.tx_hash]
    assert node.estimates[0]["data"].startswith("0xff585ca2")
    assert node.estimates[0]["data"].endswith(abi_encode(["bytes16", "string[]"], [bytes(16), LINKS]).hex()[64:])


async def test_a_duplicate_is_refused_by_the_contract_unsent() -> None:
    revert = bytes.fromhex("8f303266") + abi_encode(["string"], [LINKS[0]])
    assert decode_revert(revert) is not None
    node = RegistryNode(revert=revert)
    with pytest.raises(KanonContractError) as caught:
        await client_on(node).set_also_known_as(signer(), [LINKS[0], LINKS[0]])
    assert caught.value.error_name == "DuplicateAlsoKnownAs" and node.sent == []
