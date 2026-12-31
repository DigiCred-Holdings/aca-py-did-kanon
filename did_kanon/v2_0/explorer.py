from __future__ import annotations

import asyncio
from typing import Any, Optional

from aiohttp import ClientSession
from eth_abi.codec import ABICodec
from eth_abi.decoding import StringDecoder
from eth_abi.registry import registry
from eth_utils.abi import event_abi_to_log_topic
from web3 import Web3

from did_kanon.v2_0.client import KanonClient
from did_kanon.v2_0.config import redact_url
from did_kanon.v2_0.contracts.abis import load_abi
from did_kanon.v2_0.converters import schema_kind_name, status_name
from did_kanon.v2_0.errors import KanonError, KanonInternalError
from did_kanon.v2_0.identifiers import build_object_id, build_org_did, bytes16_to_uuid, uuid_to_bytes16

# Blockscout's limit for one answer. An answer this long can miss rows anywhere in its block range, not only at the end.
MAX_ROWS = 1000
# 5 minutes of 2 second blocks.
MAX_LAG_BLOCKS = 150
TIMEOUT_SECONDS = 30

# A name on chain can be any bytes. The strict decoder would fail the whole list on one that is not UTF-8.
_DECODERS = registry.copy()
_DECODERS.unregister_decoder("string")
_DECODERS.register_decoder("string", StringDecoder(handle_string_errors="replace"))


async def list_schemas(client: KanonClient, url: str, org_uuid: Optional[str]) -> list[dict[str, Any]]:
    """The APPROVED schemas of APPROVED orgs in the agent's VDR, from the block explorer. All of them, or it raises."""
    contracts = await client.chain.vdr(client.config.vdr)
    head = await client.head()
    try:
        async with asyncio.timeout(TIMEOUT_SECONDS), ClientSession() as http:
            indexed = int(await _get(http, url, module="block", action="eth_block_number"), 16)
            if head.number - indexed > MAX_LAG_BLOCKS:
                raise KanonInternalError(f"the explorer is at block {indexed}, the chain at {head.number}")
            orgs, schemas = await asyncio.gather(
                _events(http, url, "KanonOrgRegistry", contracts.org_registry, indexed),
                _events(http, url, "KanonSchemaRegistry", contracts.schema_registry, indexed),
            )
        return _approved(contracts.name, orgs, schemas, uuid_to_bytes16(org_uuid) if org_uuid else None)
    except KanonError:
        raise
    except Exception as err:
        # The tenant sees this message, and the text of an aiohttp error has the full URL.
        raise KanonInternalError(f"explorer {redact_url(url)} failed: {type(err).__name__}") from err


def _approved(
    vdr: str, org_events: list[dict[str, Any]], schema_events: list[dict[str, Any]], tenant_org: Optional[bytes]
) -> list[dict[str, Any]]:
    org_names: dict[bytes, str] = {}
    org_status: dict[bytes, str] = {}
    for e in org_events:
        event, args = e["event"], e["args"]
        if event == "OrgRegistered":
            org_names[args["orgId"]], org_status[args["orgId"]] = args["name"], status_name(args["status"])
        elif event == "OrgStatusChanged":
            org_status[args["orgId"]] = status_name(args["to"])
    # The chain refuses a cred def if the tenant's org or the schema's owner is not APPROVED.
    if tenant_org and org_status.get(tenant_org) != "APPROVED":
        tenant_org = None
    schemas: dict[tuple[bytes, bytes], dict[str, Any]] = {}
    for e in schema_events:
        event, args = e["event"], e["args"]
        if event == "SchemaRegistered":
            owner, kind = args["ownerOrgId"], schema_kind_name(args["kind"])
            owner_uuid, schema_uuid = bytes16_to_uuid(owner), bytes16_to_uuid(args["schemaId"])
            schemas[owner, args["schemaId"]] = {
                "schema_id": build_object_id(build_org_did(vdr, owner_uuid), "SCHEMA", schema_uuid),
                "name": args["name"],
                "version": args["version"],
                "kind": kind,
                "owner": {"org_id": owner_uuid, "name": org_names[owner]},
                "allowed": kind == "ORG_OWNED" and owner == tenant_org,
                "status": "APPROVED",
            }
        elif event == "SchemaStatusChanged":
            schemas[args["ownerOrgId"], args["schemaId"]]["status"] = status_name(args["to"])
        elif event == "GrantChanged":
            schema = schemas[args["ownerOrgId"], args["schemaId"]]
            if args["granteeOrgId"] == tenant_org:
                schema["allowed"] = status_name(args["to"]) == "APPROVED"
    approved = [
        s for (owner, _), s in schemas.items() if s.pop("status") == "APPROVED" and org_status[owner] == "APPROVED"
    ]
    return sorted(approved, key=lambda s: (s["kind"] != "GOVERNED", s["name"].casefold(), s["version"]))


async def _events(http: ClientSession, url: str, contract: str, address: str, last: int) -> list[dict[str, Any]]:
    """Every event of a registry up to block `last`, in chain order."""
    rows = await _logs(http, url, address, 0, last)
    w3 = Web3()
    w3.codec = ABICodec(_DECODERS)
    c = w3.eth.contract(abi=load_abi(contract))
    event_abis = [e for e in load_abi(contract) if e["type"] == "event"]
    known = {event_abi_to_log_topic(e): c.events[e["name"]]() for e in event_abis}  # type: ignore[arg-type]
    events: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda r: (int(r["blockNumber"], 16), int(r["logIndex"], 16))):
        topics = [bytes.fromhex(t[2:]) for t in row["topics"] if t]
        if topics[0] in known:
            # decode_events would drop a row it cannot decode, and a dropped revocation leaves the grant approved.
            events.append(known[topics[0]].process_log({**row, "topics": topics, "blockHash": None}))
    # A registry's proxy emits Upgraded when it is deployed. The explorer of another chain does not have that log, and
    # one that is still indexing old blocks gets to it last.
    if not events or events[0]["event"] != "Upgraded":
        raise KanonInternalError(f"the explorer does not have every block of {contract} {address}")
    return events


async def _logs(http: ClientSession, url: str, address: str, first: int, last: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = await _get(
        http, url, module="logs", action="getLogs", fromBlock=first, toBlock=last, address=address
    )
    if len(rows) < MAX_ROWS:
        return rows
    if first == last:
        raise KanonInternalError(f"block {first} has more logs of {address} than the explorer can list")
    # Both parts are read again, so any split is right. At the middle row it takes fewer calls than at the middle block.
    middle = min(int(rows[MAX_ROWS // 2]["blockNumber"], 16), last - 1)
    return await _logs(http, url, address, first, middle) + await _logs(http, url, address, middle + 1, last)


async def _get(http: ClientSession, url: str, **params: Any) -> Any:
    async with http.get(f"{url.rstrip('/')}/api", params=params) as resp:
        resp.raise_for_status()
        answer = await resp.json()
    # Blockscout refuses a call with a 200 and a null result.
    if answer["result"] is None:
        raise KanonInternalError(f"the explorer refused {params['action']}: {answer['message']}")
    return answer["result"]
