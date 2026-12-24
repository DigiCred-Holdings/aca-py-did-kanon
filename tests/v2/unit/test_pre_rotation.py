from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

import pytest
from eth_abi.abi import encode as abi_encode
from eth_account import Account
from eth_utils import event_abi_to_log_topic, function_abi_to_4byte_selector
from eth_utils.crypto import keccak

from did_kanon.v2_0.client import KanonClient, KanonSigner, next_admin_digest
from did_kanon.v2_0.contracts.abis import load_abi
from did_kanon.v2_0.contracts.chain import KanonChain, VdrContracts
from did_kanon.v2_0.errors import KanonContractError, KanonInternalError, KanonWriteRejected, http_status_for
from did_kanon.v2_0.identifiers import bytes16_to_uuid, fragment_to_bytes32, uuid_to_bytes16
from tests.v2.unit.test_chain_failover import KEY, WriteNode, make_chain, ok, serve

VECTOR = json.loads((Path(__file__).parents[1] / "data" / "pre-rotation-v2.json").read_text())
DIGEST = bytes.fromhex(VECTOR["digest"][2:])
ORG = "17c4485e-033f-42db-8a1d-2c8934f1b07d"
GOVERNANCE_ORG = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
ADDRESS = Account.from_key(KEY).address
ORG_REGISTRY = "0x" + "0e" * 20
CONTRACTS = VdrContracts("wyedu", "0x" + "0a" * 20, ORG_REGISTRY, "0x" + "0d" * 20, "0x" + "05" * 20, "0x" + "0c" * 20, "0x" + "0f" * 20)
DOC = "((bytes32,uint8,bytes)[],bytes32[],bytes32[],bytes32[],bytes32[],bytes32[],(bytes32,string,string)[])"


def selector(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()


def reverted(data: bytes) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": "0x" + data.hex()}}


# bytes answer an eth_call with a revert carrying them
Answer = tuple[list[str], list[Any]] | bytes


class RegistryNode(WriteNode):
    """Answers eth_call by function signature, on top of the write flow of WriteNode."""

    def __init__(self, answers: Optional[dict[str, Answer]] = None, revert: Optional[bytes] = None) -> None:
        super().__init__()
        self.answers: dict[str, Answer] = {
            "isActive(string)": (["bool"], [True]),
            "governanceOrgId()": (["bytes16"], [uuid_to_bytes16(GOVERNANCE_ORG)]),
            "nextAdminDigestOf(bytes16)": (["bytes32"], [bytes(32)]),
            **(answers or {}),
        }
        self.revert = revert
        self.calls: list[str] = []
        self.estimates: list[dict[str, Any]] = []

    def __call__(self, method: str, params: Any) -> Any:
        if method == "eth_call":
            data = params[0]["data"]
            self.calls.append(data)
            answer = {selector(s): a for s, a in self.answers.items()}[data[:10]]
            if isinstance(answer, bytes):
                return reverted(answer)
            types, values = answer
            return ok("0x" + abi_encode(types, values).hex())
        if method == "eth_estimateGas":
            self.estimates.append(params[0])
            if self.revert is not None:
                return reverted(self.revert)
        return super().__call__(method, params)


def client_on(node: RegistryNode) -> KanonClient:
    chain: KanonChain = make_chain(("http://127.0.0.1:1",))
    chain._vdr_cache["wyedu"] = (time.monotonic() + 60, CONTRACTS)
    serve(chain, node)
    return KanonClient(chain)


def signer(org_uuid: str = ORG) -> KanonSigner:
    return KanonSigner(account=Account.from_key(KEY), vdr="wyedu", org_uuid=org_uuid)


def test_digest_matches_the_contracts_vector() -> None:
    digest = next_admin_digest(
        int(VECTOR["chainId"]),
        VECTOR["orgRegistry"],
        bytes16_to_uuid(VECTOR["orgId"]),
        VECTOR["nextAdmin"],
        bytes.fromhex(VECTOR["salt"][2:]),
    )
    assert digest == DIGEST


def test_digest_refuses_a_salt_abi_encode_would_pad() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        next_admin_digest(int(VECTOR["chainId"]), VECTOR["orgRegistry"], ORG, VECTOR["nextAdmin"], b"\x01" * 31)


def test_digest_checks_address_checksums_like_the_sdk() -> None:
    chain_id, org, salt = int(VECTOR["chainId"]), bytes16_to_uuid(VECTOR["orgId"]), bytes.fromhex(VECTOR["salt"][2:])
    assert next_admin_digest(chain_id, VECTOR["orgRegistry"].lower(), org, VECTOR["nextAdmin"].lower(), salt) == DIGEST
    with pytest.raises(ValueError, match="bad address checksum"):
        next_admin_digest(chain_id, VECTOR["orgRegistry"], org, VECTOR["nextAdmin"][:-1] + "B", salt)


def test_digest_takes_unprefixed_checksummed_addresses_like_the_sdk() -> None:
    chain_id, org, salt = int(VECTOR["chainId"]), bytes16_to_uuid(VECTOR["orgId"]), bytes.fromhex(VECTOR["salt"][2:])
    assert next_admin_digest(chain_id, VECTOR["orgRegistry"][2:], org, VECTOR["nextAdmin"][2:], salt) == DIGEST


@pytest.mark.parametrize("hex_", [VECTOR["nextAdmin"][2:].lower(), VECTOR["nextAdmin"][2:].upper()], ids=["lower", "upper"])
def test_digest_refuses_an_upper_case_0x_prefix_like_the_sdk(hex_: str) -> None:
    chain_id, org, salt = int(VECTOR["chainId"]), bytes16_to_uuid(VECTOR["orgId"]), bytes.fromhex(VECTOR["salt"][2:])
    with pytest.raises(ValueError, match="invalid address"):
        next_admin_digest(chain_id, VECTOR["orgRegistry"], org, "0X" + hex_, salt)


@pytest.mark.parametrize(
    "contract,name,expected",
    [
        ("KanonOrgRegistry", "commitNextAdmin", "0x173c73ef"),
        ("KanonOrgRegistry", "rotateAdmin", "0xac7857c5"),
        ("KanonOrgRegistry", "nextAdminDigestOf", "0x1bddb352"),
        ("KanonOrgRegistry", "NextAdminCommitted", "0x0e4afd9f9bac4e25a23c8da21d584a7989659b234f50efbda4061961d03776e6"),
        ("KanonOrgRegistry", "AdminRotated", "0xb7bdd44dc6bd585ceb171e9c36fdbecc38bdf5cf224ccedc134c1f3b546db3d8"),
        ("KanonOrgRegistry", "NextAdminCleared", "0x5b83435270e193238773bbad840d7ab10631b50ba55bf38ffe9722b89c669e02"),
        ("KanonDidRegistry", "versionOf", "0xc0b901aa"),
        ("KanonDidRegistry", "DidDocumentSet", "0xf2ca7248f171aa47393f58d37e099977ea67f72764a2e371fee5014086ba4f0c"),
    ],
)
def test_vendored_abis_match_the_pre_rotation_contracts(contract: str, name: str, expected: str) -> None:
    (entry,) = [e for e in load_abi(contract) if e.get("name") == name]
    hashed = event_abi_to_log_topic(entry) if entry["type"] == "event" else function_abi_to_4byte_selector(entry)  # type: ignore[arg-type]
    assert "0x" + hashed.hex() == expected


async def test_commit_next_admin_sends_the_digest_for_the_signers_org() -> None:
    node = RegistryNode()
    tx = await client_on(node).commit_next_admin(signer(), DIGEST)
    assert tx.block_number == 42 and len(node.sent) == 1
    (estimate,) = node.estimates
    assert estimate["to"].lower() == ORG_REGISTRY
    args = abi_encode(["bytes16", "bytes32"], [uuid_to_bytes16(ORG), DIGEST])
    assert estimate["data"] == selector("commitNextAdmin(bytes16,bytes32)") + args.hex()


@pytest.mark.parametrize(
    "org,digest,error,types,values,status",
    [
        (GOVERNANCE_ORG, DIGEST, "GovernanceOrgNoPreRotation", ["bytes16"], [uuid_to_bytes16(GOVERNANCE_ORG)], 403),
        (GOVERNANCE_ORG, DIGEST, "NotOrgAdmin", ["bytes16", "address"], [uuid_to_bytes16(GOVERNANCE_ORG), ADDRESS], 403),
        (ORG, bytes(32), "ZeroDigest", [], [], 400),
    ],
    ids=["governance-org", "governance-org-not-admin", "zero-digest"],
)
async def test_commit_next_admin_leaves_the_checks_to_the_chain_and_sends_nothing(
    org: str, digest: bytes, error: str, types: list[str], values: list[Any], status: int
) -> None:
    node = RegistryNode(revert=keccak(text=f"{error}({','.join(types)})")[:4] + abi_encode(types, values))
    with pytest.raises(KanonContractError) as caught:
        await client_on(node).commit_next_admin(signer(org), digest)
    assert caught.value.error_name == error and http_status_for(caught.value) == status
    assert selector("governanceOrgId()") not in node.calls
    assert len(node.estimates) == 1 and node.sent == []


@pytest.mark.parametrize("digest", [DIGEST[:31], DIGEST + b"\x01"], ids=["short", "long"])
async def test_commit_next_admin_refuses_a_digest_that_is_not_32_bytes_before_any_rpc(digest: bytes) -> None:
    chain = make_chain(("http://127.0.0.1:1",))
    seen = serve(chain, RegistryNode())
    with pytest.raises(KanonWriteRejected, match="32 bytes"):
        await KanonClient(chain).commit_next_admin(signer(), digest)
    assert seen == [[]]


async def test_next_admin_digest_of_is_none_until_a_digest_is_committed() -> None:
    node = RegistryNode()
    client = client_on(node)
    assert await client.next_admin_digest_of(ORG) is None
    node.answers["nextAdminDigestOf(bytes16)"] = (["bytes32"], [DIGEST])
    assert await client.next_admin_digest_of(ORG) == VECTOR["digest"]
    assert node.calls[-1] == selector("nextAdminDigestOf(bytes16)") + abi_encode(["bytes16"], [uuid_to_bytes16(ORG)]).hex()


async def test_handover_writes_are_refused_unsent_while_a_next_admin_is_committed() -> None:
    revert = keccak(text="PreRotationActive(bytes16)")[:4] + abi_encode(["bytes16"], [uuid_to_bytes16(ORG)])
    node = RegistryNode(revert=revert)
    client = client_on(node)
    with pytest.raises(KanonContractError) as transfer:
        await client.transfer_admin(signer(), "0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
    with pytest.raises(KanonContractError) as accept:
        await client.accept_admin(Account.from_key(KEY), ORG)
    for caught in (transfer, accept):
        assert caught.value.error_name == "PreRotationActive" and http_status_for(caught.value) == 409
    assert len(node.estimates) == 2 and node.sent == []


def did_node(version_of: Answer, also_known_as: Answer = (["string[]"], [[]])) -> RegistryNode:
    kid = fragment_to_bytes32("key-1")
    doc = ([(kid, 0, b"\x01" * 32)], [kid], [kid], [], [], [], [])
    return RegistryNode(
        {
            "exists(bytes16)": (["bool"], [True]),
            "getDid(bytes16)": ([f"({DOC},uint8,uint64,uint64)"], [(doc, 2, 1_700_000_000, 1_700_000_100)]),
            "stateOf(bytes16)": (["uint8", "uint8"], [2, 2]),
            "versionOf(bytes16)": version_of,
            "alsoKnownAsOf(bytes16)": also_known_as,
        }
    )


async def test_resolve_did_reports_the_document_version_as_version_id() -> None:
    resolved = await client_on(did_node((["uint64", "uint64"], [3, 42]))).resolve_did(f"did:kanon:wyedu:org:{ORG}")
    assert resolved.metadata["versionId"] == "3"
    assert resolved.metadata["kanon"]["didStatus"] == "APPROVED"
    assert resolved.value["verificationMethod"][0]["id"].endswith("#key-1")


async def test_resolve_did_leaves_version_id_out_when_the_chain_has_none() -> None:
    resolved = await client_on(did_node((["uint64", "uint64"], [0, 0]))).resolve_did(f"did:kanon:wyedu:org:{ORG}")
    assert "versionId" not in resolved.metadata
    assert resolved.metadata["kanon"]["didStatus"] == "APPROVED"


@pytest.mark.parametrize(
    "reason", [b"", bytes.fromhex("08c379a0") + abi_encode(["string"], ["boom"])], ids=["no-data", "error-string"]
)
async def test_resolve_did_fails_when_version_of_reverts(reason: bytes) -> None:
    with pytest.raises(KanonInternalError, match="versionOf"):
        await client_on(did_node(reason)).resolve_did(f"did:kanon:wyedu:org:{ORG}")
