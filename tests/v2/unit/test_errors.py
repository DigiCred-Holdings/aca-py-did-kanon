from __future__ import annotations

from eth_abi import encode
from eth_utils import keccak

from did_kanon.v2_0.contracts.abis import load_abi
from did_kanon.v2_0.errors import (
    KanonContractError,
    KanonInternalError,
    KanonInvalidId,
    KanonNotFound,
    KanonWriteRejected,
    decode_revert,
    http_status_for,
)

ORG = bytes.fromhex("17c4485e033f42db8a1d2c8934f1b07d")
ADDR = "0x" + "ab" * 20


def test_decodes_custom_error() -> None:
    data = keccak(text="NotOrgMember(bytes16,address)")[:4] + encode(["bytes16", "address"], [ORG, ADDR])
    revert = decode_revert("0x" + data.hex())
    assert revert is not None
    assert revert.name == "NotOrgMember"
    assert revert.args[0] == ORG
    assert revert.args[1].lower() == ADDR


def test_decodes_governance_org_not_closable() -> None:
    data = keccak(text="GovernanceOrgNotClosable(bytes16)")[:4] + encode(["bytes16"], [ORG])
    revert = decode_revert(data)
    assert revert is not None and revert.name == "GovernanceOrgNotClosable" and revert.args == (ORG,)
    for contract in ("KanonOrgRegistry", "KanonDidRegistry"):
        assert any(e.get("name") == "GovernanceOrgNotClosable" for e in load_abi(contract))


def test_decodes_enum_args() -> None:
    data = keccak(text="InvalidTransition(uint8,uint8)")[:4] + encode(["uint8", "uint8"], [4, 2])
    revert = decode_revert(data)
    assert revert is not None and revert.name == "InvalidTransition" and revert.args == (4, 2)


def test_decodes_error_string_and_panic() -> None:
    err = decode_revert(bytes.fromhex("08c379a0") + encode(["string"], ["boom"]))
    assert err is not None and err.name == "Error" and err.args == ("boom",)
    panic = decode_revert(bytes.fromhex("4e487b71") + encode(["uint256"], [0x11]))
    assert panic is not None and panic.name == "Panic" and panic.args == (0x11,)


def test_unknown_and_empty() -> None:
    assert decode_revert(None) is None
    assert decode_revert("0x") is None
    unknown = decode_revert("0xdeadbeef")
    assert unknown is not None and unknown.name == "UnknownError"


def test_http_mapping() -> None:
    def contract(name: str) -> KanonContractError:
        data = keccak(text=f"{name}(bytes16)")[:4] + encode(["bytes16"], [ORG])
        return KanonContractError(decode_revert(data))

    assert http_status_for(contract("OrgNotApproved")) == 409
    assert http_status_for(contract("DidNotFound")) == 404
    assert http_status_for(KanonContractError(None)) == 400
    assert http_status_for(KanonInvalidId("x")) == 400
    assert http_status_for(KanonNotFound("x")) == 404
    assert http_status_for(KanonWriteRejected("x")) == 400
    assert http_status_for(KanonInternalError("x")) == 502


def test_codes() -> None:
    assert KanonInvalidId("x").code == "invalidDid"
    assert KanonInvalidId("x", code="invalidObjectId").code == "invalidObjectId"
    assert KanonNotFound("x").code == "notFound"
    assert KanonInternalError("x").code == "internalError"
