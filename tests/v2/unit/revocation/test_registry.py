from __future__ import annotations

from typing import Any, Optional

import pytest
from acapy_agent.anoncreds.base import AnonCredsRegistrationError, AnonCredsResolutionError
from acapy_agent.anoncreds.models.credential_definition import CredDef
from acapy_agent.anoncreds.models.schema import AnonCredsSchema, GetSchemaResult
from anoncreds import CredentialDefinition, Schema
from eth_account import Account

from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.client import KanonSigner
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import TxResult
from did_kanon.v2_0.errors import KanonTxUnconfirmed, KanonWriteRejected
from did_kanon.v2_0.identifiers import build_object_id
from did_kanon.v2_0.service import KanonService

ORG = "17c4485e-033f-42db-8a1d-2c8934f1b07d"
DID = f"did:kanon:wyedu:org:{ORG}"
SCHEMA_ID = build_object_id(DID, "SCHEMA", "5bd8fe35-05e3-4b8d-aa34-2d3d7b3a3a1e")
SETTINGS: dict[str, Any] = {
    "chain_id": 31337,
    "rpc_urls": ["http://127.0.0.1:1"],
    "resolver_registry": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "vdr": "wyedu",
    "org_id": ORG,
    "operator_key": "0x" + "44" * 32,
}
TX = TxResult("0x" + "00" * 32, 1, 2)


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> tuple[KanonService, Recorder]:
    svc = KanonService(KanonV2Config.from_settings(SETTINGS))
    rec = Recorder()

    async def signer(profile: Any) -> KanonSigner:
        return KanonSigner(Account.from_key(SETTINGS["operator_key"]), "wyedu", ORG)

    async def write(account: Any, contract: str, address: str, fn: str, *args: Any) -> TxResult:
        rec.calls.append((contract, fn, *args))
        return TX

    async def vdr_for_write() -> Any:
        class C:
            cred_def_registry = "0x" + "11" * 20
            revocation_registry = "0x" + "22" * 20

        return C()

    monkeypatch.setattr(svc, "signer", signer)
    monkeypatch.setattr(svc.chain, "write", write)
    monkeypatch.setattr(svc.client, "_vdr_for_write", vdr_for_write)
    return svc, rec


def cred_def(support_revocation: bool) -> tuple[GetSchemaResult, CredDef]:
    schema = Schema.create("degree", "1.0", DID, ["name", "gpa"])
    native, _private, _proof = CredentialDefinition.create(
        SCHEMA_ID, schema, DID, "default", "CL", support_revocation=support_revocation
    )
    result = GetSchemaResult(
        schema=AnonCredsSchema(issuer_id=DID, attr_names=["name", "gpa"], name="degree", version="1.0"),
        schema_id=SCHEMA_ID,
        resolution_metadata={},
        schema_metadata={},
    )
    return result, CredDef.from_native(native)


def schema_attrs(svc: KanonService, monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    async def get_schema(schema_id: str) -> Any:
        class R:
            value = {"attrNames": [f"a{i}" for i in range(count)]}

        return R()

    monkeypatch.setattr(svc.client, "get_schema", get_schema)


async def test_support_revocation_is_refused_and_names_kanon_revocable(service: Any) -> None:
    svc, rec = service
    schema, cd = cred_def(True)
    with pytest.raises(AnonCredsRegistrationError, match="kanon_revocable"):
        await KanonAnonCredsRegistry(svc).register_credential_definition(None, schema, cd)  # type: ignore[arg-type]
    schema, cd = cred_def(False)
    with pytest.raises(AnonCredsRegistrationError, match="kanon_revocable"):
        await KanonAnonCredsRegistry(svc).register_credential_definition(
            None, schema, cd, {"support_revocation": True}  # type: ignore[arg-type]
        )
    assert rec.calls == []


async def test_non_revocable_passes_zero_rev_reg_id(service: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, rec = service
    schema, cd = cred_def(False)
    result = await KanonAnonCredsRegistry(svc).register_credential_definition(None, schema, cd)  # type: ignore[arg-type]
    (call,) = rec.calls
    assert call[:2] == ("KanonCredDefRegistry", "registerCredDef") and call[-1] == b"\x00" * 16
    assert result.credential_definition_metadata == {}


async def test_kanon_revocable_passes_a_new_rev_reg_id(service: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, rec = service
    schema_attrs(svc, monkeypatch, 16)
    schema, cd = cred_def(False)
    result = await KanonAnonCredsRegistry(svc).register_credential_definition(
        None, schema, cd, {"kanon_revocable": True}  # type: ignore[arg-type]
    )
    (call,) = rec.calls
    rev_reg_id = call[-1]
    assert isinstance(rev_reg_id, bytes) and len(rev_reg_id) == 16 and rev_reg_id != b"\x00" * 16
    assert rev_reg_id[6] >> 4 == 4
    revocation_id = result.credential_definition_metadata["kanon"]["revRegId"]
    assert revocation_id.startswith(f"{DID}/anoncreds/v0/REV_REG_DEF/")
    assert revocation_id.endswith(rev_reg_id.hex()[-12:])


async def test_kanon_revocable_refuses_more_than_16_attributes(service: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, rec = service
    schema_attrs(svc, monkeypatch, 17)
    schema, cd = cred_def(False)
    with pytest.raises(AnonCredsRegistrationError, match="at most 16"):
        await KanonAnonCredsRegistry(svc).register_credential_definition(
            None, schema, cd, {"kanon_revocable": True}  # type: ignore[arg-type]
        )
    assert rec.calls == []


async def test_client_refuses_value_with_revocation_key(service: Any) -> None:
    svc, rec = service
    signer = await svc.signer(None)
    with pytest.raises(KanonWriteRejected, match="revocation key"):
        await svc.client.register_cred_def(signer, SCHEMA_ID, "t", {"primary": {}, "revocation": {}})
    assert rec.calls == []


async def test_cl_accum_methods_are_not_supported(service: Any) -> None:
    svc, _rec = service
    registry = KanonAnonCredsRegistry(svc)
    for call in (
        registry.get_revocation_registry_definition(None, "x"),  # type: ignore[arg-type]
        registry.get_revocation_list(None, "x", 0, 1),  # type: ignore[arg-type]
    ):
        with pytest.raises(AnonCredsResolutionError, match="KANON_NONREV_V2"):
            await call
    for call in (
        registry.register_revocation_registry_definition(None, None),  # type: ignore[arg-type]
        registry.register_revocation_list(None, None, None),  # type: ignore[arg-type]
        registry.update_revocation_list(None, None, None, None, []),  # type: ignore[arg-type]
    ):
        with pytest.raises(AnonCredsRegistrationError, match="KANON_NONREV_V2"):
            await call


@pytest.mark.parametrize("mined", [True, False])
async def test_a_cred_def_whose_receipt_was_lost_is_confirmed_before_failing(
    service: Any, monkeypatch: pytest.MonkeyPatch, mined: bool
) -> None:
    svc, rec = service
    checked: list[str] = []

    async def lost(account: Any, contract: str, address: str, fn: str, *args: Any) -> TxResult:
        rec.calls.append((contract, fn, *args))
        raise KanonTxUnconfirmed("not mined in time", "0x" + "ee" * 32)

    async def confirmed(tx_hash: str) -> Optional[TxResult]:
        checked.append(tx_hash)
        return TX if mined else None

    monkeypatch.setattr(svc.chain, "write", lost)
    monkeypatch.setattr(svc.chain, "confirmed", confirmed)
    signer = await svc.signer(None)
    if mined:
        cred_def_id, _rev, tx = await svc.client.register_cred_def(signer, SCHEMA_ID, "t", {"primary": {}})
        assert tx is TX and cred_def_id.startswith(f"{DID}/anoncreds/v0/CLAIM_DEF/")
    else:
        with pytest.raises(KanonTxUnconfirmed, match="check it before retrying") as caught:
            await svc.client.register_cred_def(signer, SCHEMA_ID, "t", {"primary": {}})
        assert caught.value.tx_hash == "0x" + "ee" * 32 and "/anoncreds/v0/CLAIM_DEF/" in caught.value.message
    assert len(rec.calls) == 1 and checked == ["0x" + "ee" * 32]
