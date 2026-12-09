from __future__ import annotations

import secrets

import pytest
from eth_account.signers.local import LocalAccount
from web3 import HTTPProvider, Web3

from did_kanon.v2_0.client import KanonSigner, next_admin_digest
from did_kanon.v2_0.contracts.abis import load_abi
from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.errors import KanonContractError
from did_kanon.v2_0.identifiers import uuid_to_bytes16
from tests.v2.integration.conftest import new_org
from tests.v2.integration.harness import SUSPENDED, Harness


def rotate_admin(h: Harness, cold: LocalAccount, org_uuid: str, salt: bytes, new_next_digest: bytes) -> None:
    """The operator's offline step with the cold key. The plugin never sends rotateAdmin."""
    w3 = Web3(HTTPProvider(h.rpc))
    registry = w3.eth.contract(address=h.deployment["vdrs"][h.vdr]["orgRegistry"], abi=load_abi("KanonOrgRegistry"))
    tx = registry.functions.rotateAdmin(uuid_to_bytes16(org_uuid), salt, new_next_digest).build_transaction(
        {"from": cold.address, "nonce": w3.eth.get_transaction_count(cold.address, "pending"), "chainId": h.chain_id}
    )
    receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(cold.sign_transaction(tx).raw_transaction))
    assert receipt["status"] == 1


async def test_a_committed_cold_key_takes_a_suspended_org_and_handovers_wait_for_it(harness: Harness) -> None:
    org = await new_org(harness, "Issuer Pre-Rotation")
    try:
        client = org.service.client
        signer = await org.service.signer(org.profile)
        registry = harness.deployment["vdrs"][harness.vdr]["orgRegistry"]
        cold, salt = harness.new_account(), secrets.token_bytes(32)
        digest = next_admin_digest(harness.chain_id, registry, org.uuid, cold.address, salt)
        offered = harness.new_account()
        await client.transfer_admin(signer, offered.address)

        assert await client.next_admin_digest_of(org.uuid) is None
        with pytest.raises(KanonContractError) as caught:
            await client.commit_next_admin(signer, bytes(32))
        assert caught.value.error_name == "ZeroDigest"
        await client.commit_next_admin(signer, digest)
        assert await client.next_admin_digest_of(org.uuid) == "0x" + digest.hex()
        with pytest.raises(KanonContractError) as caught:
            await client.commit_next_admin(signer, digest)
        assert caught.value.error_name == "NextAdminAlreadyCommitted"
        with pytest.raises(KanonContractError) as caught:
            await client.transfer_admin(signer, harness.new_account().address)
        assert caught.value.error_name == "PreRotationActive"
        with pytest.raises(KanonContractError) as caught:
            await client.accept_admin(offered, org.uuid)
        assert caught.value.error_name == "PreRotationActive"

        harness.set_org_status(org.uuid, SUSPENDED)
        next_digest = next_admin_digest(harness.chain_id, registry, org.uuid, harness.new_account().address, secrets.token_bytes(32))
        rotate_admin(harness, cold, org.uuid, salt, next_digest)
        assert (await client.get_org(org.uuid))["admin"] == cold.address
        assert await client.membership(org.uuid, org.admin.address) == {"member": False, "admin": False, "invited": False}
        assert await client.next_admin_digest_of(org.uuid) == "0x" + next_digest.hex()
    finally:
        await org.service.close()


async def test_the_chain_refuses_a_governance_org_commit(harness: Harness) -> None:
    account = harness.new_account()
    service = harness.service(harness.governance_org_uuid, account)
    try:
        signer = KanonSigner(account=account, vdr=harness.vdr, org_uuid=harness.governance_org_uuid)
        with pytest.raises(KanonContractError) as caught:
            await service.client.commit_next_admin(signer, b"\x01" * 32)
        # the governance org admin is the VDR timelock, so an agent key always fails NotOrgAdmin first
        assert caught.value.error_name == "NotOrgAdmin"
    finally:
        await service.close()


async def test_version_id_counts_the_document_writes(harness: Harness) -> None:
    org = await new_org(harness, "Issuer Versions")
    try:
        registrar = KanonOrgDidRegistrar(org.service)
        await registrar.register(org.profile)
        assert (await org.service.client.resolve_did(org.did)).metadata["versionId"] == "1"
        await registrar.update(org.profile, services=[])
        assert (await org.service.client.resolve_did(org.did)).metadata["versionId"] == "2"
    finally:
        await org.service.close()
