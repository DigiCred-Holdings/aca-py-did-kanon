from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

from acapy_agent.askar.profile_anon import AskarAnonCredsProfile
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.event_bus import EventBus
from acapy_agent.utils.testing import create_test_profile
from acapy_agent.wallet.did_method import DIDMethods
from acapy_agent.wallet.key_type import KeyTypes
from eth_account import Account
from eth_account.signers.local import LocalAccount
from web3 import HTTPProvider, Web3

from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.identifiers import build_org_did, bytes16_to_uuid, uuid_to_hex16
from did_kanon.v2_0.service import KanonService

GOV_SCRIPT = Path(__file__).parent / "hardhat" / "kanon_gov.ts"
ERC1967_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
HARDHAT_MNEMONIC = "test test test test test test test test test test test junk"

PENDING = 1
APPROVED = 2
SUSPENDED = 3
REVOKED = 4
ARCHIVED = 5

Account.enable_unaudited_hdwallet_features()


def hardhat_account(index: int) -> LocalAccount:
    account: LocalAccount = Account.from_mnemonic(HARDHAT_MNEMONIC, account_path=f"m/44'/60'/0'/0/{index}")
    return account


@dataclass
class Harness:
    rpc: str
    deployment_path: Path
    hardhat_dir: Path
    deployment: dict[str, Any]
    vdr: str

    @classmethod
    def from_env(cls) -> Optional["Harness"]:
        rpc = os.environ.get("KANON_V2_RPC")
        deployment = os.environ.get("KANON_V2_DEPLOYMENT")
        if not rpc or not deployment:
            return None
        path = Path(deployment).resolve()
        hardhat_dir = Path(os.environ.get("KANON_V2_HARDHAT_DIR") or path.parents[2]).resolve()
        data = json.loads(path.read_text())
        vdr = os.environ.get("KANON_V2_VDR") or next(iter(data["vdrs"]))
        return cls(rpc=rpc, deployment_path=path, hardhat_dir=hardhat_dir, deployment=data, vdr=vdr)

    @property
    def chain_id(self) -> int:
        return int(self.deployment["chainId"])

    @property
    def governance_org_uuid(self) -> str:
        return bytes16_to_uuid(os.environ.get("KANON_V2_GOV_ORG_ID", "0x3f2504e04f8941d39a0c0305e82c3301"))

    def did(self, org_uuid: str) -> str:
        return build_org_did(self.vdr, org_uuid)

    def config(self, org_uuid: Optional[str], account: Optional[LocalAccount], **over: Any) -> KanonV2Config:
        settings: dict[str, Any] = {
            "chain_id": self.chain_id,
            "rpc_urls": [self.rpc],
            "resolver_registry": self.deployment["resolverRegistry"],
            "vdr": self.vdr,
            "org_id": org_uuid,
            "operator_key": "0x" + bytes(account.key).hex() if account else None,
            **over,
        }
        return KanonV2Config.from_settings(settings)

    def service(self, org_uuid: Optional[str], account: Optional[LocalAccount], **over: Any) -> KanonService:
        return KanonService(self.config(org_uuid, account, **over))

    def gov(self, calls: list[dict[str, Any]], description: str) -> None:
        payload = {
            "deployment": str(self.deployment_path),
            "vdr": self.vdr,
            "description": f"{description} {uuid.uuid4()}",
            "calls": calls,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(payload, f)
            input_path = f.name
        try:
            env = {**os.environ, "KANON_GOV_INPUT": input_path, "KANON_LOCAL_RPC": self.rpc}
            proc = subprocess.run(
                ["npx", "hardhat", "run", str(GOV_SCRIPT), "--network", "localhost"],
                cwd=self.hardhat_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=300,
            )
        finally:
            os.unlink(input_path)
        if proc.returncode != 0:
            raise RuntimeError(f"governance proposal failed:\n{proc.stdout}\n{proc.stderr}")

    def new_account(self) -> LocalAccount:
        account: LocalAccount = Account.create()
        w3 = Web3(HTTPProvider(self.rpc))
        funder = hardhat_account(0)
        tx: dict[str, Any] = {
            "to": account.address,
            "value": Web3.to_wei(10, "ether"),
            "nonce": w3.eth.get_transaction_count(funder.address, "pending"),
            "gas": 21_000,
            "maxFeePerGas": w3.eth.get_block("latest")["baseFeePerGas"] * 2 + 1,
            "maxPriorityFeePerGas": 1,
            "chainId": self.chain_id,
        }
        w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(funder.sign_transaction(tx).raw_transaction))
        return account

    def register_org(
        self, admin: LocalAccount, name: str, *, can_own_schemas: bool = True, org_uuid: Optional[str] = None
    ) -> str:
        org_uuid = org_uuid or str(uuid.uuid4())
        self.gov(
            [
                {
                    "target": "orgRegistry",
                    "method": "registerOrg",
                    "args": [uuid_to_hex16(org_uuid), admin.address, name, [True, can_own_schemas, True], APPROVED],
                }
            ],
            f"Register org {name}",
        )
        return org_uuid

    def set_did_status(self, org_uuid: str, status: int) -> None:
        self.gov(
            [{"target": "didRegistry", "method": "setDidStatus", "args": [uuid_to_hex16(org_uuid), status]}],
            f"DID status {status}",
        )

    def set_org_status(self, org_uuid: str, status: int) -> None:
        self.gov(
            [{"target": "orgRegistry", "method": "setOrgStatus", "args": [uuid_to_hex16(org_uuid), status]}],
            f"Org status {status}",
        )

    def _w3(self) -> Web3:
        return Web3(HTTPProvider(self.rpc))

    def set_paused(self, target: str, paused: bool) -> None:
        w3 = self._w3()
        pauser = hardhat_account(4)
        abi: list[dict[str, Any]] = [{"type": "function", "name": "pause" if paused else "unpause", "inputs": [], "outputs": [], "stateMutability": "nonpayable"}]
        contract = w3.eth.contract(address=self.deployment["vdrs"][self.vdr][target], abi=abi)
        fn = contract.functions.pause() if paused else contract.functions.unpause()
        tx = fn.build_transaction(
            {"from": pauser.address, "nonce": w3.eth.get_transaction_count(pauser.address, "pending"), "chainId": self.chain_id}
        )
        receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(pauser.sign_transaction(tx).raw_transaction))
        assert receipt["status"] == 1

    @contextmanager
    def did_registry_before_also_known_as(self, creation_code: str) -> Iterator[None]:
        """Points the DID registry proxy at an older implementation, then puts the chain back."""
        w3 = self._w3()
        snapshot = w3.provider.make_request("evm_snapshot", [])["result"]  # type: ignore[arg-type]
        deployer = hardhat_account(0)
        tx: dict[str, Any] = {
            "data": creation_code,
            "value": 0,
            "nonce": w3.eth.get_transaction_count(deployer.address, "pending"),
            "gas": 10_000_000,
            "maxFeePerGas": w3.eth.get_block("latest")["baseFeePerGas"] * 2 + 1,
            "maxPriorityFeePerGas": 1,
            "chainId": self.chain_id,
        }
        try:
            receipt = w3.eth.wait_for_transaction_receipt(
                w3.eth.send_raw_transaction(deployer.sign_transaction(tx).raw_transaction)
            )
            implementation = receipt["contractAddress"]
            assert implementation is not None
            proxy = self.deployment["vdrs"][self.vdr]["didRegistry"]
            word = "0x" + implementation[2:].lower().rjust(64, "0")
            w3.provider.make_request("hardhat_setStorageAt", [proxy, ERC1967_IMPLEMENTATION_SLOT, word])  # type: ignore[arg-type]
            yield
        finally:
            w3.provider.make_request("evm_revert", [snapshot])  # type: ignore[arg-type]

    def next_block_at(self, timestamp: int) -> None:
        self._w3().provider.make_request("evm_setNextBlockTimestamp", [timestamp])  # type: ignore[arg-type]

    def mine(self, seconds: int = 0) -> None:
        w3 = self._w3()
        if seconds:
            w3.provider.make_request("evm_increaseTime", [seconds])  # type: ignore[arg-type]
        w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]


async def new_profile() -> AskarAnonCredsProfile:
    context = InjectionContext(settings={"wallet.type": "askar-anoncreds"})
    methods = DIDMethods()
    methods.register(KANON)
    context.injector.bind_instance(DIDMethods, methods)
    context.injector.bind_instance(KeyTypes, KeyTypes())
    context.injector.bind_instance(EventBus, EventBus())
    profile = await create_test_profile(
        settings={
            "wallet.type": "askar-anoncreds",
            "auto_provision": True,
            "wallet.key": "5BngFuBpS4wjFfVFCtPqoix3ZXG2XR8XJ7qosUzMak7R",
            "wallet.key_derivation_method": "RAW",
        },
        context=context,
    )
    assert isinstance(profile, AskarAnonCredsProfile)
    return profile
