from __future__ import annotations

from typing import Any, Optional

from eth_account import Account
from eth_account.signers.local import LocalAccount

from did_kanon.v2_0.client import KanonClient, KanonSigner
from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import KanonChain
from did_kanon.v2_0.errors import KanonWriteRejected
from did_kanon.v2_0.keys.provider import KanonKeyError, KanonKeyProvider, build_key_provider
from did_kanon.v2_0.revocation.batcher import KanonLeafBatcher
from did_kanon.v2_0.revocation.listener import KanonRevocationListener


def tenant_ref_of(profile: Any) -> Optional[str]:
    if profile is None:
        return None
    value = profile.settings.get("wallet.id")
    return str(value) if value else None


class KanonService:
    def __init__(self, config: KanonV2Config, key_provider: Optional[KanonKeyProvider] = None) -> None:
        self.config = config
        self.chain = KanonChain(config)
        self.client = KanonClient(self.chain)
        self.keys = key_provider or build_key_provider(config)
        self.batcher = KanonLeafBatcher(self, config.batch_interval_s)
        self.listener = KanonRevocationListener(self, self.batcher)

    async def close(self) -> None:
        await self.batcher.close()
        await self.chain.close()

    async def account(self, profile: Any) -> LocalAccount:
        try:
            key = await self.keys.get_private_key(tenant_ref_of(profile))
        except KanonKeyError as err:
            raise KanonWriteRejected(str(err)) from err
        account: LocalAccount = Account.from_key(key)
        return account

    async def signer(self, profile: Any) -> KanonSigner:
        account = await self.account(profile)
        org_uuid = await self._org_of(account.address)
        return KanonSigner(account=account, vdr=self.config.vdr, org_uuid=org_uuid)

    async def identity(self, profile: Any) -> tuple[str, str]:
        """(address, org uuid) of the tenant's key, for read-only callers. Never loads the private key."""
        try:
            address = await self.keys.get_address(tenant_ref_of(profile))
        except KanonKeyError as err:
            raise KanonWriteRejected(str(err)) from err
        if address is None:
            raise KanonWriteRejected("this tenant has no signing key")
        return address, await self._org_of(address)

    async def _org_of(self, address: str) -> str:
        org_uuid = self.config.org_id if (self.keys.shared and self.config.org_id) else None
        if org_uuid is None:
            org_uuid = await self.client.org_of(address)
        if org_uuid is None:
            raise KanonWriteRejected(f"account {address} is not a member of any org in VDR {self.config.vdr}")
        return org_uuid
