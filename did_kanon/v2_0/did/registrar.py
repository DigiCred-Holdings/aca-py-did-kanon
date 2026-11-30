from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

from acapy_agent.core.profile import Profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_info import DIDInfo
from acapy_agent.wallet.error import WalletDuplicateError, WalletNotFoundError
from acapy_agent.wallet.key_type import ED25519
from acapy_agent.wallet.util import b58_to_bytes

from did_kanon.v2_0.converters import (
    DidDocumentError,
    build_did_document,
    did_document_to_struct,
    multibase_b58,
)
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.errors import KanonWriteRejected
from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

PRIMARY_KEY_FRAGMENT = "key-1"


@dataclass(frozen=True)
class DidWriteResult:
    did: str
    tx_hash: str
    block_number: int
    did_document: dict[str, Any]
    did_status: str
    verkey: Optional[str] = None

    def serialize(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "did": self.did,
            "did_status": self.did_status,
            "tx_hash": self.tx_hash,
            "block_number": self.block_number,
            "did_document": self.did_document,
        }
        if self.verkey:
            out["verkey"] = self.verkey
        return out


def initial_document(verkey_b58: str, services: Optional[list[dict[str, Any]]]) -> dict[str, Any]:
    kid = f"#{PRIMARY_KEY_FRAGMENT}"
    doc: dict[str, Any] = {
        "verificationMethod": [
            {
                "id": kid,
                "type": "Ed25519VerificationKey2020",
                "publicKeyMultibase": multibase_b58(b"\xed\x01", b58_to_bytes(verkey_b58)),
            }
        ],
        "authentication": [kid],
        "assertionMethod": [kid],
    }
    if services:
        doc["service"] = services
    return doc


def _to_struct(did: str, document: dict[str, Any]) -> tuple[Any, ...]:
    try:
        return did_document_to_struct(did, document)
    except DidDocumentError as err:
        raise KanonWriteRejected(str(err)) from err


class KanonOrgDidRegistrar:
    """Org DID writes. The DID is always the signer's org, never taken from the request.

    There is no deactivate: only VDR governance changes DID status (setDidStatus).
    """

    def __init__(self, service: KanonService) -> None:
        self._service = service

    async def register(
        self,
        profile: Profile,
        *,
        seed: Optional[str] = None,
        services: Optional[list[dict[str, Any]]] = None,
    ) -> DidWriteResult:
        signer = await self._service.signer(profile)
        did = signer.org_did
        async with profile.session() as session:
            wallet = session.inject(BaseWallet)
            try:
                existing = await wallet.get_local_did(did)
            except WalletNotFoundError:
                existing = None
            key = None if existing else await wallet.create_key(ED25519, seed=seed)
        verkey = existing.verkey if existing else key.verkey  # type: ignore[union-attr]
        document = initial_document(verkey, services)
        tx = await self._service.client.register_did(signer, _to_struct(did, document))

        if existing is None:
            async with profile.session() as session:
                wallet = session.inject(BaseWallet)
                await wallet.assign_kid_to_key(verkey, f"{did}#{PRIMARY_KEY_FRAGMENT}")
                try:
                    await wallet.store_did(
                        DIDInfo(
                            did=did,
                            verkey=verkey,
                            metadata={"vdr": signer.vdr, "org_id": signer.org_uuid, "tx_hash": tx.tx_hash},
                            method=KANON,
                            key_type=ED25519,
                        )
                    )
                except WalletDuplicateError:
                    LOGGER.info("did:kanon: %s already stored in the wallet", did)

        return await self._result(did, tx, verkey)

    async def _result(self, did: str, tx: Any, verkey: Optional[str] = None) -> DidWriteResult:
        resolved = await self._service.client.resolve_did(did)
        return DidWriteResult(
            did, tx.tx_hash, tx.block_number, resolved.value, resolved.metadata["kanon"]["didStatus"], verkey
        )

    async def update(
        self,
        profile: Profile,
        *,
        document: Optional[dict[str, Any]] = None,
        services: Optional[list[dict[str, Any]]] = None,
    ) -> DidWriteResult:
        if document is None and services is None:
            raise KanonWriteRejected("pass a document or a services list")
        signer = await self._service.signer(profile)
        did = signer.org_did
        if document is None:
            current = await self._service.client.get_did_record(did)
            document = {k: v for k, v in build_did_document(did, current.doc).items() if k != "service"}
            if services:
                document["service"] = services
        tx = await self._service.client.update_did(signer, _to_struct(did, document))
        return await self._result(did, tx)
