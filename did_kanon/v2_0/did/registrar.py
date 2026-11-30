from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

from acapy_agent.core.profile import Profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_info import DIDInfo
from acapy_agent.wallet.error import WalletDuplicateError, WalletNotFoundError
from acapy_agent.wallet.key_type import ED25519
from acapy_agent.wallet.util import b58_to_bytes, bytes_to_b58

from did_kanon.v2_0.converters import (
    DidDocumentError,
    build_did_document,
    did_document_to_struct,
    multibase_b58,
)
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.errors import KanonNotFound, KanonWriteRejected
from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

PRIMARY_KEY_FRAGMENT = "key-1"
# The DIDInfo metadata key ACA-Py's rotate_did_keypair_apply reads the new verkey from.
NEXT_VERKEY = "next_verkey"
_ED25519_MULTICODEC = b"\xed\x01"


@dataclass(frozen=True)
class DidWriteResult:
    did: str
    tx_hash: Optional[str]
    block_number: Optional[int]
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


def _ed25519_verkeys(document: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for vm in document.get("verificationMethod", []):
        value = vm.get("publicKeyMultibase")
        if vm.get("type") != "Ed25519VerificationKey2020" or not isinstance(value, str) or not value.startswith("z"):
            continue
        raw = b58_to_bytes(value[1:])
        if raw.startswith(_ED25519_MULTICODEC) and len(raw) == len(_ED25519_MULTICODEC) + 32:
            out.append(bytes_to_b58(raw[len(_ED25519_MULTICODEC):]))
    return out


def _primary_verkey(document: dict[str, Any]) -> Optional[str]:
    for vm in document.get("verificationMethod", []):
        if str(vm.get("id", "")).endswith(f"#{PRIMARY_KEY_FRAGMENT}"):
            keys = _ed25519_verkeys({"verificationMethod": [vm]})
            return keys[0] if keys else None
    return None


def _with_primary_key(document: dict[str, Any], verkey: str) -> dict[str, Any]:
    out = dict(document)
    vms = [dict(vm) for vm in document.get("verificationMethod", [])]
    primary = [vm for vm in vms if str(vm.get("id", "")).endswith(f"#{PRIMARY_KEY_FRAGMENT}")]
    if not primary:
        raise KanonWriteRejected(f"the DID document on chain has no #{PRIMARY_KEY_FRAGMENT} to rotate")
    for vm in primary:
        vm.pop("publicKeyBase58", None)
        vm["type"] = "Ed25519VerificationKey2020"
        vm["publicKeyMultibase"] = multibase_b58(_ED25519_MULTICODEC, b58_to_bytes(verkey))
    out["verificationMethod"] = vms
    return out


async def _bind_primary_kid(wallet: BaseWallet, did: str, verkey: str) -> None:
    kid = f"{did}#{PRIMARY_KEY_FRAGMENT}"
    try:
        current: Optional[str] = (await wallet.get_key_by_kid(kid)).verkey
    except WalletNotFoundError:
        current = None
    if current == verkey:
        return
    if current is not None:
        await wallet.unassign_kid_from_key(current, kid)
    await wallet.assign_kid_to_key(verkey, kid)


async def _finish_rotation(wallet: BaseWallet, did: str, verkey: str) -> None:
    """Move the DIDInfo and the #key-1 kid to the key the chain now names."""
    await wallet.rotate_did_keypair_apply(did)
    await _bind_primary_kid(wallet, did, verkey)
    LOGGER.info("did:kanon: %s now signs with its rotated key", did)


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
        adopted = await self._adopt(profile, did, signer.vdr, signer.org_uuid)
        if adopted is not None:
            return adopted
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

    async def _adopt(self, profile: Profile, did: str, vdr: str, org_uuid: str) -> Optional[DidWriteResult]:
        """A register tx mined after the agent timed out leaves the DID on chain with a key no DID record names."""
        try:
            resolved = await self._service.client.resolve_did(did)
        except KanonNotFound:
            return None
        chain_keys = _ed25519_verkeys(resolved.value)
        async with profile.session() as session:
            wallet = session.inject(BaseWallet)
            try:
                existing: Optional[DIDInfo] = await wallet.get_local_did(did)
            except WalletNotFoundError:
                existing = None
            if existing is not None:
                verkey = existing.verkey
                if verkey not in chain_keys:
                    pending = existing.metadata.get(NEXT_VERKEY)
                    if pending not in chain_keys:
                        return None
                    await _finish_rotation(wallet, did, pending)
                    verkey = pending
            else:
                held = None
                for candidate in chain_keys:
                    try:
                        await wallet.get_signing_key(candidate)
                    except WalletNotFoundError:
                        continue
                    held = candidate
                    break
                if held is None:
                    return None
                verkey = held
                await wallet.assign_kid_to_key(verkey, f"{did}#{PRIMARY_KEY_FRAGMENT}")
                await wallet.store_did(
                    DIDInfo(
                        did=did,
                        verkey=verkey,
                        metadata={"vdr": vdr, "org_id": org_uuid},
                        method=KANON,
                        key_type=ED25519,
                    )
                )
                LOGGER.info("did:kanon: adopted %s, already on chain with a key this wallet holds", did)
        return DidWriteResult(did, None, None, resolved.value, resolved.metadata["kanon"]["didStatus"], verkey)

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
        else:
            await self._check_primary_key(profile, did, document)
        tx = await self._service.client.update_did(signer, _to_struct(did, document))
        return await self._result(did, tx)

    async def _check_primary_key(self, profile: Profile, did: str, document: dict[str, Any]) -> None:
        """A document PUT must keep #key-1 on the key the wallet signs as the DID with. Rotation creates the
        new key and moves the wallet with it, so it has its own route."""
        verkey = _primary_verkey(document)
        async with profile.session() as session:
            wallet = session.inject(BaseWallet)
            try:
                expected: Optional[str] = (await wallet.get_local_did(did)).verkey
            except WalletNotFoundError:
                expected = None
            if verkey is not None and expected is None:
                try:
                    await wallet.get_signing_key(verkey)
                    expected = verkey
                except WalletNotFoundError:
                    pass
        if verkey is None or verkey != expected:
            raise KanonWriteRejected(
                f"#{PRIMARY_KEY_FRAGMENT} must be the Ed25519 key this wallet holds for {did}, "
                "use POST /did-kanon/v2/did/rotate-key to rotate it"
            )

    async def rotate_key(self, profile: Profile) -> DidWriteResult:
        """DID-level key rotation: a new Ed25519 key becomes #key-1 on chain, then the wallet DID and its kid
        move to it. The new key is stored in the DIDInfo metadata before the write, so a retry after a lost
        receipt or a crash reuses it and finishes the wallet step once the chain names it."""
        signer = await self._service.signer(profile)
        did = signer.org_did
        resolved = await self._service.client.resolve_did(did)
        on_chain = _primary_verkey(resolved.value)
        async with profile.session() as session:
            wallet = session.inject(BaseWallet)
            try:
                local = await wallet.get_local_did(did)
            except WalletNotFoundError:
                raise KanonWriteRejected(f"{did} is not in this wallet, register it with POST /did-kanon/v2/did") from None
            pending = local.metadata.get(NEXT_VERKEY)
            if pending is not None and pending == on_chain:
                await _finish_rotation(wallet, did, pending)
                return DidWriteResult(did, None, None, resolved.value, resolved.metadata["kanon"]["didStatus"], pending)
            if on_chain != local.verkey:
                raise KanonWriteRejected(
                    f"#{PRIMARY_KEY_FRAGMENT} on chain is not the key this wallet holds for {did}, it cannot be rotated here"
                )
            if pending is None:
                pending = (await wallet.create_key(ED25519)).verkey
                await wallet.replace_local_did_metadata(did, {**local.metadata, NEXT_VERKEY: pending})
        document = {k: v for k, v in _with_primary_key(resolved.value, pending).items() if k not in ("@context", "id", "controller")}
        tx = await self._service.client.update_did(signer, _to_struct(did, document))
        async with profile.session() as session:
            await _finish_rotation(session.inject(BaseWallet), did, pending)
        return await self._result(did, tx, pending)
