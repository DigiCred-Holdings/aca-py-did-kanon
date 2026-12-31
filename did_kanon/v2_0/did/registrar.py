from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, replace
from typing import Any, Optional

from acapy_agent.core.profile import Profile
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.did_info import DIDInfo
from acapy_agent.wallet.error import WalletDuplicateError, WalletNotFoundError
from acapy_agent.wallet.key_type import ED25519
from acapy_agent.wallet.util import b58_to_bytes, bytes_to_b58

from did_kanon.v2_0.converters import (
    RELATIONSHIPS,
    VM_TYPES,
    DidDocumentError,
    build_did_document,
    check_also_known_as,
    check_also_known_as_count,
    did_document_to_struct,
    multibase_b58,
)
from did_kanon.v2_0.did.did_method import KANON
from did_kanon.v2_0.did.pq_key import PQ_KEY_FRAGMENT, KanonPqKeyRecord, new_seed, seed_multibase
from did_kanon.v2_0.errors import KanonNotFound, KanonWriteRejected
from did_kanon.v2_0.identifiers import fragment_to_bytes32
from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

PRIMARY_KEY_FRAGMENT = "key-1"
# The DIDInfo metadata key ACA-Py's rotate_did_keypair_apply reads the new verkey from.
NEXT_VERKEY = "next_verkey"
_ED25519_MULTICODEC = b"\xed\x01"
# One write per DID at a time in this process, so a pending seed or verkey is never promoted over a newer write.
_DID_WRITES: dict[str, asyncio.Lock] = {}


@dataclass(frozen=True)
class DidWriteResult:
    did: str
    tx_hash: Optional[str]
    block_number: Optional[int]
    did_document: dict[str, Any]
    did_status: str
    verkey: Optional[str] = None
    added: Optional[list[str]] = None
    removed: Optional[list[str]] = None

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
        if self.added is not None:
            out["added"] = self.added
        if self.removed is not None:
            out["removed"] = self.removed
        return out


def initial_document(
    verkey_b58: str, services: Optional[list[dict[str, Any]]], pq_multibase: Optional[str] = None
) -> dict[str, Any]:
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
    if pq_multibase:
        # No relationship names #key-pq: ACA-Py 1.6 picks LD proof and JWT keys from every assertionMethod entry and fails on ML-DSA.
        doc["verificationMethod"].append({"id": f"#{PQ_KEY_FRAGMENT}", "type": "Multikey", "publicKeyMultibase": pq_multibase})
    if services:
        doc["service"] = services
    return doc


def _pq_multibase(document: dict[str, Any]) -> Optional[str]:
    for vm in document.get("verificationMethod", []):
        if str(vm.get("id", "")).endswith(f"#{PQ_KEY_FRAGMENT}"):
            value = vm.get("publicKeyMultibase")
            return value if isinstance(value, str) else None
    return None


def _with_pq_key(doc: Any, pq_multibase: str) -> tuple[Any, ...]:
    """Swaps #key-pq in the chain struct, so every other entry keeps the exact bytes another client wrote."""
    pq_id = fragment_to_bytes32(PQ_KEY_FRAGMENT)
    vms = [(bytes(vm.id), int(vm.vmType), bytes(vm.publicKey)) for vm in doc.verificationMethods if bytes(vm.id) != pq_id]
    relationships = [[bytes(ref) for ref in getattr(doc, chain_key) if bytes(ref) != pq_id] for chain_key, _w3c_key in RELATIONSHIPS]
    vms.append((pq_id, VM_TYPES.index("Multikey"), pq_multibase.encode("utf-8")))
    services = [(bytes(s.id), s.serviceType, s.endpoint) for s in doc.services]
    return (vms, *relationships, services)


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


def _with_primary_key(doc: Any, old: str, new: str) -> tuple[Any, ...]:
    """Swaps #key-1 in the chain struct, so a rotation never fails on, or changes, an entry another client wrote."""
    held, primary = (
        (fragment_to_bytes32(PRIMARY_KEY_FRAGMENT), VM_TYPES.index("Ed25519VerificationKey2020"), b58_to_bytes(verkey))
        for verkey in (old, new)
    )
    vms = [(bytes(vm.id), int(vm.vmType), bytes(vm.publicKey)) for vm in doc.verificationMethods]
    # This struct can be newer than the document the caller checked.
    if held not in vms:
        raise KanonWriteRejected(f"#{PRIMARY_KEY_FRAGMENT} on chain changed during the rotation, it cannot be rotated here")
    vms = [primary if vm == held else vm for vm in vms]
    relationships = [[bytes(ref) for ref in getattr(doc, chain_key)] for chain_key, _w3c_key in RELATIONSHIPS]
    return (vms, *relationships, [(bytes(s.id), s.serviceType, s.endpoint) for s in doc.services])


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


def _did_write_lock(did: str) -> asyncio.Lock:
    return _DID_WRITES.setdefault(did, asyncio.Lock())


def _to_struct(did: str, document: dict[str, Any]) -> tuple[Any, ...]:
    try:
        return did_document_to_struct(did, document)
    except DidDocumentError as err:
        raise KanonWriteRejected(str(err)) from err


def _refuse_pq_key_relationships(struct: tuple[Any, ...]) -> None:
    pq_id = fragment_to_bytes32(PQ_KEY_FRAGMENT)
    _vms, *relationships, _services = struct
    named = [w3c_key for (_chain_key, w3c_key), refs in zip(RELATIONSHIPS, relationships) if pq_id in refs]
    if named:
        raise KanonWriteRejected(f"#{PQ_KEY_FRAGMENT} is published in verificationMethod only, take it out of {', '.join(named)}")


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
        async with _did_write_lock(did):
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
            pq_multibase = await self._registration_pq_key(profile, did) if self._service.config.pq_key else None
            document = initial_document(verkey, services, pq_multibase)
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

    async def _registration_pq_key(self, profile: Profile, did: str) -> str:
        async with profile.session() as session:
            record = await KanonPqKeyRecord.retrieve(session, did) or KanonPqKeyRecord(did)
            # A stored seed is reused: a register tx whose receipt was lost can still be mined with it.
            if record.seed is None:
                record.seed = new_seed()
                await record.save(session)
        return seed_multibase(record.seed)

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
        async with _did_write_lock(did):
            if document is None:
                current = await self._service.client.get_did_record(did)
                document = {k: v for k, v in build_did_document(did, current.doc).items() if k != "service"}
                if services:
                    document["service"] = services
                struct = _to_struct(did, document)
            else:
                await self._check_primary_key(profile, did, document)
                if "alsoKnownAs" in document:
                    if document["alsoKnownAs"] != await self._also_known_as(did):
                        raise KanonWriteRejected(
                            "alsoKnownAs is not the list on chain, change it with POST /did-kanon/v2/did/also-known-as"
                        )
                    document = {k: v for k, v in document.items() if k != "alsoKnownAs"}
                struct = _to_struct(did, document)
                _refuse_pq_key_relationships(struct)
            tx = await self._service.client.update_did(signer, struct)
            return await self._result(did, tx)

    async def set_also_known_as(self, profile: Profile, uris: Any) -> DidWriteResult:
        try:
            checked = check_also_known_as(uris)
        except DidDocumentError as err:
            raise KanonWriteRejected(str(err)) from err
        signer = await self._service.signer(profile)
        did = signer.org_did
        async with _did_write_lock(did):
            tx = await self._service.client.set_also_known_as(signer, checked)
            return await self._result(did, tx)

    async def change_also_known_as(self, profile: Profile, add: Any, remove: Any) -> DidWriteResult:
        """Entries the caller does not name stay as they are, also those that are not DIDs."""
        if not isinstance(remove, list) or not all(isinstance(entry, str) for entry in remove):
            raise KanonWriteRejected("remove must be a list of strings")
        try:
            check_also_known_as(add, "add")
        except DidDocumentError as err:
            raise KanonWriteRejected(str(err)) from err
        if not add and not remove:
            raise KanonWriteRejected("pass at least one entry in add or remove")
        both = [entry for entry in add if entry in remove]
        if both:
            raise KanonWriteRejected(f"add and remove both name {', '.join(both)}")
        signer = await self._service.signer(profile)
        did = signer.org_did
        async with _did_write_lock(did):
            resolved = await self._service.client.resolve_did(did)
            current = resolved.value.get("alsoKnownAs", [])
            added = [entry for entry in add if entry not in current]
            removed = [entry for entry in current if entry in remove]
            if not added and not removed:
                status = resolved.metadata["kanon"]["didStatus"]
                return DidWriteResult(did, None, None, resolved.value, status, added=[], removed=[])
            wanted = [entry for entry in current if entry not in remove] + added
            try:
                check_also_known_as_count(wanted)
            except DidDocumentError as err:
                raise KanonWriteRejected(str(err)) from err
            tx = await self._service.client.set_also_known_as(signer, wanted)
            return replace(await self._result(did, tx), added=added, removed=removed)

    async def _also_known_as(self, did: str) -> list[str]:
        links: list[str] = (await self._service.client.resolve_did(did)).value.get("alsoKnownAs", [])
        return links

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
        async with _did_write_lock(did):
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
            current = await self._service.client.get_did_record(did)
            tx = await self._service.client.update_did(signer, _with_primary_key(current.doc, local.verkey, pending))
            async with profile.session() as session:
                await _finish_rotation(session.inject(BaseWallet), did, pending)
            return await self._result(did, tx, pending)

    async def set_pq_key(self, profile: Profile) -> DidWriteResult:
        """The new seed is stored before the write, so a retry after a lost receipt or a crash publishes the same key."""
        signer = await self._service.signer(profile)
        did = signer.org_did
        async with _did_write_lock(did):
            resolved = await self._service.client.resolve_did(did)
            async with profile.session() as session:
                try:
                    local = await session.inject(BaseWallet).get_local_did(did)
                except WalletNotFoundError:
                    raise KanonWriteRejected(f"{did} is not in this wallet, register it with POST /did-kanon/v2/did") from None
                if _primary_verkey(resolved.value) != local.verkey:
                    raise KanonWriteRejected(f"#{PRIMARY_KEY_FRAGMENT} on chain is not the key this wallet holds for {did}")
                record = await KanonPqKeyRecord.retrieve(session, did) or KanonPqKeyRecord(did)
                if record.next_seed is None:
                    record.next_seed = new_seed()
                    await record.save(session)
                pending = seed_multibase(record.next_seed)
                if pending == _pq_multibase(resolved.value):
                    await record.promote(session)
                    return DidWriteResult(did, None, None, resolved.value, resolved.metadata["kanon"]["didStatus"])
            current = await self._service.client.get_did_record(did)
            tx = await self._service.client.update_did(signer, _with_pq_key(current.doc, pending))
            async with profile.session() as session:
                await record.promote(session)
            return await self._result(did, tx)
