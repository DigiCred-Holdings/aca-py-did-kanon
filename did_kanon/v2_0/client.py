from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Optional, Sequence

from eth_abi.abi import encode as abi_encode
from eth_account.signers.local import LocalAccount
from eth_utils.address import is_checksum_address, is_checksum_formatted_address
from eth_utils.crypto import keccak
from web3 import AsyncWeb3

from did_kanon.v2_0.config import KanonV2Config
from did_kanon.v2_0.contracts.chain import VERIFY_GAS, Head, KanonChain, TxResult, VdrContracts, decode_events
from did_kanon.v2_0.converters import (
    build_did_document,
    iso8601,
    schema_kind_name,
    status_name,
    utf8_json,
)
from did_kanon.v2_0.errors import (
    KanonContractError,
    KanonInternalError,
    KanonInvalidId,
    KanonNotFound,
    KanonTxUnconfirmed,
    KanonWriteRejected,
)
from did_kanon.v2_0.identifiers import (
    KanonIdError,
    KanonObjectType,
    ParsedKanonObjectId,
    build_object_id,
    build_org_did,
    bytes16_to_uuid,
    parse_did,
    parse_object_id,
    uuid_to_bytes16,
)
from did_kanon.v2_0.revocation.encoding import DEPTH, LIVE, MAX_INSERT, MAX_REVOKE, N_ATTR, NOW, REVOC_DEF_TYPE

ZERO_BYTES16 = b"\x00" * 16
ZERO_BYTES32 = b"\x00" * 32


@dataclass(frozen=True)
class KanonSigner:
    account: LocalAccount
    vdr: str
    org_uuid: str

    @property
    def address(self) -> str:
        return str(self.account.address)

    @property
    def org_did(self) -> str:
        return build_org_did(self.vdr, self.org_uuid)


@dataclass(frozen=True)
class Resolved:
    value: dict[str, Any]
    metadata: dict[str, Any]


@dataclass(frozen=True)
class RevocationEntry:
    leaf: int
    issued_at: int
    revoked_at: Optional[int]


def new_uuid() -> str:
    return str(uuid.uuid4())


def _object(s: str, type_: KanonObjectType) -> ParsedKanonObjectId:
    parsed = parse_object_id(s)
    if parsed is None or parsed.type != type_:
        raise KanonInvalidId(f"not a did:kanon {type_} id: {s}", code="invalidObjectId")
    return parsed


def _did_of(vdr: str, org_id: bytes) -> str:
    return build_org_did(vdr, bytes16_to_uuid(bytes(org_id)))


def next_admin_digest(chain_id: int, org_registry: str, org_uuid: str, next_admin: str, salt: bytes) -> bytes:
    """The commitNextAdmin digest, for offline tooling: the agent never holds the next admin key or its salt."""
    if len(salt) != 32:
        raise ValueError(f"salt must be 32 bytes, got {len(salt)}")
    for address in (org_registry, next_admin):
        # the SDK's rule (ethers getAddress) for hex addresses, ICAP is refused: all lower or upper case carries no checksum to check
        if re.fullmatch("(0x)?[0-9a-fA-F]{40}", address) is None:
            raise ValueError(f"invalid address: {address}")
        if is_checksum_formatted_address(address) and not is_checksum_address("0x" + address.removeprefix("0x")):
            raise ValueError(f"bad address checksum: {address}")
    return keccak(
        abi_encode(
            ["uint256", "address", "bytes16", "address", "bytes32"],
            [chain_id, org_registry, uuid_to_bytes16(org_uuid), next_admin, salt],
        )
    )


def _checked_value(record: Any, what: str) -> Any:
    value = bytes(record.value)
    if keccak(value) != bytes(record.valueHash):
        raise KanonInternalError(f"{what}: keccak256(value) does not match valueHash")
    try:
        return json.loads(value.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise KanonInternalError(f"{what}: value is not UTF-8 JSON") from err


class KanonClient:
    def __init__(self, chain: KanonChain) -> None:
        self._chain = chain

    @property
    def chain(self) -> KanonChain:
        return self._chain

    @property
    def config(self) -> KanonV2Config:
        return self._chain.config

    async def _read(self, contract: str, address: str, fn: str, *args: Any, at: Optional[Head] = None) -> Any:
        try:
            return await self._chain.read(contract, address, fn, *args, at=at)
        except KanonContractError as err:
            if err.error_name and err.error_name.endswith("NotFound"):
                raise KanonNotFound(err.message) from err
            raise KanonInternalError(f"{contract}.{fn}: {err.message}") from err

    async def _vdr_for_read(self, vdr: str, at: Optional[Head] = None) -> tuple[VdrContracts, bool]:
        contracts = await self._chain.vdr(vdr)
        return contracts, await self._chain.vdr_active(vdr, at=at)

    async def _vdr_for_write(self) -> VdrContracts:
        name = self.config.vdr
        contracts = await self._chain.vdr(name)
        if not await self._chain.vdr_active(name):
            raise KanonWriteRejected(f"VDR {name} is not active")
        return contracts

    async def org_status(self, contracts: VdrContracts, org_id: bytes) -> str:
        return status_name(await self._read("KanonOrgRegistry", contracts.org_registry, "statusOf", org_id))

    async def resolve_did(self, did: str) -> Resolved:
        parsed = parse_did(did)
        if parsed is None:
            raise KanonInvalidId(f"invalid did:kanon DID: {did}", code="invalidDid")
        head = await self._chain.head()
        contracts, active = await self._vdr_for_read(parsed.vdr, head)
        org_id = uuid_to_bytes16(parsed.org_uuid)
        if not await self._read("KanonDidRegistry", contracts.did_registry, "exists", org_id, at=head):
            raise KanonNotFound(f"DID not found: {did}")
        record = await self._read("KanonDidRegistry", contracts.did_registry, "getDid", org_id, at=head)
        did_status, org_status = await self._read("KanonDidRegistry", contracts.did_registry, "stateOf", org_id, at=head)
        version, _ = await self._read("KanonDidRegistry", contracts.did_registry, "versionOf", org_id, at=head)
        also_known_as = await self._also_known_as(contracts, org_id, head)
        try:
            document = build_did_document(did, record.doc, also_known_as)
        except (ValueError, KanonIdError) as err:
            raise KanonInternalError(f"DID record for {did} is malformed: {err}") from err
        did_status_name = status_name(did_status)
        metadata = {
            "deactivated": did_status_name in ("ARCHIVED", "REVOKED"),
            "created": iso8601(record.createdAt),
            "updated": iso8601(record.updatedAt),
            **({"versionId": str(version)} if version else {}),
            "kanon": {
                "vdr": parsed.vdr,
                "vdrActive": active,
                "didStatus": did_status_name,
                "orgStatus": status_name(org_status),
            },
        }
        return Resolved(document, metadata)

    async def _also_known_as(self, contracts: VdrContracts, org_id: bytes, at: Head) -> list[str]:
        try:
            return list(await self._chain.read("KanonDidRegistry", contracts.did_registry, "alsoKnownAsOf", org_id, at=at))
        except KanonContractError as err:
            # The getter never reverts. Empty revert data on the block and endpoint that just served getDid means
            # a registry from before alsoKnownAs.
            if err.data == "0x":
                return []
            raise KanonInternalError(f"KanonDidRegistry.alsoKnownAsOf: {err.message}") from err

    async def get_did_record(self, did: str) -> Any:
        parsed = parse_did(did)
        if parsed is None:
            raise KanonInvalidId(f"invalid did:kanon DID: {did}", code="invalidDid")
        contracts = await self._chain.vdr(parsed.vdr)
        org_id = uuid_to_bytes16(parsed.org_uuid)
        if not await self._read("KanonDidRegistry", contracts.did_registry, "exists", org_id):
            raise KanonNotFound(f"DID not found: {did}")
        return await self._read("KanonDidRegistry", contracts.did_registry, "getDid", org_id)

    async def get_schema(self, schema_id: str) -> Resolved:
        p = _object(schema_id, "SCHEMA")
        contracts, active = await self._vdr_for_read(p.vdr)
        owner, sid = uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        if not await self._read("KanonSchemaRegistry", contracts.schema_registry, "exists", owner, sid):
            raise KanonNotFound(f"schema not found: {schema_id}")
        rec = await self._read("KanonSchemaRegistry", contracts.schema_registry, "getSchema", owner, sid)
        value = {
            "issuerId": _did_of(p.vdr, rec.ownerOrgId),
            "name": rec.name,
            "version": rec.version,
            "attrNames": list(rec.attrNames),
        }
        metadata = {
            "kanon": {
                "vdr": p.vdr,
                "vdrActive": active,
                "kind": schema_kind_name(rec.kind),
                "status": status_name(rec.status),
                "ownerOrgStatus": await self.org_status(contracts, bytes(rec.ownerOrgId)),
            }
        }
        return Resolved(value, metadata)

    async def get_cred_def(self, cred_def_id: str) -> Resolved:
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts, active = await self._vdr_for_read(p.vdr)
        org, cid = uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        if not await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "exists", org, cid):
            raise KanonNotFound(f"credential definition not found: {cred_def_id}")
        rec = await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "getCredDef", org, cid)
        auth = await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "authorization", org, cid)
        schema_owner = _did_of(p.vdr, rec.schemaOwnerOrgId)
        value = {
            "issuerId": _did_of(p.vdr, rec.issuerOrgId),
            "schemaId": build_object_id(schema_owner, "SCHEMA", bytes16_to_uuid(bytes(rec.schemaId))),
            "type": "CL",
            "tag": rec.tag,
            "value": _checked_value(rec, cred_def_id),
        }
        kanon: dict[str, Any] = {"vdr": p.vdr, "vdrActive": active, "authorization": authorization_dict(auth)}
        rev_reg_id = bytes(rec.revRegId)
        if rev_reg_id != ZERO_BYTES16:
            kanon["revocation"] = await self._revocation_metadata(contracts, p, rev_reg_id)
        return Resolved(value, {"kanon": kanon})

    async def _revocation_metadata(
        self, contracts: VdrContracts, p: ParsedKanonObjectId, rev_reg_id: bytes
    ) -> dict[str, Any]:
        reg = await self._registry(contracts, p)
        circuit = int(reg.circuit) if reg.exists else int(await self._rev_read(contracts, "activeCircuit"))
        return {
            "revRegId": build_object_id(p.did, "REV_REG_DEF", bytes16_to_uuid(rev_reg_id)),
            "type": REVOC_DEF_TYPE,
            "registry": contracts.revocation_registry,
            "circuit": circuit,
            "depth": DEPTH,
            "graceSeconds": int(await self._rev_read(contracts, "graceSeconds")),
        }

    async def cred_def_authorization(self, cred_def_id: str, at: Optional[Head] = None) -> dict[str, Any]:
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts, active = await self._vdr_for_read(p.vdr, at)
        org, cid = uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        auth = await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "authorization", org, cid, at=at)
        return {"vdr": p.vdr, "vdrActive": active, "authorization": authorization_dict(auth)}

    async def cred_def_schema_id(self, cred_def_id: str, at: Optional[Head] = None) -> str:
        """The SCHEMA id the chain record of a cred def points at, built like the resolver builds `schemaId`."""
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        org, cid = uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        rec = await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "getCredDef", org, cid, at=at)
        return build_object_id(_did_of(p.vdr, rec.schemaOwnerOrgId), "SCHEMA", bytes16_to_uuid(bytes(rec.schemaId)))

    async def _rev_read(
        self, contracts: VdrContracts, fn: str, *args: Any, at: Optional[Head] = None, gas: Optional[int] = None
    ) -> Any:
        try:
            return await self._chain.read(
                "KanonRevocationRegistry", contracts.revocation_registry, fn, *args, at=at, gas=gas
            )
        except KanonContractError as err:
            raise KanonInternalError(f"KanonRevocationRegistry.{fn}: {err.message}") from err

    async def _registry(self, contracts: VdrContracts, p: ParsedKanonObjectId) -> Any:
        return await self._rev_read(
            contracts, "registryOf", uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        )

    async def revocation_of(self, cred_def_id: str, at: Optional[Head] = None) -> Optional[str]:
        """The REV_REG_DEF id of a revocable cred def, None when it is not revocable. Read fresh."""
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        _status, rev_reg_id = await self._read(
            "KanonCredDefRegistry",
            contracts.cred_def_registry,
            "revocationOf",
            uuid_to_bytes16(p.org_uuid),
            uuid_to_bytes16(p.object_uuid),
            at=at,
        )
        rid = bytes(rev_reg_id)
        return None if rid == ZERO_BYTES16 else build_object_id(p.did, "REV_REG_DEF", bytes16_to_uuid(rid))

    async def cred_def_attr_names(self, cred_def_id: str, at: Optional[Head] = None) -> list[str]:
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        org, cid = uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)
        rec = await self._read("KanonCredDefRegistry", contracts.cred_def_registry, "getCredDef", org, cid, at=at)
        schema = await self._read(
            "KanonSchemaRegistry",
            contracts.schema_registry,
            "getSchema",
            bytes(rec.schemaOwnerOrgId),
            bytes(rec.schemaId),
            at=at,
        )
        return list(schema.attrNames)

    async def registry_of(self, cred_def_id: str) -> dict[str, Any]:
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        reg = await self._registry(contracts, p)
        return {
            "credDefId": cred_def_id,
            "exists": bool(reg.exists),
            "circuit": int(reg.circuit),
            "nextIndex": int(reg.nextIndex),
            "revokedCount": int(reg.revokedCount),
            "revEpoch": int(reg.revEpoch),
            "revEpochStartedAt": int(reg.revEpochStartedAt),
            "createdAt": int(reg.createdAt),
            "root": str(reg.root),
        }

    async def get_rev_reg(self, rev_reg_def_id: str) -> Resolved:
        p = _object(rev_reg_def_id, "REV_REG_DEF")
        contracts, active = await self._vdr_for_read(p.vdr)
        org = uuid_to_bytes16(p.org_uuid)
        cid = bytes(
            await self._read(
                "KanonCredDefRegistry", contracts.cred_def_registry, "credDefOfRevReg", org, uuid_to_bytes16(p.object_uuid)
            )
        )
        if cid == ZERO_BYTES16:
            raise KanonNotFound(f"revocation registry not found: {rev_reg_def_id}")
        cred_def_id = build_object_id(p.did, "CLAIM_DEF", bytes16_to_uuid(cid))
        reg = await self.registry_of(cred_def_id)
        value = {
            "issuerId": p.did,
            "credDefId": cred_def_id,
            "revocDefType": REVOC_DEF_TYPE,
            "value": {
                "root": reg["root"],
                "revEpoch": reg["revEpoch"],
                "revEpochStartedAt": reg["revEpochStartedAt"],
                "nextIndex": reg["nextIndex"],
                "revokedCount": reg["revokedCount"],
                "graceSeconds": int(await self._rev_read(contracts, "graceSeconds")),
                "circuit": reg["circuit"],
            },
        }
        return Resolved(value, {"kanon": {"vdr": p.vdr, "vdrActive": active}})

    async def entry_at(self, cred_def_id: str, index: int, at: Optional[Head] = None) -> Optional[RevocationEntry]:
        """None when the node has no leaf at `index`. A revoked entry keeps its leaf."""
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        entry = await self._rev_read(
            contracts, "entryAt", uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid), index, at=at
        )
        if int(entry.leaf) == 0:
            return None
        revoked_at = int(entry.revokedAt)
        return RevocationEntry(int(entry.leaf), int(entry.issuedAt), None if revoked_at == LIVE else revoked_at)

    async def leaf_index_of(self, cred_def_id: str, leaf: int, at: Optional[Head] = None) -> Optional[int]:
        """The index `leaf` was inserted at, None when it is not on chain. Works in every status and while paused."""
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        found, index = await self._rev_read(
            contracts, "leafIndexOf", uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid), leaf, at=at
        )
        return int(index) if found else None

    async def head(self) -> Head:
        return await self._chain.head()

    async def verify_non_revocation(
        self,
        cred_def_id: str,
        proof: Sequence[int],
        root: int,
        nonce: int,
        reveal_digest: int,
        presentation_tag: int,
        tag_salt: int,
        at: Head,
        as_of: int = NOW,
    ) -> int:
        p = _object(cred_def_id, "CLAIM_DEF")
        contracts = await self._chain.vdr(p.vdr)
        statement = (list(proof), root, nonce, reveal_digest, presentation_tag, tag_salt)
        return int(
            await self._rev_read(
                contracts,
                "verifyNonRevocation" if as_of == NOW else "verifyNonRevocationAt",
                uuid_to_bytes16(p.org_uuid),
                uuid_to_bytes16(p.object_uuid),
                *((statement,) if as_of == NOW else (as_of, statement)),
                at=at,
                gas=VERIFY_GAS,
            )
        )

    async def org_of(self, address: str, vdr: Optional[str] = None) -> Optional[str]:
        contracts = await self._chain.vdr(vdr or self.config.vdr)
        org = bytes(await self._read("KanonOrgRegistry", contracts.org_registry, "orgOf", address))
        return None if org == ZERO_BYTES16 else bytes16_to_uuid(org)

    async def get_org(self, org_uuid: str, vdr: Optional[str] = None) -> dict[str, Any]:
        contracts = await self._chain.vdr(vdr or self.config.vdr)
        org_id = uuid_to_bytes16(org_uuid)
        if not await self._read("KanonOrgRegistry", contracts.org_registry, "exists", org_id):
            raise KanonNotFound(f"org not found: {org_uuid}")
        org = await self._read("KanonOrgRegistry", contracts.org_registry, "getOrg", org_id)
        return {
            "org_id": org_uuid,
            "did": build_org_did(contracts.name, org_uuid),
            "name": org.name,
            "admin": org.admin,
            "status": status_name(org.status),
            "capabilities": {
                "canRegisterDid": bool(org.caps.canRegisterDid),
                "canCreateOwnSchemas": bool(org.caps.canCreateOwnSchemas),
                "canIssue": bool(org.caps.canIssue),
            },
            "created": iso8601(org.createdAt),
            "changed": iso8601(org.changedAt),
        }

    async def membership(self, org_uuid: str, address: str) -> dict[str, bool]:
        contracts = await self._chain.vdr(self.config.vdr)
        org_id = uuid_to_bytes16(org_uuid)
        return {
            "member": bool(await self._read("KanonOrgRegistry", contracts.org_registry, "isMember", org_id, address)),
            "admin": bool(await self._read("KanonOrgRegistry", contracts.org_registry, "isAdmin", org_id, address)),
            "invited": bool(await self._read("KanonOrgRegistry", contracts.org_registry, "isInvited", org_id, address)),
        }

    async def register_did(self, signer: KanonSigner, document: tuple[Any, ...]) -> TxResult:
        c = await self._vdr_for_write()
        return await self._chain.write(
            signer.account, "KanonDidRegistry", c.did_registry, "registerDid", uuid_to_bytes16(signer.org_uuid), document
        )

    async def update_did(self, signer: KanonSigner, document: tuple[Any, ...]) -> TxResult:
        c = await self._vdr_for_write()
        return await self._chain.write(
            signer.account, "KanonDidRegistry", c.did_registry, "updateDid", uuid_to_bytes16(signer.org_uuid), document
        )

    async def set_also_known_as(self, signer: KanonSigner, uris: list[str]) -> TxResult:
        c = await self._vdr_for_write()
        return await self._chain.write(
            signer.account, "KanonDidRegistry", c.did_registry, "setAlsoKnownAs", uuid_to_bytes16(signer.org_uuid), uris
        )

    async def register_org_schema(
        self, signer: KanonSigner, name: str, version: str, attr_names: Sequence[str]
    ) -> tuple[str, TxResult]:
        c = await self._vdr_for_write()
        schema_uuid = new_uuid()
        schema_id = build_object_id(signer.org_did, "SCHEMA", schema_uuid)
        tx = await self._registered(
            schema_id,
            self._chain.write(
                signer.account,
                "KanonSchemaRegistry",
                c.schema_registry,
                "registerOrgSchema",
                uuid_to_bytes16(signer.org_uuid),
                uuid_to_bytes16(schema_uuid),
                name,
                version,
                list(attr_names),
            ),
        )
        return schema_id, tx

    async def register_cred_def(
        self, signer: KanonSigner, schema_id: str, tag: str, value: dict[str, Any], revocable: bool = False
    ) -> tuple[str, Optional[str], TxResult]:
        schema = _object(schema_id, "SCHEMA")
        if schema.vdr != signer.vdr:
            raise KanonWriteRejected(f"schema {schema_id} is in VDR {schema.vdr}, the cred def goes to {signer.vdr}")
        if "revocation" in value:
            raise KanonWriteRejected(
                "a did:kanon cred def value never has a revocation key, use kanon_revocable for KNR-2 revocation"
            )
        if revocable:
            attr_names = (await self.get_schema(schema_id)).value["attrNames"]
            if len(attr_names) > N_ATTR:
                raise KanonWriteRejected(
                    f"a revocable cred def takes at most {N_ATTR} schema attributes, this schema has {len(attr_names)}"
                )
        c = await self._vdr_for_write()
        cred_def_uuid = new_uuid()
        rev_reg_uuid = new_uuid() if revocable else None
        cred_def_id = build_object_id(signer.org_did, "CLAIM_DEF", cred_def_uuid)
        tx = await self._registered(
            cred_def_id,
            self._chain.write(
                signer.account,
                "KanonCredDefRegistry",
                c.cred_def_registry,
                "registerCredDef",
                uuid_to_bytes16(signer.org_uuid),
                uuid_to_bytes16(cred_def_uuid),
                uuid_to_bytes16(schema.org_uuid),
                uuid_to_bytes16(schema.object_uuid),
                tag,
                utf8_json(value),
                uuid_to_bytes16(rev_reg_uuid) if rev_reg_uuid else ZERO_BYTES16,
            ),
        )
        rev_reg_def_id = build_object_id(signer.org_did, "REV_REG_DEF", rev_reg_uuid) if rev_reg_uuid else None
        return cred_def_id, rev_reg_def_id, tx

    async def _registered(self, object_id: str, write: Awaitable[TxResult]) -> TxResult:
        """A fresh uuid is drawn per call, so a retry after a lost receipt would register a second object while
        the first one stays on chain with no caller that knows it. Check the receipt once more before failing."""
        try:
            return await write
        except KanonTxUnconfirmed as err:
            tx = await self._chain.confirmed(err.tx_hash)
            if tx is not None:
                return tx
            raise KanonTxUnconfirmed(
                f"{object_id} may still be registered by tx {err.tx_hash}, check it before retrying: {err.message}",
                err.tx_hash,
            ) from err

    def _cred_def_args(self, signer: KanonSigner, cred_def_id: str) -> tuple[bytes, bytes]:
        p = _object(cred_def_id, "CLAIM_DEF")
        if p.did != signer.org_did:
            raise KanonWriteRejected(f"cred def {cred_def_id} does not belong to {signer.org_did}")
        return uuid_to_bytes16(p.org_uuid), uuid_to_bytes16(p.object_uuid)

    async def insert_leaves(
        self, signer: KanonSigner, cred_def_id: str, leaves: Sequence[int]
    ) -> tuple[TxResult, dict[int, int]]:
        """Returns the tx and {leaf: index} from its LeafInserted events."""
        if not 1 <= len(leaves) <= MAX_INSERT:
            raise KanonWriteRejected(f"insertLeaves takes 1 to {MAX_INSERT} leaves, got {len(leaves)}")
        org, cid = self._cred_def_args(signer, cred_def_id)
        c = await self._vdr_for_write()
        tx = await self._chain.write(
            signer.account, "KanonRevocationRegistry", c.revocation_registry, "insertLeaves", org, cid, list(leaves)
        )
        indices = {
            int(e.args.leaf): int(e.args.index)
            for e in decode_events("KanonRevocationRegistry", "LeafInserted", tx.logs)
            if AsyncWeb3.to_checksum_address(e.address) == AsyncWeb3.to_checksum_address(c.revocation_registry)
        }
        return tx, indices

    async def revoke(self, signer: KanonSigner, cred_def_id: str, indices: Sequence[int]) -> TxResult:
        """Not gated on VDR or org status: issuers revoke in any status and while paused."""
        if not 1 <= len(indices) <= MAX_REVOKE:
            raise KanonWriteRejected(f"revoke takes 1 to {MAX_REVOKE} indices, got {len(indices)}")
        org, cid = self._cred_def_args(signer, cred_def_id)
        c = await self._chain.vdr(signer.vdr)
        return await self._chain.write(
            signer.account, "KanonRevocationRegistry", c.revocation_registry, "revoke", org, cid, list(indices)
        )

    async def _org_write(self, account: LocalAccount, fn: str, *args: Any) -> TxResult:
        c = await self._vdr_for_write()
        return await self._chain.write(account, "KanonOrgRegistry", c.org_registry, fn, *args)

    async def add_member(self, signer: KanonSigner, member: str) -> TxResult:
        return await self._org_write(signer.account, "addMember", uuid_to_bytes16(signer.org_uuid), member)

    async def remove_member(self, signer: KanonSigner, member: str) -> TxResult:
        return await self._org_write(signer.account, "removeMember", uuid_to_bytes16(signer.org_uuid), member)

    async def transfer_admin(self, signer: KanonSigner, new_admin: str) -> TxResult:
        """Only offers the admin role. The new admin takes it with accept_admin."""
        return await self._org_write(signer.account, "transferAdmin", uuid_to_bytes16(signer.org_uuid), new_admin)

    async def accept_admin(self, account: LocalAccount, org_uuid: str) -> TxResult:
        return await self._org_write(account, "acceptAdmin", uuid_to_bytes16(org_uuid))

    async def cancel_admin_transfer(self, signer: KanonSigner) -> TxResult:
        return await self._org_write(signer.account, "cancelAdminTransfer", uuid_to_bytes16(signer.org_uuid))

    async def pending_admin(self, org_uuid: str) -> Optional[str]:
        contracts = await self._chain.vdr(self.config.vdr)
        address = str(
            await self._read("KanonOrgRegistry", contracts.org_registry, "pendingAdminOf", uuid_to_bytes16(org_uuid))
        )
        return None if int(address, 16) == 0 else address

    async def commit_next_admin(self, signer: KanonSigner, digest: bytes) -> TxResult:
        """The next admin is a cold key outside this agent. An operator signs rotateAdmin with it offline, never here."""
        if len(digest) != 32:
            raise KanonWriteRejected("the next admin digest must be 32 bytes")
        return await self._org_write(signer.account, "commitNextAdmin", uuid_to_bytes16(signer.org_uuid), digest)

    async def next_admin_digest_of(self, org_uuid: str) -> Optional[str]:
        contracts = await self._chain.vdr(self.config.vdr)
        digest = bytes(
            await self._read("KanonOrgRegistry", contracts.org_registry, "nextAdminDigestOf", uuid_to_bytes16(org_uuid))
        )
        return None if digest == ZERO_BYTES32 else "0x" + digest.hex()

    async def accept_membership(self, account: LocalAccount, org_uuid: str) -> TxResult:
        return await self._org_write(account, "acceptMembership", uuid_to_bytes16(org_uuid))

    async def leave_org(self, account: LocalAccount) -> TxResult:
        return await self._org_write(account, "leaveOrg")


def authorization_dict(auth: Any) -> dict[str, Any]:
    return {
        "credDef": status_name(auth.credDef),
        "issuerOrg": status_name(auth.issuerOrg),
        "did": status_name(auth.did),
        "schema": status_name(auth.schema),
        "grant": status_name(auth.grant),
        "schemaOwnerOrg": status_name(auth.schemaOwnerOrg),
        "schemaKind": schema_kind_name(auth.schemaKind),
        "authorized": bool(auth.authorized),
    }
