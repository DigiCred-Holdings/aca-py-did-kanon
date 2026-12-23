from __future__ import annotations

import logging
from re import Pattern
from typing import Any, Awaitable, Optional, Sequence, TypeVar

from acapy_agent.anoncreds.base import (
    AnonCredsObjectNotFound,
    AnonCredsRegistrationError,
    AnonCredsResolutionError,
    BaseAnonCredsRegistrar,
    BaseAnonCredsResolver,
)
from acapy_agent.anoncreds.models.credential_definition import (
    CredDef,
    CredDefResult,
    CredDefState,
    GetCredDefResult,
)
from acapy_agent.anoncreds.models.revocation import (
    GetRevListResult,
    GetRevRegDefResult,
    RevList,
    RevListResult,
    RevRegDef,
    RevRegDefResult,
)
from acapy_agent.anoncreds.models.schema import (
    AnonCredsSchema,
    GetSchemaResult,
    SchemaResult,
    SchemaState,
)
from acapy_agent.anoncreds.models.schema_info import AnonCredsSchemaInfo
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.profile import Profile
from anoncreds import CredentialDefinition

from did_kanon.v2_0.client import KanonSigner
from did_kanon.v2_0.contracts.chain import TxResult
from did_kanon.v2_0.errors import KanonError, KanonNotFound
from did_kanon.v2_0.identifiers import KANON_DID_PREFIX_RE
from did_kanon.v2_0.revocation.encoding import REVOC_DEF_TYPE
from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

T = TypeVar("T")

KANON_REVOCABLE_OPTION = "kanon_revocable"
NOT_SUPPORTED = f"not supported, did:kanon uses {REVOC_DEF_TYPE} (contracts/docs/v2/REVOCATION.md)"


def _tx_metadata(tx: TxResult) -> dict[str, Any]:
    return {"tx_hash": tx.tx_hash, "block_number": tx.block_number, "block_timestamp": tx.block_timestamp}


def _native_value(model: Any, native: Any) -> dict[str, Any]:
    value: dict[str, Any] = native.to_dict()["value"] if native is not None else model.serialize()["value"]
    return {k: v for k, v in value.items() if v is not None}


class KanonAnonCredsRegistry(BaseAnonCredsResolver, BaseAnonCredsRegistrar):
    def __init__(self, service: KanonService) -> None:
        self._service = service

    @property
    def supported_identifiers_regex(self) -> Pattern[str]:
        return KANON_DID_PREFIX_RE

    async def setup(self, context: InjectionContext) -> None:
        return None

    async def _resolve(self, op: Awaitable[T]) -> T:
        try:
            return await op
        except KanonNotFound as err:
            raise AnonCredsObjectNotFound(err.message, {"error": "notFound", "message": err.message}) from err
        except KanonError as err:
            raise AnonCredsResolutionError(f"{err.code}: {err.message}") from err

    async def _register(self, op: Awaitable[T]) -> T:
        try:
            return await op
        except KanonError as err:
            raise AnonCredsRegistrationError(f"{err.code}: {err.message}") from err

    async def _signer_for(self, profile: Profile, issuer_id: str) -> KanonSigner:
        signer = await self._register(self._service.signer(profile))
        if issuer_id != signer.org_did:
            raise AnonCredsRegistrationError(
                f"issuerId {issuer_id} is not this agent's org DID {signer.org_did}, the issuer always comes from the signing org"
            )
        return signer

    async def get_schema(self, profile: Profile, schema_id: str) -> GetSchemaResult:
        r = await self._resolve(self._service.client.get_schema(schema_id))
        v = r.value
        return GetSchemaResult(
            schema=AnonCredsSchema(issuer_id=v["issuerId"], attr_names=v["attrNames"], name=v["name"], version=v["version"]),
            schema_id=schema_id,
            resolution_metadata={},
            schema_metadata=r.metadata,
        )

    async def get_schema_info_by_id(self, profile: Profile, schema_id: str) -> AnonCredsSchemaInfo:
        r = await self._resolve(self._service.client.get_schema(schema_id))
        return AnonCredsSchemaInfo(issuer_id=r.value["issuerId"], name=r.value["name"], version=r.value["version"])

    async def register_schema(
        self,
        profile: Profile,
        schema: AnonCredsSchema,
        options: Optional[dict[str, Any]] = None,
    ) -> SchemaResult:
        options = options or {}
        if options.get("governed") or options.get("kind") == "GOVERNED":
            raise AnonCredsRegistrationError(
                "governed schemas are registered by a VDR governance proposal, not by an agent"
            )
        signer = await self._signer_for(profile, schema.issuer_id)
        schema_id, tx = await self._register(
            self._service.client.register_org_schema(signer, schema.name, schema.version, list(schema.attr_names))
        )
        stored = AnonCredsSchema(
            issuer_id=signer.org_did, attr_names=list(schema.attr_names), name=schema.name, version=schema.version
        )
        return SchemaResult(
            job_id=None,
            schema_state=SchemaState(state=SchemaState.STATE_FINISHED, schema_id=schema_id, schema=stored),
            registration_metadata=_tx_metadata(tx),
            schema_metadata={},
        )

    async def get_credential_definition(self, profile: Profile, credential_definition_id: str) -> GetCredDefResult:
        r = await self._resolve(self._service.client.get_cred_def(credential_definition_id))
        return GetCredDefResult(
            credential_definition_id=credential_definition_id,
            credential_definition=CredDef.deserialize(r.value),
            resolution_metadata={},
            credential_definition_metadata=r.metadata,
        )

    async def register_credential_definition(
        self,
        profile: Profile,
        schema: GetSchemaResult,
        credential_definition: CredDef,
        options: Optional[dict[str, Any]] = None,
    ) -> CredDefResult:
        options = options or {}
        native = CredentialDefinition.load(credential_definition.serialize())
        value = _native_value(credential_definition, native)
        if options.get("support_revocation") or "revocation" in value:
            raise AnonCredsRegistrationError(
                "support_revocation is not available on did:kanon, create the cred def with "
                f"support_revocation=false and options.{KANON_REVOCABLE_OPTION}=true for KNR-2 revocation"
            )
        revocable = options.get(KANON_REVOCABLE_OPTION, False)
        if not isinstance(revocable, bool):
            raise AnonCredsRegistrationError(f"options.{KANON_REVOCABLE_OPTION} must be a boolean")
        signer = await self._signer_for(profile, credential_definition.issuer_id)
        cred_def_id, rev_reg_def_id, tx = await self._register(
            self._service.client.register_cred_def(
                signer, credential_definition.schema_id, credential_definition.tag, value, revocable
            )
        )
        stored = CredDef.deserialize(
            {
                "issuerId": signer.org_did,
                "schemaId": credential_definition.schema_id,
                "type": "CL",
                "tag": credential_definition.tag,
                "value": value,
            }
        )
        return CredDefResult(
            job_id=None,
            credential_definition_state=CredDefState(
                state=CredDefState.STATE_FINISHED, credential_definition_id=cred_def_id, credential_definition=stored
            ),
            registration_metadata=_tx_metadata(tx),
            credential_definition_metadata={"kanon": {"revRegId": rev_reg_def_id}} if rev_reg_def_id else {},
        )

    async def get_revocation_registry_definition(
        self, profile: Profile, revocation_registry_id: str
    ) -> GetRevRegDefResult:
        raise AnonCredsResolutionError(NOT_SUPPORTED)

    async def get_revocation_list(
        self,
        profile: Profile,
        revocation_registry_id: str,
        timestamp_from: Optional[int] = 0,
        timestamp_to: Optional[int] = None,
    ) -> GetRevListResult:
        raise AnonCredsResolutionError(NOT_SUPPORTED)

    async def register_revocation_registry_definition(
        self,
        profile: Profile,
        revocation_registry_definition: RevRegDef,
        options: Optional[dict[str, Any]] = None,
    ) -> RevRegDefResult:
        raise AnonCredsRegistrationError(NOT_SUPPORTED)

    async def register_revocation_list(
        self,
        profile: Profile,
        rev_reg_def: RevRegDef,
        rev_list: RevList,
        options: Optional[dict[str, Any]] = None,
    ) -> RevListResult:
        raise AnonCredsRegistrationError(NOT_SUPPORTED)

    async def update_revocation_list(
        self,
        profile: Profile,
        rev_reg_def: RevRegDef,
        prev_list: RevList,
        curr_list: RevList,
        revoked: Sequence[int],
        options: Optional[dict[str, Any]] = None,
    ) -> RevListResult:
        raise AnonCredsRegistrationError(NOT_SUPPORTED)
