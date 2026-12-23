from __future__ import annotations

from re import Pattern
from typing import Any, Optional, Sequence, Union

from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.profile import Profile
from acapy_agent.resolver.base import (
    BaseDIDResolver,
    DIDMethodNotSupported,
    DIDNotFound,
    ResolverError,
    ResolverType,
)
from pydid import DID

from did_kanon.v2_0.errors import KanonError, KanonInvalidId, KanonNotFound
from did_kanon.v2_0.identifiers import KANON_DID_PREFIX_RE
from did_kanon.v2_0.service import KanonService


class KanonResolverError(ResolverError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class KanonDidNotFound(DIDNotFound):
    code = "notFound"


class KanonDIDResolver(BaseDIDResolver):
    def __init__(self, service: KanonService) -> None:
        super().__init__(ResolverType.NATIVE)
        self._service = service

    @property
    def supported_did_regex(self) -> Pattern[str]:
        return KANON_DID_PREFIX_RE

    async def setup(self, context: InjectionContext) -> None:
        return None

    async def resolve(
        self,
        profile: Profile,
        did: Union[str, DID],
        service_accept: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        # Skips the base class cache: ACA-Py pops document_metadata off the cached dict, and status must stay fresh.
        did = str(did)
        if not await self.supports(profile, did):
            raise DIDMethodNotSupported(f"{type(self).__name__} does not support {did}")
        return await self._resolve(profile, did, service_accept)

    async def _resolve(
        self,
        profile: Profile,
        did: str,
        service_accept: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        try:
            resolved = await self._service.client.resolve_did(did)
        except KanonInvalidId as err:
            raise KanonResolverError("invalidDid", err.message) from err
        except KanonNotFound as err:
            raise KanonDidNotFound(err.message) from err
        except KanonError as err:
            raise KanonResolverError("internalError", err.message) from err
        document: dict[str, Any] = dict(resolved.value)
        document["document_metadata"] = resolved.metadata
        return document
