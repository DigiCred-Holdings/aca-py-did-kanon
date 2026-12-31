"""Issuer side KNR-2 capture (REVOCATION.md section 5 steps 2 and 3).

ACA-Py strips the request-received and credential-issued event payloads to the webhook keys unless
debug.webhooks is set, so there is no cred_request or cred_issue in them (see
tests/v2/unit/revocation/test_request_received_payload.py). The listener takes the exchange record
that V20CredManager.receive_request and issue_credential return instead, before the credential goes
out, which also never depends on the record still being stored when auto-remove is on.

Every chain read happens before the original issue_credential runs (`prepare_issue`). A read that still fails
after a few short retries blocks issuance with a V20CredManagerError, so ACA-Py abandons the exchange with the
reason and sends the holder a problem report. Nothing after the credential is built needs the chain, so a
credential never goes out without its leaf record.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Optional

from acapy_agent.core.profile import Profile
from acapy_agent.protocols.issue_credential.v2_0.messages.cred_format import V20CredFormat
from acapy_agent.protocols.issue_credential.v2_0.models.cred_ex_record import V20CredExRecord

from acapy_agent.storage.error import StorageNotFoundError

from did_kanon.v2_0.errors import KanonError, KanonInternalError, KanonWriteRejected
from did_kanon.v2_0.identifiers import parse_object_id, uuid_to_bytes16
from did_kanon.v2_0.revocation.batcher import (
    CAPACITY,
    ISSUER_LAYERS,
    REGISTRY_FULL,
    KanonLeafBatcher,
    emit,
    unusable_layers,
)
from did_kanon.v2_0.revocation.encoding import (
    KanonUnbindable,
    attribute_felts,
    cred_def_felt,
    holder_commitment,
    leaf_hash,
    slots,
)
from did_kanon.v2_0.revocation.records import KanonLeafRecord

if TYPE_CHECKING:
    from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

_PATCH_FLAG = "_kanon_knr2"
# A queued backlog can only fill a registry that is nearly full, so the backlog is counted only then.
_BACKLOG_WINDOW = 1 << 16
PREPARE_RETRY_DELAYS_S = (1.0, 2.0)
REVOKED = "the credential is revoked, so it is not issued"


def _attachment(message: Any) -> Optional[dict[str, Any]]:
    if message is None:
        return None
    for fmt in (V20CredFormat.Format.ANONCREDS, V20CredFormat.Format.INDY):
        data = message.attachment(fmt)
        if data:
            out: dict[str, Any] = data
            return out
    return None


def _is_kanon(cred_def_id: Any) -> bool:
    return isinstance(cred_def_id, str) and cred_def_id.startswith("did:kanon:")


def _cred_def_ids(record: V20CredExRecord) -> tuple[Any, Any]:
    """(offer cred_def_id, request cred_def_id). ACA-Py issues under the offer's, whatever the request says."""
    offer, request = _attachment(record.cred_offer), _attachment(record.cred_request)
    return (offer or {}).get("cred_def_id"), (request or {}).get("cred_def_id")


class KanonRevocationListener:
    def __init__(self, service: "KanonService", batcher: KanonLeafBatcher) -> None:
        self._service = service
        self._batcher = batcher
        self._resumed: set[str] = set()

    async def _revocable(self, cred_def_id: Any) -> bool:
        if not _is_kanon(cred_def_id):
            return False
        return await self._service.client.revocation_of(cred_def_id) is not None

    async def ensure_resumed(self, profile: Profile) -> None:
        if profile.name not in self._resumed:
            await self.resume(profile)

    async def resume(self, profile: Profile) -> dict[str, int]:
        """Pick up what a restart or a dead batcher task left: queue every cred def with queued leaves, and build
        the leaf of a committed record whose credential went out before on_credential_issued ran."""
        self._resumed.add(profile.name)
        async with profile.session() as session:
            queued = await KanonLeafRecord.query(session, state="queued")
            committed = await KanonLeafRecord.query(session, state="committed")
        rebuilt = 0
        for leaf_record in committed:
            if leaf_record.attr_names is None:
                continue
            try:
                async with profile.session() as session:
                    cred_ex = await V20CredExRecord.retrieve_by_id(session, leaf_record.cred_ex_id)
            except StorageNotFoundError:
                await self._exchange_gone(profile, leaf_record)
                continue
            if cred_ex.cred_issue is not None:
                await self.on_credential_issued(profile, cred_ex)
                rebuilt += 1
        cred_defs = sorted({r.cred_def_id for r in queued})
        for cred_def_id in cred_defs:
            self._batcher.enqueue(profile, cred_def_id)
        if queued or rebuilt:
            LOGGER.info("did:kanon: resumed %d queued leaves in %d cred defs, rebuilt %d", len(queued), len(cred_defs), rebuilt)
        return {"queued": len(queued), "cred_defs": len(cred_defs), "rebuilt": rebuilt}

    async def _exchange_gone(self, profile: Profile, leaf_record: KanonLeafRecord) -> None:
        # attr_names is set by prepare_issue, so the credential may have gone out before the exchange was removed.
        async with self._batcher.lock(profile, leaf_record.cred_def_id), profile.session() as session:
            fresh = await KanonLeafRecord.retrieve(session, leaf_record.cred_ex_id)
            if fresh is None or fresh.state != "committed" or fresh.error is not None:
                return
            fresh.error = (
                "the credential exchange is gone, so the leaf cannot be built. "
                "If the credential was issued, it has no leaf and cannot be revoked"
            )
            await fresh.save(session)
        LOGGER.warning("did:kanon: KNR-2 leaf of %s cannot be built: %s", fresh.cred_ex_id, fresh.error)
        await emit(profile, "failed", {"cred_ex_id": fresh.cred_ex_id, "error": fresh.error})

    async def on_request_received(self, profile: Profile, record: V20CredExRecord) -> None:
        await self._capture(profile, record)

    async def prepare_issue(self, profile: Profile, record: V20CredExRecord) -> None:
        """Runs before the credential is built. Raises KanonError when the chain cannot be read, when the
        issuer can no longer issue under the cred def, or when the credential is already revoked."""
        cred_def_id, _requested = _cred_def_ids(record)
        if _is_kanon(cred_def_id):
            await self._check_standing(cred_def_id)
        leaf_record = await self._capture(profile, record)
        if leaf_record is not None and leaf_record.state == "revoked":
            raise KanonWriteRejected(REVOKED)
        if leaf_record is None or leaf_record.state != "committed" or leaf_record.attr_names is not None:
            return
        await self._check_room(profile, leaf_record.cred_def_id)
        attr_names = list(await self._service.client.cred_def_attr_names(leaf_record.cred_def_id))
        # A revoke can land during the reads above, and saving the record read before them would undo it.
        async with self._batcher.lock(profile, leaf_record.cred_def_id), profile.session() as session:
            fresh = await KanonLeafRecord.retrieve(session, leaf_record.cred_ex_id)
            if fresh is not None and fresh.state == "revoked":
                raise KanonWriteRejected(REVOKED)
            if fresh is not None and fresh.state == "committed":
                fresh.attr_names = attr_names
                await fresh.save(session)

    async def _check_standing(self, cred_def_id: str) -> None:
        """Under a revocable cred def a SUSPENDED org, DID or cred def still issues, and its leaf waits for
        reinstatement (DD-036). A non-revocable credential has no leaf to hold it back, so it needs all three APPROVED."""
        client = self._service.client
        state = await client.cred_def_authorization(cred_def_id)
        if not state["vdrActive"]:
            raise KanonWriteRejected(f"VDR {state['vdr']} is not active")
        auth = state["authorization"]
        refused = unusable_layers(auth)
        if not refused:
            pending = [f"{part} is {auth[part]}" for part in ISSUER_LAYERS if auth[part] != "APPROVED"]
            if pending and not await self._revocable(cred_def_id):
                refused = pending
        if refused:
            raise KanonWriteRejected(f"{cred_def_id} can no longer issue: {', '.join(refused)}")
        parsed = parse_object_id(cred_def_id)
        assert parsed is not None
        org = await client.get_org(parsed.org_uuid, vdr=parsed.vdr)
        if not org["capabilities"]["canIssue"]:
            raise KanonWriteRejected(f"{cred_def_id} can no longer issue: the issuer org lacks canIssue")

    async def _check_room(self, profile: Profile, cred_def_id: str) -> None:
        room = CAPACITY - int((await self._service.client.registry_of(cred_def_id))["nextIndex"])
        if 0 < room <= _BACKLOG_WINDOW:
            async with profile.session() as session:
                room -= len(await KanonLeafRecord.query(session, limit=room, cred_def_id=cred_def_id, state="queued"))
        if room <= 0:
            raise KanonWriteRejected(REGISTRY_FULL)

    async def _capture(self, profile: Profile, record: V20CredExRecord) -> Optional[KanonLeafRecord]:
        request = _attachment(record.cred_request)
        cred_def_id, requested = _cred_def_ids(record)
        if request is None or not _is_kanon(cred_def_id):
            return None
        async with profile.session() as session:
            existing = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
        if existing is not None:
            return existing
        if not await self._revocable(cred_def_id):
            return None
        if requested != cred_def_id:
            raise KanonWriteRejected(f"credential request names cred def {requested!r}, the offer {cred_def_id}")
        commitment = holder_commitment(request.get("entropy"))
        leaf_record = KanonLeafRecord(
            cred_ex_id=record.cred_ex_id,
            connection_id=record.connection_id,
            cred_def_id=cred_def_id,
            commitment=str(commitment) if commitment is not None else None,
            state="committed" if commitment is not None else "unbound",
        )
        async with profile.session() as session:
            await leaf_record.save(session)
        if commitment is None:
            await emit(
                profile,
                "unbound",
                {"cred_ex_id": record.cred_ex_id, "connection_id": record.connection_id, "cred_def_id": cred_def_id},
            )
        return leaf_record

    async def on_credential_issued(self, profile: Profile, record: V20CredExRecord) -> None:
        credential = _attachment(record.cred_issue)
        if credential is None:
            return
        cred_def_id = credential.get("cred_def_id")
        if not isinstance(cred_def_id, str):
            return
        async with self._batcher.lock(profile, cred_def_id):
            async with profile.session() as session:
                leaf_record = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
            if leaf_record is None or leaf_record.state != "committed" or leaf_record.cred_def_id != cred_def_id:
                return
            parsed = parse_object_id(cred_def_id)
            assert parsed is not None
            felt = cred_def_felt(uuid_to_bytes16(parsed.org_uuid), uuid_to_bytes16(parsed.object_uuid))
            try:
                if leaf_record.attr_names is None:
                    raise KanonUnbindable("the schema attribute names were not read before issue")
                attrs = attribute_felts(slots(leaf_record.attr_names), credential["values"])
            except (KanonUnbindable, KeyError, TypeError) as err:
                leaf_record.error = f"cannot build the leaf: {err}"
            else:
                leaf_record.leaf = str(leaf_hash(felt, attrs, int(str(leaf_record.commitment))))
                leaf_record.state = "queued"
            async with profile.session() as session:
                await leaf_record.save(session)
        if leaf_record.state == "queued":
            self._batcher.enqueue(profile, cred_def_id)
        elif leaf_record.error:
            await emit(profile, "failed", {"cred_ex_id": record.cred_ex_id, "error": leaf_record.error})


async def _guarded(step: str, call: Awaitable[None]) -> None:
    try:
        await call
    except Exception:
        LOGGER.exception("did:kanon: KNR-2 %s failed, issuance continues without a Kanon leaf", step)


async def _prepare_with_retries(listener: KanonRevocationListener, profile: Profile, record: V20CredExRecord) -> None:
    """Retries a failed chain read a few times, so a short RPC blip does not abandon the exchange."""
    for delay in PREPARE_RETRY_DELAYS_S:
        try:
            await listener.prepare_issue(profile, record)
            return
        except KanonInternalError as err:
            LOGGER.info("did:kanon: KNR-2 pre-issue read for %s failed, retrying: %s", record.cred_ex_id, err.message)
        await asyncio.sleep(delay)
    await listener.prepare_issue(profile, record)


def install_issuer_hooks(listener_of: Callable[[Profile], Optional[KanonRevocationListener]]) -> None:
    from acapy_agent.protocols.issue_credential.v2_0.manager import V20CredManager, V20CredManagerError

    if getattr(V20CredManager.receive_request, _PATCH_FLAG, False):
        return
    original_receive = V20CredManager.receive_request
    original_issue = V20CredManager.issue_credential

    async def receive_request(self: V20CredManager, *args: Any, **kwargs: Any) -> V20CredExRecord:
        record = await original_receive(self, *args, **kwargs)
        listener = listener_of(self.profile)
        if listener is not None:
            await _guarded("resume", listener.ensure_resumed(self.profile))
            await _guarded("request-received", listener.on_request_received(self.profile, record))
        return record

    async def issue_credential(self: V20CredManager, *args: Any, **kwargs: Any) -> Any:
        listener = listener_of(self.profile)
        record = args[0] if args else kwargs.get("cred_ex_record")
        if listener is not None and isinstance(record, V20CredExRecord):
            await _guarded("resume", listener.ensure_resumed(self.profile))
            try:
                await _prepare_with_retries(listener, self.profile, record)
            except Exception as err:
                # Only a did:kanon exchange reaches code that can raise, and its credential must not go out
                # without a leaf record, whatever the error type.
                failure = err if isinstance(err, KanonError) else KanonInternalError(f"{type(err).__name__}: {err}")
                LOGGER.warning(
                    "did:kanon: KNR-2 pre-issue check failed, credential %s not issued: %s", record.cred_ex_id, failure.message
                )
                await emit(self.profile, "failed", {"cred_ex_id": record.cred_ex_id, "error": failure.message})
                # The ACA-Py request handler and the issue route catch this error type only: they store the
                # exchange abandoned with the reason and send the holder an issuance-abandoned problem report.
                raise V20CredManagerError(f"did:kanon pre-issue check failed: {failure.message}") from err
        result = await original_issue(self, *args, **kwargs)
        if listener is not None:
            await _guarded("credential-issued", listener.on_credential_issued(self.profile, result[0]))
        return result

    setattr(receive_request, _PATCH_FLAG, True)
    V20CredManager.receive_request = receive_request
    V20CredManager.issue_credential = issue_credential
