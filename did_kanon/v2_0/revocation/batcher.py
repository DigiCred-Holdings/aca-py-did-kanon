"""Single writer per (profile, cred def) for KNR-2 leaf inserts and revokes (REVOCATION.md section 5)."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any, Optional, Sequence

from acapy_agent.core.profile import Profile

from did_kanon.v2_0.errors import KanonContractError, KanonError, KanonNotFound, KanonWriteRejected
from did_kanon.v2_0.revocation.encoding import DEPTH, MAX_INSERT, MAX_REVOKE
from did_kanon.v2_0.revocation.notify import notify_holder
from did_kanon.v2_0.revocation.records import ErrorKind, KanonLeafRecord

if TYPE_CHECKING:
    from did_kanon.v2_0.service import KanonService

LOGGER = logging.getLogger(__name__)

WEBHOOK_EVENT = "acapy::webhook::kanon_revocation"
FLUSH_AT = MAX_INSERT
MAX_BACKOFF_S = 300.0
BLOCKED = "insert unconfirmed and writes refused, retry the revoke"
CAPACITY = 1 << DEPTH
REGISTRY_FULL = "revocation registry full, create a new cred def"
FINAL_STATUSES = ("REVOKED", "ARCHIVED")
ISSUER_LAYERS = ("issuerOrg", "did", "credDef")
_STATUS_REVERTS = ("OrgNotApproved", "DidNotApproved", "CredDefNotApproved")

Key = tuple[str, str]


def unusable_layers(auth: dict[str, Any]) -> list[str]:
    """Layers that stop new credentials for good: an issuer layer REVOKED or ARCHIVED, or a schema or schema owner
    org REVOKED, which makes `authorization` false forever. An ARCHIVED schema layer still verifies."""
    final = [part for part in ISSUER_LAYERS if auth[part] in FINAL_STATUSES]
    final += [part for part in ("schema", "schemaOwnerOrg") if auth[part] == "REVOKED"]
    return [f"{part} is {auth[part]}" for part in final]


async def emit(profile: Profile, event: str, payload: dict[str, Any]) -> None:
    await profile.notify(WEBHOOK_EVENT, {"event": f"kanon::revocation::{event}", **payload})


class KanonLeafBatcher:
    def __init__(self, service: "KanonService", interval_s: float, flush_at: int = FLUSH_AT) -> None:
        self._service = service
        self._interval_s = interval_s
        self._flush_at = flush_at
        self._locks: dict[Key, asyncio.Lock] = {}
        self._wake: dict[Key, asyncio.Event] = {}
        self._pending: dict[Key, int] = {}
        self._tasks: dict[Key, asyncio.Task[None]] = {}
        self._flushing: dict[Key, asyncio.Lock] = {}

    def lock(self, profile: Profile, cred_def_id: str) -> asyncio.Lock:
        return self._locks.setdefault((profile.name, cred_def_id), asyncio.Lock())

    def enqueue(self, profile: Profile, cred_def_id: str) -> None:
        key = (profile.name, cred_def_id)
        self._pending[key] = self._pending.get(key, 0) + 1
        wake = self._wake.setdefault(key, asyncio.Event())
        if self._pending[key] >= self._flush_at:
            wake.set()
        if key not in self._tasks:
            self._tasks[key] = asyncio.create_task(self._run(key, profile, cred_def_id))

    async def close(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self, key: Key, profile: Profile, cred_def_id: str) -> None:
        """Flushes every interval, or early at FLUSH_AT queued leaves. After a failed insert it backs off,
        doubling up to MAX_BACKOFF_S and ignoring early wakes, until an insert lands."""
        wake = self._wake[key]
        delay = self._interval_s
        backing_off = False
        try:
            while True:
                if backing_off:
                    await asyncio.sleep(delay)
                else:
                    try:
                        await asyncio.wait_for(wake.wait(), delay)
                    except TimeoutError:
                        pass
                wake.clear()
                self._pending[key] = 0
                try:
                    left, failed = await self._flush(profile, cred_def_id)
                except Exception:
                    LOGGER.exception("did:kanon: flush for %s failed", cred_def_id)
                    left, failed = 1, True
                # `left` is counted before the unlocked insert, so a leaf queued during it shows only in _pending.
                if left == 0 and not failed and self._pending[key] == 0:
                    return
                backing_off = failed
                delay = min(delay * 2, MAX_BACKOFF_S) if failed else self._interval_s
        finally:
            self._tasks.pop(key, None)

    async def flush(self, profile: Profile, cred_def_id: str) -> int:
        left, _failed = await self._flush(profile, cred_def_id)
        return left

    async def _flush(self, profile: Profile, cred_def_id: str) -> tuple[int, bool]:
        """Insert up to MAX_INSERT queued leaves. Returns how many stay queued, counting at most one past the batch,
        and whether the insert failed.

        Each record is flagged insert_unconfirmed under the cred def lock before the insert is sent, so a crash,
        a cancel or an error after the send, and a revoke while the insert is in flight, find it on chain
        (REVOCATION.md section 5). The lock is not held across the send and receipt wait, so issuance and revokes
        of this cred def do not queue behind it. Only one flush per cred def runs at a time.
        """
        key = (profile.name, cred_def_id)
        async with self._flushing.setdefault(key, asyncio.Lock()):
            async with self.lock(profile, cred_def_id):
                async with profile.session() as session:
                    queued = await KanonLeafRecord.query(
                        session, limit=MAX_INSERT + 1, cred_def_id=cred_def_id, state="queued"
                    )
                head = queued[:MAX_INSERT]
                batch, newly_flagged = await self._mark_unconfirmed(profile, head)
            rest = len(queued) - len(head)
            if not batch:
                return rest, False
            newly = {r.cred_ex_id for r in newly_flagged}
            try:
                dropped = await self._insert(profile, cred_def_id, batch, newly)
            except Exception as err:
                refused = isinstance(err, (KanonContractError, KanonWriteRejected))
                if refused and await self._final(cred_def_id, err):
                    if await self._fail(profile, cred_def_id, batch, newly, err):
                        return rest, False
                LOGGER.warning("did:kanon: insertLeaves for %s failed, retrying later: %s", cred_def_id, err)
                async with self.lock(profile, cred_def_id):
                    if refused:
                        # Refused before the send or reverted on chain, so these leaves are not on chain.
                        await self._unflag(profile, newly_flagged)
                    await self._note_failure(profile, batch, err, "refused" if refused else "transient")
                return len(batch) + rest, True
            return dropped + rest, False

    async def _insert(
        self, profile: Profile, cred_def_id: str, batch: Sequence[KanonLeafRecord], newly: set[str]
    ) -> int:
        """Returns how many leaves were left out because the registry has no room for them."""
        client = self._service.client
        signer = await self._service.signer(profile)
        pending = {int(str(r.leaf)): r for r in batch}
        dropped: list[KanonLeafRecord] = []
        while pending:
            try:
                tx, indices = await client.insert_leaves(signer, cred_def_id, list(pending))
            except KanonContractError as err:
                if err.error_name == "RegistryFull" and err.revert is not None:
                    room = CAPACITY - int(err.revert.args[0])
                    if 0 < room < len(pending):
                        left_out = list(pending.values())[room:]
                        pending = dict(list(pending.items())[:room])
                        async with self.lock(profile, cred_def_id):
                            await self._unflag(profile, [r for r in left_out if r.cred_ex_id in newly])
                        dropped.extend(left_out)
                        continue
                if err.error_name != "DuplicateLeaf" or err.revert is None:
                    raise
                leaf, index = (int(a) for a in err.revert.args)
                # Never read entryAt here: an unpinned read can lag the node that reverted and miss the leaf.
                await self._settle(profile, cred_def_id, pending.pop(leaf), index, None)
                continue
            for leaf, record in pending.items():
                await self._settle(profile, cred_def_id, record, indices[leaf], tx.tx_hash)
            pending = {}
        return len(dropped)

    async def _mark_unconfirmed(
        self, profile: Profile, batch: Sequence[KanonLeafRecord]
    ) -> tuple[list[KanonLeafRecord], list[KanonLeafRecord]]:
        """Re-read the batch, flag it before the send, and return (still queued, flagged now)."""
        still: list[KanonLeafRecord] = []
        flagged: list[KanonLeafRecord] = []
        async with profile.session() as session:
            for record in batch:
                fresh = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
                if fresh is None or fresh.state != "queued" or fresh.leaf is None:
                    continue
                if not fresh.insert_unconfirmed:
                    fresh.insert_unconfirmed = True
                    await fresh.save(session)
                    flagged.append(fresh)
                still.append(fresh)
        return still, flagged

    async def _unflag(self, profile: Profile, records: Sequence[KanonLeafRecord]) -> None:
        async with profile.session() as session:
            for record in records:
                fresh = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
                if fresh is not None and fresh.state == "queued" and fresh.insert_unconfirmed:
                    fresh.insert_unconfirmed = False
                    await fresh.save(session)

    async def _note_failure(
        self, profile: Profile, records: Sequence[KanonLeafRecord], err: Exception, kind: ErrorKind
    ) -> None:
        error = f"leaf insert {'refused' if kind == 'refused' else 'failed'}, retrying: {err}"
        async with profile.session() as session:
            for record in records:
                fresh = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
                if fresh is not None and fresh.state == "queued" and (fresh.error, fresh.error_kind) != (error, kind):
                    fresh.error, fresh.error_kind = error, kind
                    await fresh.save(session)

    async def _final(self, cred_def_id: str, err: Exception) -> bool:
        """Whether no later insert of this cred def can succeed, or no inserted leaf could ever verify. A status
        refusal is final only once a layer is unusable for good (`unusable_layers`), since SUSPENDED can be lifted."""
        name = err.error_name if isinstance(err, KanonContractError) else None
        if name in ("RegistryFull", "NotRevocable"):
            return True
        if name not in _STATUS_REVERTS:
            return False
        try:
            auth = (await self._service.client.cred_def_authorization(cred_def_id))["authorization"]
        except KanonError:
            return False
        return bool(unusable_layers(auth))

    async def _fail(
        self, profile: Profile, cred_def_id: str, batch: Sequence[KanonLeafRecord], newly: set[str], err: Exception
    ) -> bool:
        """Mark the batch failed for good. A leaf flagged by an earlier send may be on chain, so it is looked up
        first. Returns False when that lookup fails, and the batch stays queued."""
        client = self._service.client
        landed: dict[str, int] = {}
        try:
            for record in batch:
                if record.cred_ex_id not in newly:
                    index = await client.leaf_index_of(cred_def_id, int(str(record.leaf)))
                    if index is not None:
                        landed[record.cred_ex_id] = index
        except KanonError:
            return False
        for record in batch:
            if record.cred_ex_id in landed:
                await self._settle(profile, cred_def_id, record, landed[record.cred_ex_id], None)
        if isinstance(err, KanonContractError) and err.error_name == "RegistryFull":
            reason = REGISTRY_FULL
        else:
            reason = f"leaf insert refused for good, this credential can never pass a Kanon verifier: {err}"
        failed: list[str] = []
        async with self.lock(profile, cred_def_id):
            async with profile.session() as session:
                for record in batch:
                    fresh = await KanonLeafRecord.retrieve(session, record.cred_ex_id)
                    if fresh is None or fresh.state != "queued" or fresh.cred_ex_id in landed:
                        continue
                    fresh.state, fresh.error, fresh.error_kind = "failed", reason, "refused"
                    fresh.insert_unconfirmed = fresh.cred_ex_id not in newly
                    await fresh.save(session)
                    failed.append(fresh.cred_ex_id)
        LOGGER.error("did:kanon: %d leaves of %s failed for good: %s", len(failed), cred_def_id, err)
        for cred_ex_id in failed:
            await emit(profile, "failed", {"cred_ex_id": cred_ex_id, "error": reason})
        return True

    async def _resolve_unconfirmed(
        self, profile: Profile, cred_def_id: str, records: Sequence[KanonLeafRecord]
    ) -> tuple[list[KanonLeafRecord], list[KanonLeafRecord]]:
        """Index the leaves an insert may have put on chain, so revoke can reach them. Returns (on chain, blocked).

        Every record gets a leafIndexOf read. A flagged leaf not found yet may still sit in a pending insert, so it
        is inserted here: the pending tx mines first (lower nonce) and this one hits DuplicateLeaf, or the pending
        one was dropped and this one lands. Any other refusal or revert leaves the flagged leaves blocked after one
        more leafIndexOf read: the pending insert may have landed in the same block, or may land after a
        reinstatement or unpause, so only a later revoke can tell.
        """
        client = self._service.client
        resolved: list[KanonLeafRecord] = []
        absent: dict[int, KanonLeafRecord] = {}
        for record in records:
            leaf = int(str(record.leaf))
            index = await client.leaf_index_of(cred_def_id, leaf)
            if index is not None:
                record.index = index
                resolved.append(record)
            elif record.insert_unconfirmed:
                absent[leaf] = record
        if not absent:
            return resolved, []
        try:
            signer = await self._service.signer(profile)
            while absent:
                try:
                    tx, indices = await client.insert_leaves(signer, cred_def_id, list(absent))
                except KanonContractError as err:
                    if err.error_name != "DuplicateLeaf" or err.revert is None:
                        LOGGER.warning("did:kanon: inserts refused for %s (%s), rechecking unconfirmed leaves", cred_def_id, err.message)
                        for leaf, record in list(absent.items()):
                            index = await client.leaf_index_of(cred_def_id, leaf)
                            if index is not None:
                                record.index = index
                                resolved.append(absent.pop(leaf))
                        return resolved, list(absent.values())
                    leaf, index = (int(a) for a in err.revert.args)
                    record = absent.pop(leaf)
                    record.index = index
                    resolved.append(record)
                    continue
                for leaf, record in absent.items():
                    record.index = indices[leaf]
                    record.txs.append(tx.tx_hash)
                    resolved.append(record)
                absent = {}
        except KanonWriteRejected as err:
            LOGGER.warning("did:kanon: unconfirmed leaves of %s cannot be resolved now: %s", cred_def_id, err.message)
            return resolved, list(absent.values())
        return resolved, []

    async def _settle(
        self,
        profile: Profile,
        cred_def_id: str,
        record: KanonLeafRecord,
        index: int,
        tx_hash: Optional[str],
    ) -> None:
        """Store where a leaf landed. Never turns a revoked record active: a revoke that raced the insert
        (another process, or a revoke while the receipt was outstanding) gets the new index revoked now.
        A revoke of a leaf that is already revoked is a no-op on chain."""
        async with self.lock(profile, cred_def_id):
            await self._settle_locked(profile, cred_def_id, record, index, tx_hash)

    async def _settle_locked(
        self, profile: Profile, cred_def_id: str, record: KanonLeafRecord, index: int, tx_hash: Optional[str]
    ) -> None:
        async with profile.session() as session:
            fresh = await KanonLeafRecord.retrieve(session, record.cred_ex_id) or record
        if fresh.state == "revoked" and fresh.index == index and not fresh.insert_unconfirmed:
            return
        if tx_hash:
            fresh.txs.append(tx_hash)
        fresh.index, fresh.insert_unconfirmed = index, False
        if fresh.state != "revoked":
            fresh.state, fresh.error, fresh.error_kind = "active", None, None
            async with profile.session() as session:
                await fresh.save(session)
            await emit(profile, "registered", {"cred_ex_id": fresh.cred_ex_id, "index": index, "tx": tx_hash})
            return
        fresh.error, fresh.error_kind = "the leaf landed after the revoke, revoking it", None
        async with profile.session() as session:
            await fresh.save(session)
        try:
            fresh.txs.extend(await self._send_revoke(profile, cred_def_id, [index]))
            fresh.error = None
        except KanonError as err:
            LOGGER.error("did:kanon: revoke of late leaf %s of %s failed: %s", index, cred_def_id, err.message)
            fresh.error = f"the leaf landed after the revoke and its revoke failed, retry the revoke: {err.message}"
            await emit(profile, "failed", {"cred_ex_id": fresh.cred_ex_id, "error": fresh.error})
        async with profile.session() as session:
            await fresh.save(session)
        await notify_holder(profile, fresh)

    async def revoke_cred_exs(self, profile: Profile, cred_ex_ids: Sequence[str]) -> list[KanonLeafRecord]:
        async with profile.session() as session:
            found = [await KanonLeafRecord.retrieve(session, i) for i in cred_ex_ids]
        missing = [i for i, r in zip(cred_ex_ids, found) if r is None]
        if missing:
            raise KanonNotFound(f"no Kanon revocation record for cred_ex_id {', '.join(missing)}")
        by_cred_def: dict[str, list[str]] = {}
        for record in found:
            assert record is not None
            by_cred_def.setdefault(record.cred_def_id, []).append(record.cred_ex_id)
        out: list[KanonLeafRecord] = []
        for cred_def_id, ids in by_cred_def.items():
            async with self.lock(profile, cred_def_id):
                records = await self._revoke_group(profile, cred_def_id, ids)
            for record in records:
                await notify_holder(profile, record)
            out.extend(records)
        return out

    async def _revoke_group(self, profile: Profile, cred_def_id: str, ids: Sequence[str]) -> list[KanonLeafRecord]:
        client = self._service.client
        async with profile.session() as session:
            records = [r for r in [await KanonLeafRecord.retrieve(session, i) for i in ids] if r is not None]
        # Any queued leaf may be on chain (another writer, or an insert from before a restart), and a revoked
        # one that was blocked or raced an insert may still be live, so both are looked up, not trusted.
        unsure = [
            r
            for r in records
            if r.leaf is not None
            and r.index is None
            and (r.state == "queued" or (r.state in ("revoked", "failed") and r.insert_unconfirmed))
        ]
        on_chain, blocked = await self._resolve_unconfirmed(profile, cred_def_id, unsure)
        late = [r for r in records if r.state == "revoked" and r.index is not None and r not in on_chain]
        for record in late:
            entry = await client.entry_at(cred_def_id, int(str(record.index)))
            if entry is None or entry.revoked_at is None:
                on_chain.append(record)
        async with profile.session() as session:
            for record in records:
                if record in blocked:
                    record.state, record.error, record.error_kind = "revoked", BLOCKED, "refused"
                    await record.save(session)
                elif record not in on_chain and (
                    record.state in ("committed", "unbound", "queued", "failed") or record in unsure
                ):
                    record.state, record.insert_unconfirmed, record.error, record.error_kind = "revoked", False, None, None
                    await record.save(session)
        to_send = [r for r in records if (r.state == "active" or r in on_chain) and r.index is not None]
        txs = await self._send_revoke(profile, cred_def_id, [int(str(r.index)) for r in to_send])
        async with profile.session() as session:
            for record in to_send:
                record.state, record.insert_unconfirmed, record.error, record.error_kind = "revoked", False, None, None
                record.txs.extend(txs)
                await record.save(session)
        return records

    async def revoke_indices(self, profile: Profile, cred_def_id: str, indices: Sequence[int]) -> list[str]:
        if not indices or any(isinstance(i, bool) or not isinstance(i, int) or i < 0 for i in indices):
            raise KanonWriteRejected("indices must be a non-empty list of leaf indices")
        revoked: list[KanonLeafRecord] = []
        async with self.lock(profile, cred_def_id):
            txs = await self._send_revoke(profile, cred_def_id, indices)
            async with profile.session() as session:
                for index in indices:
                    for record in await KanonLeafRecord.query(session, cred_def_id=cred_def_id, index=str(index)):
                        record.state = "revoked"
                        record.txs.extend(txs)
                        await record.save(session)
                        revoked.append(record)
        for record in revoked:
            await notify_holder(profile, record)
        return txs

    async def _send_revoke(self, profile: Profile, cred_def_id: str, indices: Sequence[int]) -> list[str]:
        if not indices:
            return []
        signer = await self._service.signer(profile)
        unique = sorted(set(indices))
        txs: list[str] = []
        for start in range(0, len(unique), MAX_REVOKE):
            tx = await self._service.client.revoke(signer, cred_def_id, unique[start : start + MAX_REVOKE])
            txs.append(tx.tx_hash)
        return txs
