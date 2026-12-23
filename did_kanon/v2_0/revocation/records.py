from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Literal, Optional

from acapy_agent.core.profile import ProfileSession
from acapy_agent.storage.base import BaseStorage
from acapy_agent.storage.error import StorageNotFoundError
from acapy_agent.storage.record import StorageRecord

LeafState = Literal["committed", "unbound", "queued", "active", "revoked", "failed"]
ErrorKind = Literal["refused", "transient"]

RECORD_TYPE = "kanon_leaf_v2"


@dataclass
class KanonLeafRecord:
    cred_ex_id: str
    cred_def_id: str
    state: LeafState
    connection_id: Optional[str] = None
    commitment: Optional[str] = None
    leaf: Optional[str] = None
    index: Optional[int] = None
    txs: list[str] = field(default_factory=list)
    error: Optional[str] = None
    # "refused": the chain or the client refused the write. "transient": an RPC error, the write may have landed.
    error_kind: Optional[ErrorKind] = None
    # An insertLeaves for this leaf was sent but not confirmed (lost receipt), so it may be on chain.
    insert_unconfirmed: bool = False
    attr_names: Optional[list[str]] = None

    def _storage(self) -> StorageRecord:
        tags = {"cred_def_id": self.cred_def_id, "state": self.state}
        if self.index is not None:
            tags["index"] = str(self.index)
        return StorageRecord(RECORD_TYPE, json.dumps(asdict(self)), tags, self.cred_ex_id)

    def serialize(self) -> dict[str, Any]:
        return asdict(self)

    async def save(self, session: ProfileSession) -> None:
        storage = session.inject(BaseStorage)
        record = self._storage()
        try:
            existing = await storage.get_record(RECORD_TYPE, self.cred_ex_id)
        except StorageNotFoundError:
            await storage.add_record(record)
            return
        await storage.update_record(existing, record.value, record.tags)

    @classmethod
    def _load(cls, record: StorageRecord) -> "KanonLeafRecord":
        # Drop fields a newer build added, so rolling the agent image back does not break every stored record.
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in json.loads(record.value).items() if k in known})

    @classmethod
    async def retrieve(cls, session: ProfileSession, cred_ex_id: str) -> Optional["KanonLeafRecord"]:
        try:
            return cls._load(await session.inject(BaseStorage).get_record(RECORD_TYPE, cred_ex_id))
        except StorageNotFoundError:
            return None

    @classmethod
    async def query(cls, session: ProfileSession, limit: Optional[int] = None, **tags: str) -> list["KanonLeafRecord"]:
        storage = session.inject(BaseStorage)
        if limit is None:
            found = await storage.find_all_records(RECORD_TYPE, tags)
        else:
            found = await storage.find_paginated_records(RECORD_TYPE, tags, limit=limit)
        return [cls._load(r) for r in found]
