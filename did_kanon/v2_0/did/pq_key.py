from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any, Optional

from acapy_agent.core.profile import ProfileSession
from aries_askar import Key, KeyAlg

from did_kanon.v2_0.errors import KanonPqUnavailable

PQ_KEY_FRAGMENT = "key-pq"
# Unsigned varint of the draft multicodec mldsa-44-pub (0x1210).
MLDSA44_PUB_HEADER = b"\x90\x24"
MLDSA44_PUBLIC_KEY_LENGTH = 1312
PQ_UNAVAILABLE = "this agent's cryptography has no ML-DSA-44, install did_kanon[pq] (cryptography 48 or later)"


def mldsa44_multibase(public_key: bytes) -> str:
    if len(public_key) != MLDSA44_PUBLIC_KEY_LENGTH:
        raise ValueError(f"an ML-DSA-44 public key is {MLDSA44_PUBLIC_KEY_LENGTH} bytes, got {len(public_key)}")
    return "u" + base64.urlsafe_b64encode(MLDSA44_PUB_HEADER + public_key).decode("ascii").rstrip("=")


def _mldsa44_private_key(seed: Optional[str] = None) -> Any:
    # Imported here: the pq extra is optional, and the plugin must load next to a cryptography older than 48.
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
    except ImportError as err:
        raise KanonPqUnavailable(PQ_UNAVAILABLE) from err
    try:
        return MLDSA44PrivateKey.generate() if seed is None else MLDSA44PrivateKey.from_seed_bytes(bytes.fromhex(seed))
    except UnsupportedAlgorithm as err:
        raise KanonPqUnavailable(PQ_UNAVAILABLE) from err


def mldsa_available() -> bool:
    try:
        _mldsa44_private_key()
    except KanonPqUnavailable:
        return False
    return True


def new_seed() -> str:
    return _mldsa44_private_key().private_bytes_raw().hex()


def seed_multibase(seed: str) -> str:
    return mldsa44_multibase(_mldsa44_private_key(seed).public_key().public_bytes_raw())


def _key_name(did: str, role: str) -> str:
    return f"kanon_pq_key_v2:{role}:{did}"


def _key_store(session: ProfileSession) -> Any:
    # ACA-Py's kanon-anoncreds profile keeps keys behind askar_handle, its handle is the record store.
    return getattr(session, "askar_handle", None) or session.handle


async def _load(keys: Any, name: str) -> Optional[str]:
    entry = await keys.fetch_key(name)
    return bytes(entry.key.get_secret_bytes()).hex() if entry else None


@dataclass
class KanonPqKeyRecord:
    """`next_seed` is stored before the updateDid that publishes it and becomes `seed` once the chain names it."""

    did: str
    seed: Optional[str] = field(default=None, repr=False)
    next_seed: Optional[str] = field(default=None, repr=False)

    async def save(self, session: ProfileSession) -> None:
        keys = _key_store(session)
        for role, seed in (("seed", self.seed), ("next_seed", self.next_seed)):
            name = _key_name(self.did, role)
            stored = await _load(keys, name)
            if stored == seed:
                continue
            if stored is not None:
                await keys.remove_key(name)
            if seed is not None:
                # kanon_storage only reads back signing key algs, so the seed rides as Ed25519 secret bytes that never sign.
                await keys.insert_key(name, Key.from_secret_bytes(KeyAlg.ED25519, bytes.fromhex(seed)))

    async def promote(self, session: ProfileSession) -> None:
        self.seed, self.next_seed = self.next_seed, None
        await self.save(session)

    @classmethod
    async def retrieve(cls, session: ProfileSession, did: str) -> Optional["KanonPqKeyRecord"]:
        keys = _key_store(session)
        record = cls(did, await _load(keys, _key_name(did, "seed")), await _load(keys, _key_name(did, "next_seed")))
        return record if record.seed or record.next_seed else None
