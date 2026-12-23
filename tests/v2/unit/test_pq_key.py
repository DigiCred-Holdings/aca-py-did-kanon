from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest
from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.kanon.profile_anon_kanon import KanonAnonProfileManager

from did_kanon.v2_0.did.pq_key import (
    MLDSA44_PUB_HEADER,
    PQ_UNAVAILABLE,
    KanonPqKeyRecord,
    mldsa44_multibase,
    mldsa_available,
    new_seed,
    seed_multibase,
)
from did_kanon.v2_0.errors import KanonPqUnavailable, http_status_for
from tests.v2.pq import requires_mldsa

MLDSA44_PUB = 0x1210
DID = "did:kanon:wyedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d"


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def test_header_is_the_varint_of_mldsa_44_pub() -> None:
    assert MLDSA44_PUB_HEADER == _varint(MLDSA44_PUB) == b"\x90\x24"


@pytest.mark.parametrize(
    "fill,expected",
    [(0x00, "ukCQA" + "A" * 1748), (0xFF, "ukCT_" + "_" * 1748)],
    ids=["zeros", "ones-url-safe-alphabet"],
)
def test_fixed_vectors(fill: int, expected: str) -> None:
    assert mldsa44_multibase(bytes([fill]) * 1312) == expected


@requires_mldsa
def test_real_key_is_u_base64url_without_padding() -> None:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

    public_key = MLDSA44PrivateKey.generate().public_key().public_bytes_raw()
    value = mldsa44_multibase(public_key)
    assert len(public_key) == 1312 and len(value) == 1753
    assert value.startswith("ukC") and re.fullmatch("u[A-Za-z0-9_-]{1752}", value)
    assert base64.urlsafe_b64decode(value[1:]) == b"\x90\x24" + public_key


@pytest.mark.parametrize("length", [0, 32, 1311, 1313, 1952])
def test_only_a_1312_byte_key_is_encoded(length: int) -> None:
    with pytest.raises(ValueError, match="1312"):
        mldsa44_multibase(bytes(length))


@requires_mldsa
def test_a_seed_always_gives_the_same_public_key() -> None:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

    seed = new_seed()
    assert re.fullmatch("[0-9a-f]{64}", seed)
    key = MLDSA44PrivateKey.from_seed_bytes(bytes.fromhex(seed))
    assert seed_multibase(seed) == seed_multibase(seed) == mldsa44_multibase(key.public_key().public_bytes_raw())
    assert seed_multibase(new_seed()) != seed_multibase(seed)


@pytest.mark.usefixtures("no_mldsa")
def test_without_mldsa_every_key_pq_call_raises_one_plain_error() -> None:
    assert mldsa_available() is False
    for call in (new_seed, lambda: seed_multibase("ab" * 32)):
        with pytest.raises(KanonPqUnavailable) as info:
            call()
        assert info.value.message == PQ_UNAVAILABLE and http_status_for(info.value) == 501


@requires_mldsa
def test_a_backend_without_mldsa_raises_the_same_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

    def unsupported(*args: object) -> None:
        raise UnsupportedAlgorithm("ML-DSA-44 is not supported by this backend.")

    monkeypatch.setattr(MLDSA44PrivateKey, "generate", unsupported)
    monkeypatch.setattr(MLDSA44PrivateKey, "from_seed_bytes", unsupported)
    assert mldsa_available() is False
    with pytest.raises(KanonPqUnavailable, match="did_kanon\\[pq\\]"):
        seed_multibase("ab" * 32)


def test_record_repr_hides_the_seeds() -> None:
    record = KanonPqKeyRecord(DID, "ab" * 32, "cd" * 32)
    assert "abab" not in repr(record) and "cdcd" not in repr(record)


async def test_seeds_round_trip_through_the_kanon_anoncreds_key_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACAPY_HOME", str(tmp_path))
    config = {"name": "pq", "key": "5BngFuBpS4wjFfVFCtPqoix3ZXG2XR8XJ7qosUzMak7R", "key_derivation_method": "RAW"}
    profile = await KanonAnonProfileManager().provision(InjectionContext(), config)
    record = KanonPqKeyRecord(DID, "ab" * 32, "cd" * 32)
    try:
        async with profile.session() as session:
            await record.save(session)
        async with profile.session() as session:
            assert await KanonPqKeyRecord.retrieve(session, DID) == record
    finally:
        await profile.close()
