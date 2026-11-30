from __future__ import annotations

from typing import Any

import pytest

from did_kanon.v2_0.anoncreds import verifier as ver
from did_kanon.v2_0.errors import KanonInternalError
from tests.v2.unit.test_verifier import (
    CRED_DEF,
    INDY_CRED_DEF,
    SCHEMA,
    FakeClient,
    RevocableClient,
    _run,
    _run_w3c,
    _unbound,
    pres,
    state,
    w3c_pres,
)

GOVERNED = "did:kanon:ncedu:org:3f2504e0-4f89-41d3-9a0c-0305e82c3301/anoncreds/v0/SCHEMA/8e728b1f-9c0d-4e5f-a1b2-c3d4e5f60718"


def swapped(schema_id: str, cred_def_id: str = CRED_DEF) -> dict[str, Any]:
    return {"identifiers": [{"schema_id": schema_id, "cred_def_id": cred_def_id}]}


async def test_f5_a_stale_head_fails_ver001_for_a_non_revocable_cred_def(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state()}, head_age=31)
    ok, msgs = await _run(lambda profile: (client, "reject"), pres(CRED_DEF))
    assert ok is False
    assert msgs[1].startswith(f"kanon_ver001::{CRED_DEF}: rpc head 10 is") and "limit is 30 s" in msgs[1]
    assert client.calls == []


async def test_f5_every_ver001_and_ver002_read_runs_at_the_one_head(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state()}, head_age=5)
    ok, msgs = await _run(lambda profile: (client, "reject"), pres(CRED_DEF))
    assert ok is True and msgs == ["base"]
    assert client.heads == 1
    assert client.blocks and set(client.blocks) == {10}


async def test_f5_an_unreadable_head_fails_closed(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state()})

    async def down() -> Any:
        raise KanonInternalError("all RPC endpoints failed")

    client.head = down  # type: ignore[method-assign]
    ok, msgs = await _run(lambda profile: (client, "reject"), pres(CRED_DEF))
    assert ok is False and "rpc head could not be read" in msgs[1]


async def test_f5_non_kanon_presentations_never_touch_the_chain(stub_verifier: list[Any]) -> None:
    client = FakeClient({})
    ok, _ = await _run(lambda profile: (client, "reject"), pres(INDY_CRED_DEF))
    assert ok is True and client.heads == 0


async def test_f50_a_schema_id_edited_to_another_kanon_schema_is_rejected() -> None:
    result = await ver.check_presentation(FakeClient({CRED_DEF: state()}), swapped(GOVERNED))  # type: ignore[arg-type]
    assert not result.ok
    assert result.failures == [f"{CRED_DEF}: schema_id {GOVERNED!r} is not the cred def's schema {SCHEMA}"]


@pytest.mark.parametrize("schema_id", ["WgWxqztrNooG92RXvxSTWv:2:degree:1.0", None])
async def test_f50_a_kanon_cred_def_needs_its_own_kanon_schema_id(schema_id: Any) -> None:
    result = await ver.check_presentation(FakeClient({CRED_DEF: state()}), swapped(schema_id))  # type: ignore[arg-type]
    assert not result.ok and "is not the cred def's schema" in result.failures[0]


async def test_f50_a_kanon_schema_id_with_a_cred_def_of_another_method_is_rejected() -> None:
    client = FakeClient({})
    result = await ver.check_presentation(client, swapped(GOVERNED, "did:web:mallory.example:creddef:1"))  # type: ignore[arg-type]
    assert not result.ok and "needs a did:kanon cred_def_id" in result.failures[0]
    assert client.calls == []


async def test_f50_the_hook_rejects_a_swapped_schema_id(stub_verifier: list[Any]) -> None:
    client = FakeClient({CRED_DEF: state()})
    ok, msgs = await _run(lambda profile: (client, "reject"), swapped(GOVERNED))
    assert ok is False and "is not the cred def's schema" in msgs[1]


async def test_f50_w3c_metadata_schema_id_is_bound_too(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state()}, set())
    meta = [{"cred_def_id": CRED_DEF, "schema_id": GOVERNED}]
    result = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF), meta)
    assert result.verified is False and "is not the cred def's schema" in result.errors[0]
    honest = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF), [{"cred_def_id": CRED_DEF, "schema_id": SCHEMA}])
    assert honest.verified is True and honest.errors == []


async def test_f36_w3c_hook_rejects_did_kanon_when_the_profile_has_no_service(stub_w3c: list[Any]) -> None:
    result = await _run_w3c(_unbound, w3c_pres(CRED_DEF))
    assert result.verified is False and result.errors == [f"kanon_ver001::{ver.NOT_CONFIGURED}"]
    other = await _run_w3c(_unbound, w3c_pres(INDY_CRED_DEF))
    assert other.verified is True and other.errors == []


async def test_f5_w3c_reads_one_fresh_head(stub_w3c: list[Any]) -> None:
    client = RevocableClient({CRED_DEF: state()}, set())
    client.head_age = 31
    result = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF))
    assert result.verified is False and "rpc head 10 is" in result.errors[0]
    client.head_age, client.heads = 2, 0
    result = await _run_w3c(lambda profile: (client, "reject"), w3c_pres(CRED_DEF))
    assert result.verified is True and client.heads == 1 and set(client.blocks) == {10}
