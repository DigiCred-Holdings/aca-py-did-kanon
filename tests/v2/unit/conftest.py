from __future__ import annotations

import sys
from typing import Iterator

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier
from acapy_agent.protocols.present_proof.v2_0.formats.anoncreds.handler import AnonCredsPresExchangeHandler
from acapy_agent.protocols.present_proof.v2_0.manager import V20PresManager

from tests.v2.pq import MLDSA_MODULE
from tests.v2.unit.test_verifier import stub_verifier, stub_w3c  # noqa: F401


@pytest.fixture
def no_mldsa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, MLDSA_MODULE, None)


@pytest.fixture(autouse=True)
def restore_verifier_hooks() -> Iterator[None]:
    """install_verifier_hook patches these classes once per process, so a unit test's fake client would
    otherwise stay bound for the chain tests that run later in the same session."""
    patched = (
        (AnonCredsVerifier, "verify_presentation"),
        (AnonCredsVerifier, "verify_presentation_w3c"),
        (AnonCredsPresExchangeHandler, "verify_pres"),
        (V20PresManager, "create_exchange_for_request"),
        (V20PresManager, "create_bound_request"),
    )
    saved = [(cls, name, getattr(cls, name)) for cls, name in patched]
    yield
    for cls, name, original in saved:
        setattr(cls, name, original)
