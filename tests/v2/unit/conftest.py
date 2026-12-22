from __future__ import annotations

import sys
from typing import Iterator

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier
from acapy_agent.protocols.present_proof.v2_0.formats.anoncreds.handler import AnonCredsPresExchangeHandler
from acapy_agent.protocols.present_proof.v2_0.formats.indy.handler import IndyPresExchangeHandler
from acapy_agent.protocols.present_proof.v2_0.manager import V20PresManager

from tests.v2.pq import MLDSA_MODULE
from tests.v2.unit.test_verifier import stub_verifier, stub_w3c  # noqa: F401


@pytest.fixture
def no_mldsa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, MLDSA_MODULE, None)


# Read at import, before any test installs a hook.
UNPATCHED = [
    (cls, name, getattr(cls, name))
    for cls, name in (
        (AnonCredsVerifier, "verify_presentation"),
        (AnonCredsVerifier, "verify_presentation_w3c"),
        (AnonCredsPresExchangeHandler, "verify_pres"),
        (V20PresManager, "create_exchange_for_request"),
        (AnonCredsPresExchangeHandler, "create_bound_request"),
        (IndyPresExchangeHandler, "create_bound_request"),
        (IndyPresExchangeHandler, "verify_pres"),
    )
]


@pytest.fixture(autouse=True)
def restore_verifier_hooks() -> Iterator[None]:
    """install_verifier_hook patches these classes once per process, so a unit test and the chain tests in the same
    session would otherwise share one client."""
    saved = [(cls, name, getattr(cls, name)) for cls, name, _ in UNPATCHED]
    for cls, name, original in UNPATCHED:
        setattr(cls, name, original)
    yield
    for cls, name, original in saved:
        setattr(cls, name, original)
