from __future__ import annotations

import sys
from typing import Iterator

import pytest
from acapy_agent.anoncreds.verifier import AnonCredsVerifier

from tests.v2.pq import MLDSA_MODULE
from tests.v2.unit.test_verifier import stub_verifier, stub_w3c  # noqa: F401


@pytest.fixture
def no_mldsa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, MLDSA_MODULE, None)


@pytest.fixture(autouse=True)
def restore_verifier_hooks() -> Iterator[None]:
    """install_verifier_hook patches AnonCredsVerifier once per process, so a unit test's fake client would
    otherwise stay bound for the chain tests that run later in the same session."""
    saved = (AnonCredsVerifier.verify_presentation, AnonCredsVerifier.verify_presentation_w3c)
    yield
    AnonCredsVerifier.verify_presentation, AnonCredsVerifier.verify_presentation_w3c = saved  # type: ignore[method-assign]
