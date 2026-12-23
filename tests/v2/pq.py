from __future__ import annotations

import pytest

from did_kanon.v2_0.did.pq_key import mldsa_available

MLDSA_MODULE = "cryptography.hazmat.primitives.asymmetric.mldsa"

requires_mldsa = pytest.mark.skipif(not mldsa_available(), reason="needs ML-DSA-44, install the pq extra")
