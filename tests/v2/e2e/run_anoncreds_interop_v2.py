"""End to end AnonCreds and KNR-2 run against a local Kanon v2 deployment.

ACA-Py's AnonCredsIssuer registers the schema and cred defs through the plugin, V20CredManager issues with
the KNR-2 hooks, and ACA-Py's AnonCredsVerifier (with the VER-001 and VER-002 hook) verifies against
objects resolved from the chain. There is no Python prover, so the honest KNR-2 proof path is covered
by tests/v2/integration/test_revocation.py with the dev proof from the vectors.

    KANON_V2_RPC=http://127.0.0.1:8622 KANON_V2_DEPLOYMENT=<contracts>/deployments/v2/31337.json \\
        python -m tests.v2.e2e.run_anoncreds_interop_v2
"""

from __future__ import annotations

import asyncio
import sys

import tests.v2.conftest  # noqa: F401

from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.revocation.records import KanonLeafRecord
from tests.v2.integration.anoncreds_flow import bind, issue, present, proof_request, register_objects, verify
from tests.v2.integration.harness import APPROVED, SUSPENDED, Harness, new_profile

ENTROPY = "kanon:hc1:" + "1b6857a79a275a38cffa963a3352c348bb6a4659a7c5d1845d3641c3a0935fbc"


def ok(label: str) -> None:
    print(f"  PASS {label}")


async def main() -> int:
    h = Harness.from_env()
    if h is None:
        print("set KANON_V2_RPC and KANON_V2_DEPLOYMENT")
        return 2
    admin = h.new_account()
    org = h.register_org(admin, "Interop Issuer")
    did = h.did(org)
    service = h.service(org, admin, batch_interval_s=3600)
    reader = h.service(None, None)
    ok(f"governance registered org {did}")

    profile = await new_profile()
    created = await KanonOrgDidRegistrar(service).register(profile)
    assert created.did_status == "PENDING"
    ok("org DID registered by the org admin, PENDING")
    h.set_did_status(org, APPROVED)
    ok("VDR governance approved the DID")

    plain = await register_objects(service, profile, did, revocable=False)
    revocable = await register_objects(service, profile, did)
    ok(f"cred defs registered, revocable one points to {revocable.rev_reg_def_id}")

    verifier_profile = await new_profile()
    bind(verifier_profile, reader)
    values = {"name": "Alice", "degree": "BSc", "year": "2026"}

    holder = await issue(profile, plain, values, "holder-entropy")
    pres_req = proof_request(plain.cred_def_id, kanon=False)
    pres = await present(service, profile, plain, holder, pres_req)
    verified, msgs = await verify(verifier_profile, pres_req, pres)
    assert verified, msgs
    ok("non-revocable presentation verified against chain objects")
    h.set_org_status(org, SUSPENDED)
    verified, msgs = await verify(verifier_profile, pres_req, pres)
    assert verified, msgs
    ok("VER-001 still accepts it after governance suspended the issuer")
    h.set_org_status(org, APPROVED)

    holder = await issue(profile, revocable, values, ENTROPY)
    await service.batcher.flush(profile, revocable.cred_def_id)
    async with profile.session() as session:
        record = await KanonLeafRecord.retrieve(session, holder.cred_ex_id)
    assert record is not None and record.state == "active" and record.index is not None
    ok(f"revocable credential issued, leaf inserted at index {record.index}")

    pres_req = proof_request(revocable.cred_def_id, kanon=False)
    pres = await present(service, profile, revocable, holder, pres_req)
    h.mine()
    verified, msgs = await verify(verifier_profile, pres_req, pres)
    assert not verified and any(m.startswith("kanon_ver002::kanon_rev_missing") for m in msgs), msgs
    ok("VER-002 rejected a presentation without the kanon_nonrev referent")

    await service.batcher.revoke_cred_exs(profile, [holder.cred_ex_id])
    entry = await service.client.entry_at(revocable.cred_def_id, record.index)
    assert entry is not None and entry.revoked_at is not None and entry.issued_at <= entry.revoked_at
    ok(f"revoked by cred_ex_id, the chain records {entry.revoked_at}")

    await service.close()
    await reader.close()
    print("ANONCREDS V2 INTEROP PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
