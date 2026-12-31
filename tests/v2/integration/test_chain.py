from __future__ import annotations

import json
import uuid

import pytest
from acapy_agent.anoncreds.base import AnonCredsRegistrationError, AnonCredsResolutionError
from acapy_agent.anoncreds.issuer import AnonCredsIssuerError
from acapy_agent.anoncreds.models.credential_definition import CredDef
from acapy_agent.anoncreds.models.schema import AnonCredsSchema
from acapy_agent.resolver.base import DIDNotFound
from acapy_agent.resolver.did_resolver import DIDResolver
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.key_type import ED25519
from anoncreds import CredentialDefinition, Schema

from did_kanon.v2_0.anoncreds.registry import KanonAnonCredsRegistry
from did_kanon.v2_0.anoncreds.verifier import check_presentation
from did_kanon.v2_0.did.registrar import KanonOrgDidRegistrar
from did_kanon.v2_0.did.resolver import KanonDIDResolver, KanonResolverError
from did_kanon.v2_0.errors import KanonContractError
from did_kanon.v2_0.identifiers import build_object_id, uuid_to_hex16
from did_kanon.v2_0.service import KanonService
from tests.v2.integration.anoncreds_flow import (
    IssuerObjects,
    bind,
    issue,
    present,
    proof_request,
    register_objects,
    verify,
)
from tests.v2.integration.conftest import Org, approved_did, new_org
from tests.v2.integration.harness import APPROVED, ARCHIVED, SUSPENDED, Harness, new_profile


def did_resolver(org: Org) -> DIDResolver:
    resolver = DIDResolver()
    resolver.register_resolver(KanonDIDResolver(org.service))
    return resolver


@pytest.fixture(scope="module")
async def issued(harness: Harness, org_a: Org) -> IssuerObjects:
    await approved_did(harness, org_a)
    return await register_objects(org_a.service, org_a.profile, org_a.did)


@pytest.fixture(scope="module")
async def plain(harness: Harness, org_a: Org) -> IssuerObjects:
    await approved_did(harness, org_a)
    return await register_objects(org_a.service, org_a.profile, org_a.did, revocable=False)


async def test_resolve_errors(harness: Harness, org_a: Org) -> None:
    resolver = did_resolver(org_a)
    with pytest.raises(DIDNotFound):
        await resolver.resolve(org_a.profile, harness.did(str(uuid.uuid4())))
    with pytest.raises(DIDNotFound):
        await resolver.resolve(org_a.profile, f"did:kanon:nosuchvdr:org:{uuid.uuid4()}")
    with pytest.raises(KanonResolverError) as info:
        await KanonDIDResolver(org_a.service).resolve(org_a.profile, "did:kanon:wyedu:org:NOT-A-UUID")
    assert info.value.code == "invalidDid"


async def test_org_did_lifecycle(harness: Harness) -> None:
    org = await new_org(harness, "Issuer C")
    try:
        registrar = KanonOrgDidRegistrar(org.service)
        assert not hasattr(registrar, "deactivate")
        services = [{"id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "https://c.example/didcomm"}]
        created = await registrar.register(org.profile, services=services)
        assert created.did == org.did and created.did_status == "PENDING"
        assert created.serialize()["did_status"] == "PENDING"

        async with org.profile.session() as session:
            stored = await session.inject(BaseWallet).get_local_did(org.did)
        assert stored.verkey == created.verkey

        resolver = did_resolver(org)
        result = await resolver.resolve_with_metadata(org.profile, org.did)
        doc, meta = result.did_document, result.document_metadata
        assert doc["id"] == org.did and doc["controller"] == org.did
        assert doc["verificationMethod"][0]["id"] == f"{org.did}#key-1"
        assert doc["verificationMethod"][0]["publicKeyMultibase"].startswith("z6Mk")
        assert doc["authentication"] == [f"{org.did}#key-1"]
        assert doc["service"][0] == {
            "id": f"{org.did}#didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": "https://c.example/didcomm",
        }
        assert meta["deactivated"] is False
        assert meta["kanon"] == {"vdr": harness.vdr, "vdrActive": True, "didStatus": "PENDING", "orgStatus": "APPROVED"}
        assert meta["created"].endswith("Z")

        updated = await registrar.update(
            org.profile, services=[{"id": "#oca", "type": "LinkedDomains", "serviceEndpoint": "https://c.example"}]
        )
        assert updated.did_status == "PENDING"
        assert updated.did_document["service"] == [
            {"id": f"{org.did}#oca", "type": "LinkedDomains", "serviceEndpoint": "https://c.example"}
        ]
        assert updated.did_document["verificationMethod"] == doc["verificationMethod"]

        harness.set_did_status(org.uuid, APPROVED)
        assert (await registrar.update(org.profile, services=[])).did_status == "APPROVED"

        rotated = await registrar.rotate_key(org.profile)
        assert rotated.verkey and rotated.verkey != created.verkey and rotated.did_status == "APPROVED"
        resolved = (await resolver.resolve_with_metadata(org.profile, org.did)).did_document
        assert [vm["id"] for vm in resolved["verificationMethod"]] == [f"{org.did}#key-1"]
        new_key = resolved["verificationMethod"][0]["publicKeyMultibase"]
        assert new_key != doc["verificationMethod"][0]["publicKeyMultibase"]
        async with org.profile.session() as session:
            wallet = session.inject(BaseWallet)
            local = await wallet.get_local_did(org.did)
            assert local.verkey == rotated.verkey
            assert (await wallet.get_key_by_kid(f"{org.did}#key-1")).verkey == rotated.verkey
            signature = await wallet.sign_message(b"after rotation", local.verkey)
            assert await wallet.verify_message(b"after rotation", signature, rotated.verkey, ED25519)

        links = ["did:web:c.example", "did:web:d.example"]
        version = int((await org.service.client.resolve_did(org.did)).metadata["versionId"])
        linked = await registrar.set_also_known_as(org.profile, links)
        assert linked.did_document["alsoKnownAs"] == links
        result = await resolver.resolve_with_metadata(org.profile, org.did)
        assert result.did_document["alsoKnownAs"] == links
        assert result.document_metadata["versionId"] == str(version + 1)
        rotated = await registrar.rotate_key(org.profile)
        assert rotated.did_document["alsoKnownAs"] == links
        changed = await registrar.change_also_known_as(org.profile, ["did:web:e.example"], [links[0]])
        assert changed.did_document["alsoKnownAs"] == [links[1], "did:web:e.example"]
        assert (await registrar.change_also_known_as(org.profile, [links[1]], [links[0]])).tx_hash is None
        assert (await registrar.update(org.profile, document=changed.did_document)).did_document == changed.did_document
        assert "alsoKnownAs" not in (await registrar.set_also_known_as(org.profile, [])).did_document

        harness.set_did_status(org.uuid, SUSPENDED)
        meta = (await resolver.resolve_with_metadata(org.profile, org.did)).document_metadata
        assert meta["kanon"]["didStatus"] == "SUSPENDED" and meta["deactivated"] is False
        with pytest.raises(KanonContractError):
            await registrar.update(org.profile, services=[])
        with pytest.raises(KanonContractError):
            await registrar.set_also_known_as(org.profile, links)

        harness.set_did_status(org.uuid, ARCHIVED)
        meta = (await resolver.resolve_with_metadata(org.profile, org.did)).document_metadata
        assert meta["kanon"]["didStatus"] == "ARCHIVED" and meta["deactivated"] is True
    finally:
        await org.service.close()


async def test_a_registry_from_before_also_known_as(harness: Harness) -> None:
    before = harness.hardhat_dir / "test/v2/vectors/did-registry-before-also-known-as.json"
    if not before.exists():
        pytest.skip(f"{before} is missing, use a contracts checkout that has alsoKnownAs")
    org = await new_org(harness, "Issuer Old Registry")
    try:
        registrar = KanonOrgDidRegistrar(org.service)
        created = await registrar.register(org.profile)
        await registrar.change_also_known_as(org.profile, ["did:web:c.example"], [])
        with harness.did_registry_before_also_known_as(json.loads(before.read_text())["bytecode"]):
            result = await did_resolver(org).resolve_with_metadata(org.profile, org.did)
            assert result.did_document == created.did_document
            services = [{"id": "#a", "type": "LinkedDomains", "serviceEndpoint": "https://a.example"}]
            assert (await registrar.update(org.profile, services=services)).did_document["service"]
            with pytest.raises(KanonContractError):
                await registrar.change_also_known_as(org.profile, ["did:web:d.example"], [])
        links = (await did_resolver(org).resolve(org.profile, org.did))["alsoKnownAs"]
        assert links == ["did:web:c.example"]
    finally:
        await org.service.close()


async def test_cred_def_needs_an_approved_did(harness: Harness) -> None:
    org = await new_org(harness, "Issuer D")
    try:
        await KanonOrgDidRegistrar(org.service).register(org.profile)
        with pytest.raises(AnonCredsIssuerError) as info:
            await register_objects(org.service, org.profile, org.did)
        assert "DidNotApproved" in str(info.value.__cause__)
        harness.set_did_status(org.uuid, APPROVED)
        objs = await register_objects(org.service, org.profile, org.did)
        assert objs.rev_reg_def_id is not None
    finally:
        await org.service.close()


async def test_member_ops(harness: Harness, org_a: Org) -> None:
    client = org_a.service.client
    signer = await org_a.service.signer(org_a.profile)
    member = harness.new_account()
    await client.add_member(signer, member.address)
    assert (await client.membership(org_a.uuid, member.address))["invited"]
    await client.accept_membership(member, org_a.uuid)
    assert (await client.membership(org_a.uuid, member.address))["member"]
    assert await client.org_of(member.address) == org_a.uuid

    member_service = harness.service(None, member)
    try:
        member_signer = await member_service.signer(None)
        assert member_signer.org_uuid == org_a.uuid
        with pytest.raises(KanonContractError) as info:
            await member_service.client.add_member(member_signer, harness.new_account().address)
        assert info.value.error_name == "NotOrgAdmin"
    finally:
        await member_service.close()

    await client.remove_member(signer, member.address)
    assert not (await client.membership(org_a.uuid, member.address))["member"]


async def test_registered_objects_resolve(harness: Harness, issued: IssuerObjects, org_a: Org) -> None:
    registry = KanonAnonCredsRegistry(org_a.service)
    schema = await registry.get_schema(org_a.profile, issued.schema_id)
    assert schema.schema.issuer_id == org_a.did
    assert schema.schema.attr_names == ["name", "degree", "year"]
    assert schema.schema_metadata["kanon"]["kind"] == "ORG_OWNED"
    assert schema.schema_metadata["kanon"]["status"] == "APPROVED"
    info = await registry.get_schema_info_by_id(org_a.profile, issued.schema_id)
    assert info.issuer_id == org_a.did

    cred_def = await registry.get_credential_definition(org_a.profile, issued.cred_def_id)
    assert cred_def.credential_definition.issuer_id == org_a.did
    assert cred_def.credential_definition.schema_id == issued.schema_id
    assert "revocation" not in cred_def.credential_definition.serialize()["value"]
    kanon = cred_def.credential_definition_metadata["kanon"]
    assert kanon["authorization"]["authorized"] is True
    assert kanon["authorization"]["did"] == "APPROVED"
    assert kanon["authorization"]["schemaKind"] == "ORG_OWNED"
    assert kanon["revocation"] == {
        "revRegId": issued.rev_reg_def_id,
        "type": "KANON_NONREV_V2",
        "registry": harness.deployment["vdrs"][harness.vdr]["revocationRegistry"],
        "circuit": 2,
        "depth": 24,
        "graceSeconds": 60,
    }
    assert await org_a.service.client.revocation_of(issued.cred_def_id) == issued.rev_reg_def_id

    rev_reg = await org_a.service.client.get_rev_reg(str(issued.rev_reg_def_id))
    assert rev_reg.value["credDefId"] == issued.cred_def_id and rev_reg.value["revocDefType"] == "KANON_NONREV_V2"
    assert rev_reg.value["value"]["nextIndex"] == 0 and rev_reg.value["value"]["graceSeconds"] == 60
    with pytest.raises(AnonCredsResolutionError, match="KANON_NONREV_V2"):
        await registry.get_revocation_registry_definition(org_a.profile, str(issued.rev_reg_def_id))


async def test_plain_cred_def_has_no_revocation(plain: IssuerObjects, org_a: Org) -> None:
    resolved = await KanonAnonCredsRegistry(org_a.service).get_credential_definition(org_a.profile, plain.cred_def_id)
    assert "revocation" not in resolved.credential_definition_metadata["kanon"]
    assert plain.rev_reg_def_id is None
    assert await org_a.service.client.revocation_of(plain.cred_def_id) is None


async def test_issuer_comes_from_chain(issued: IssuerObjects, org_a: Org, org_b: Org) -> None:
    registry = KanonAnonCredsRegistry(org_a.service)
    claimed = AnonCredsSchema(issuer_id=org_b.did, attr_names=["x"], name="forged", version="1.0")
    with pytest.raises(AnonCredsRegistrationError, match="issuerId"):
        await registry.register_schema(org_a.profile, claimed)

    schema = Schema.create("forged", "1.0", org_b.did, ["x"])
    cred_def, _priv, _proof = CredentialDefinition.create(
        issued.schema_id, schema, org_b.did, "t", "CL", support_revocation=False
    )
    with pytest.raises(AnonCredsRegistrationError, match="issuerId"):
        await registry.register_credential_definition(
            org_a.profile, await registry.get_schema(org_a.profile, issued.schema_id), CredDef.from_native(cred_def)
        )

    resolved = await registry.get_credential_definition(org_a.profile, issued.cred_def_id)
    assert resolved.credential_definition.issuer_id == org_a.did


async def test_governed_schema_needs_a_grant(harness: Harness, org_b: Org) -> None:
    await approved_did(harness, org_b)
    gov_did = harness.did(harness.governance_org_uuid)
    schema_uuid = str(uuid.uuid4())
    schema_id = build_object_id(gov_did, "SCHEMA", schema_uuid)
    harness.gov(
        [
            {
                "target": "schemaRegistry",
                "method": "registerGovernedSchema",
                "args": [uuid_to_hex16(schema_uuid), "transcript", "1.0", ["name", "gpa"]],
            }
        ],
        "Register governed schema",
    )
    registry = KanonAnonCredsRegistry(org_b.service)
    resolved = await registry.get_schema(org_b.profile, schema_id)
    assert resolved.schema.issuer_id == gov_did
    assert resolved.schema_metadata["kanon"]["kind"] == "GOVERNED"

    with pytest.raises(AnonCredsRegistrationError, match="governance"):
        await registry.register_schema(
            org_b.profile, AnonCredsSchema(issuer_id=org_b.did, attr_names=["a"], name="g", version="1"), {"governed": True}
        )

    native_schema = Schema.create("transcript", "1.0", gov_did, ["name", "gpa"])
    cred_def, _priv, _proof = CredentialDefinition.create(
        schema_id, native_schema, org_b.did, "t", "CL", support_revocation=False
    )
    with pytest.raises(AnonCredsRegistrationError, match="GrantNotApproved"):
        await registry.register_credential_definition(org_b.profile, resolved, CredDef.from_native(cred_def))

    harness.gov(
        [
            {
                "target": "schemaRegistry",
                "method": "setGrant",
                "args": [
                    uuid_to_hex16(harness.governance_org_uuid),
                    uuid_to_hex16(schema_uuid),
                    uuid_to_hex16(org_b.uuid),
                    APPROVED,
                ],
            }
        ],
        "Grant transcript schema",
    )
    result = await registry.register_credential_definition(org_b.profile, resolved, CredDef.from_native(cred_def))
    cred_def_id = result.credential_definition_state.credential_definition_id
    fetched = await registry.get_credential_definition(org_b.profile, cred_def_id)
    auth = fetched.credential_definition_metadata["kanon"]["authorization"]
    assert auth["schemaKind"] == "GOVERNED" and auth["grant"] == "APPROVED" and auth["authorized"] is True


async def test_ver001_keeps_past_credentials_when_governance_suspends_issuer_or_did(
    harness: Harness, plain: IssuerObjects, org_a: Org, reader: KanonService
) -> None:
    holder = await issue(org_a.profile, plain, {"name": "Alice", "degree": "BSc", "year": "2026"}, "holder-entropy")
    pres_req = proof_request(plain.cred_def_id, kanon=False)
    pres = await present(org_a.service, org_a.profile, plain, holder, pres_req)

    verifier_profile = await new_profile()
    bind(verifier_profile, reader)
    ok, msgs = await verify(verifier_profile, pres_req, pres)
    assert ok, msgs
    assert (await check_presentation(org_a.service.client, pres)).ok

    harness.set_org_status(org_a.uuid, SUSPENDED)
    try:
        assert (await check_presentation(org_a.service.client, pres)).ok
        ok, msgs = await verify(verifier_profile, pres_req, pres)
        assert ok, msgs
    finally:
        harness.set_org_status(org_a.uuid, APPROVED)

    harness.set_did_status(org_a.uuid, SUSPENDED)
    try:
        assert (await check_presentation(org_a.service.client, pres)).ok
    finally:
        harness.set_did_status(org_a.uuid, APPROVED)
    assert (await check_presentation(org_a.service.client, pres)).ok
