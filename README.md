# aca-py-did-kanon

ACA-Py plugin for Kanon v2: the `did:kanon` DID method and an AnonCreds registry on the Kanon VDR contracts (a private Besu QBFT chain that hosts many VDRs).

Client behaviour follows `contracts/docs/v2/CLIENT-SPEC.md`. The id grammar matches `sdk/src/v2/identifiers.ts` and passes every vector in `sdk/test/vectors/identifiers.json`.

The plugin entry point (`did_kanon`) loads `did_kanon.v2_0` only. `did_kanon.v1_0` is the retired v1 code, kept for reference and no longer loaded.

## What ships

| Module | Role |
|---|---|
| `did_kanon.v2_0.identifiers` | `did:kanon:<vdr>:org:<uuid>` and `<did>/anoncreds/v0/<TYPE>/<uuid>` parse and build |
| `did_kanon.v2_0.config` | `{chain_id, rpc_urls, resolver_registry, vdr}` plus signer settings |
| `did_kanon.v2_0.contracts` | ABIs, RPC failover, chain id check, resolver registry to VDR registries lookup |
| `did_kanon.v2_0.keys` | signing keys: one shared operator key, or one key per tenant in AWS Secrets Manager or Azure Key Vault |
| `did_kanon.v2_0.did` | `KanonDIDResolver` (doc plus `kanon` metadata, read at one block) and the org DID registrar |
| `did_kanon.v2_0.anoncreds.registry` | `BaseAnonCredsResolver` and `BaseAnonCredsRegistrar` for schemas and cred defs |
| `did_kanon.v2_0.anoncreds.verifier` | VER-001 and VER-002 checks on every AnonCreds presentation |
| `did_kanon.v2_0.revocation` | KNR-2 revocation: Poseidon, encoding, leaf records, issuance capture, batcher, VER-002 |
| `did_kanon.v2_0.routes` | admin routes for the org DID, membership and KNR-2 revocation |

## Install

```bash
pip install "did_kanon @ file:///path/to/aca-py-did-kanon"
pip install "did_kanon[aws]"     # per tenant keys in AWS Secrets Manager
pip install "did_kanon[azure]"   # per tenant keys in Azure Key Vault
pip install "did_kanon[pq]"      # ML-DSA-44 #key-pq, see "key-pq" below
```

The base install needs only `web3`, `eth-account` and `base58` next to ACA-Py. The plugin patches ACA-Py internals, so it refuses to start on a version other than the tested 1.6, 1.7 and 1.8. The `pq` extra adds `cryptography` 48 or later, the first release whose wheels ship ML-DSA. The `zk` extra pulls the Groth16 and Poseidon packages that only the retired v1 package used.

## Configure

```yaml
plugin:
  - did_kanon
```

```yaml
did_kanon:
  chain_id: 1947
  rpc_urls: ["https://rpc-a.example", "https://rpc-b.example"]
  resolver_registry: "0x..."
  vdr: ncedu
  # Single tenant: one operator key and its org.
  operator_key: "${KANON_OPERATOR_KEY}"
  org_id: 17c4485e-033f-42db-8a1d-2c8934f1b07d
  # Multi tenant: one key per wallet. The org is read from the chain with orgOf(address).
  # key_backend: aws          # or azure
  # key_prefix: kanon/operator/
  # vault_url: https://<vault>.vault.azure.net   # azure only
  ver001: reject              # "warn" is for tests only, it also relaxes VER-002 except kanon_revoked
  batch_interval_s: 5         # KNR-2 leaf insert batching
  # pq_key: true              # new DIDs also get the ML-DSA-44 #key-pq, see "key-pq" below
  # allow_insecure_rpc: true  # plain http to a non loopback host, private networks only (http://besu:8545)
  # rpc_write_urls: ["https://rpc-write.example"]   # write host, see below
  # rpc_write_token: "${KANON_RPC_WRITE_TOKEN}"
```

The same settings can come from `KANON_CHAIN_ID`, `KANON_RPC_URLS` (comma separated), `KANON_RESOLVER_REGISTRY`, `KANON_VDR`, `KANON_OPERATOR_KEY`, `KANON_ORG_ID`, `KANON_KEY_BACKEND`, `KANON_KEY_PREFIX`, `KANON_KEY_AWS_REGION`, `KANON_KEY_AWS_ENDPOINT`, `KANON_KEY_AWS_ACCESS_KEY_ID`, `KANON_KEY_AWS_SECRET_ACCESS_KEY` (both unset uses the default AWS credentials, like an instance role), `KANON_KEY_VAULT_URL`, `KANON_VER001`, `KANON_BATCH_INTERVAL_S`, `KANON_RPC_TIMEOUT_SECONDS`, `KANON_ALLOW_INSECURE_RPC`, `KANON_RPC_WRITE_URLS` (comma separated), `KANON_RPC_WRITE_TOKEN` and `KANON_PQ_KEY`.

- `rpc_urls` must be `https`, or `http` to `localhost`, `127.0.0.1` or `[::1]`. A compose network that reaches Besu over plain `http://besu:8545` needs `allow_insecure_rpc: true`, and the plugin logs a warning at startup. Every read trusts the RPC answer, so a plain http hop off a private network lets anyone on the path change it.
- A Kanon network built from `kanon-vdr-besu-genesis` serves reads on a public gateway that refuses `eth_sendRawTransaction`, and writes on a separate host that needs `Authorization: Bearer <token>` from an allowlisted IP. Set `rpc_write_urls` to the write host and `rpc_write_token` to its token. Transactions and the reads that serve them (estimate, nonce, fees, receipt) then go only to `rpc_write_urls`, with the header, and never fail over to `rpc_urls`. Other reads stay on `rpc_urls` without the header. Without `rpc_write_urls`, `rpc_urls` is used for both and gets the header, which fits an agent pointed only at the write host (it serves reads too) or at its own non validating node. The token must match `[A-Za-z0-9_-]{32,}`, is only sent over https or to loopback, and never appears in logs or `GET /config` (`rpc_write_token_set` says whether it is set). Put the agent's egress IPs in the write host's `rpc_write_allowed_cidrs`.
- With several `rpc_urls` every call tries them in order. One that fails, or whose head is more than 30 s old, goes to the back for 30 s, so a recovered primary is used again. Each request gives up after `rpc_timeout_seconds` (default 10) and is never retried on the same endpoint, so a hung endpoint costs one timeout before the next one is tried.
- The Azure key backend needs the Key Vault secret permissions Get, List and Set (or the "Key Vault Secrets Officer" role). AWS needs `GetSecretValue`, `DescribeSecret`, `CreateSecret`, `PutSecretValue` and `TagResource`. An error while checking whether a tenant has a key fails `POST /key`, it never creates a second key over the first.

- Registry addresses are never configured. They come from `resolver registry -> infoOf(vdr) -> registries()` and are cached for at most 60 seconds. A plugin config that carries an address book or registry address fails at startup. The v1 variables `KANON_ADDRESS_BOOK`, `KANON_DEPLOYMENT_FILE` and `KANON_REGISTRIES` are ignored with a warning, and so are `KANON_OPERATOR_KEY` and `KANON_ORG_ID` with the `aws` or `azure` key backend.
- Without a key the plugin is read only.
- One org is one district. Its schools share the district DID and its signing key. The chain allows one org per address, so each tenant maps to exactly one org and a district runs as one tenant.
- The env backend is single tenant only. A multitenant agent (`multitenant.enabled`) with `key_backend: env` and an `operator_key` fails at startup, since every tenant would sign as the same org. Use `aws` or `azure`, or drop `operator_key` for read only mode.
- Writes go to the configured VDR and need it to be active. Reads work for any VDR named in an id.
- The issuer of every write is the signer's org. A schema or cred def whose `issuerId` is another DID is rejected.
- Each schema and cred def registration draws a new uuid. When its receipt is lost, the plugin reads the receipt once more and returns the id if the tx was mined. Otherwise the error names the id and the tx hash: check that tx before retrying, since a retry registers a second object. An orphan left on chain can be retired through governance with `setSchemaStatus` or `setCredDefStatus`.
- Governed schemas, orgs, grants and every status change, DID status included, go through VDR governance proposals. The plugin has no routes for them.
- A new org DID is `PENDING` until VDR governance approves it with `setDidStatus` (while the VDR setting `didApprovalRequired` is on, the default). `POST /did` reports `did_status`. The org admin can update the document (`PUT /did`), set `alsoKnownAs` (`PUT` or `POST /did/also-known-as`) and rotate the DID key (`POST /did/rotate-key`) while the DID is `PENDING` or `APPROVED`. There is no deactivate: ask VDR governance to archive or revoke the DID. A cred def needs the DID `APPROVED`.
- Revocation is KNR-2 (`contracts/docs/v2/REVOCATION.md`), not native AnonCreds. No rev reg defs, status lists or tails files.

## Admin routes

All under `/did-kanon/v2`, tenant authenticated.

| Route | What it does |
|---|---|
| `GET /config` | settings without secrets |
| `GET /key`, `POST /key` | signing address, create or import a per tenant key. Importing a different key over an existing one returns 409 `keyExists` unless the body sets `replace: true`. Importing the key the tenant already holds returns its address |
| `GET /org` | the signer's org from the chain |
| `POST /did`, `PUT /did` | register the org DID (`PENDING`), update its document (org admin). `PUT /did` keeps `#key-1` on the key the wallet signs as the DID with, a document that changes it is refused. A document with a member the chain cannot store (an unknown field, another `id`, `controller` or `@context`) or a `serviceEndpoint` that is not an absolute RFC 3986 URI is refused with 400 `writeRejected`. `alsoKnownAs` may stay in the document when it equals the list on chain, so a resolved document can be edited and sent back. A different list is refused |
| `POST /did/also-known-as` | `{add: [did, ...], remove: [entry, ...]}` changes only the named `alsoKnownAs` entries of the org DID (org admin). Prefer it to the full replace. The answer lists what was `added` and `removed`. When nothing changes both are empty, `tx_hash` is `null` and nothing is written. The list is read from the chain and written under one lock, so two calls to the same agent never drop each other's entry. That lock is per process: with several agent processes for one org, or an `rpc_urls` node that lags behind the write node, a call can still overwrite a change made at the same moment |
| `PUT /did/also-known-as` | `{also_known_as: [did, ...]}` replaces the whole `alsoKnownAs` list of the org DID (org admin), `[]` clears it. Every call is a new document version. On both routes a new entry must be a DID (`did:<method>:<id>`, no path, query or fragment) of at most 512 bytes, listed once, and the list holds at most 16. An entry on chain that is not a DID (another client can write one) stays through `POST` until `remove` names it, and is refused in a `PUT`. `PUT /did` and `POST /did/rotate-key` leave the list alone. The list proves nothing alone: treat a `did:web` and a `did:kanon` as the same organization only when each document lists the other |
| `POST /did/rotate-key` | DID-level key rotation (org admin): a new Ed25519 wallet key becomes `#key-1` on chain, then the wallet DID record and its `#key-1` kid move to it. Returns `{did, did_status, tx_hash, block_number, did_document, verkey}` with the new `verkey`. A retry after a lost receipt or a crash reuses the same new key and finishes the wallet step. Peers that cached the old key must resolve the DID again |
| `POST /did/key-pq` | add the ML-DSA-44 `#key-pq` to the org DID, or replace it with a new key (org admin), see "key-pq" below. Returns `{did, did_status, tx_hash, block_number, did_document}` |
| `POST /org/members`, `DELETE /org/members/{address}` | invite or remove a member (org admin) |
| `POST /org/accept`, `POST /org/leave` | accept an invite, leave the org |
| `POST /org/admin`, `DELETE /org/admin` | offer the admin role to another account, or withdraw the offer (org admin) |
| `POST /org/admin/accept` | `{org_id}`, take the admin role offered to this tenant's key |
| `GET /org/admin/next` | `{org_id, next_admin_digest, chain_id, org_registry}`: the committed next admin digest (`null` when none), and the chain id and org registry a digest commits to |
| `POST /org/admin/next` | `{digest}`, commit the digest of the org's next admin (org admin, never the governance org). While a digest is set, `POST /org/admin` and `POST /org/admin/accept` fail with 409 `PreRotationActive`. See Admin pre-rotation below |
| `POST /presentations/{pres_ex_id}/check` | diagnostic: VER-001 and VER-002 on a received `anoncreds` presentation. `ok` is true only when ACA-Py verified the proof and both checks pass. `mode` (`now` or `dated`), `as_of` (unix seconds) and `status` say what was asked and the wording to show. Details are under `ver001` and `ver002` |
| `POST /revocation/revoke` | `{cred_ex_ids}` (at most 100) or `{cred_def_id, indices}`, works in any org, DID or cred def status and while paused |
| `POST /revocation/reissue` | `{cred_ex_id}`, revokes the old credential before the new offer goes out |
| `POST /revocation/flush` | queues every leaf of this tenant not inserted yet, for example after a restart |
| `GET /revocation/{cred_ex_id}` | `{index, leaf, state, txs, error, error_kind, issued_at, revoked_at}`. The two dates are the block times recorded on chain, in unix seconds. `issued_at` is null while this node does not have the leaf, `revoked_at` is null while the credential is not revoked |
| `GET /revocation/registry/{id}` | `registryOf` for a `CLAIM_DEF` id, or the `KANON_NONREV_V2` registry for a `REV_REG_DEF` id |
| `POST /proof-request/prepare` | `{proof_request, as_of?}`, adds the `kanon_nonrev` referent VER-002 needs. `as_of` is a past moment in unix seconds, without it the request asks about now. 400 when the request already asks about another moment, or asks a `did:kanon` credential about a past date with `non_revoked` |

## Admin pre-rotation

- The next admin is a cold key this agent never holds, a different one for every org. An operator signs `rotateAdmin` with it offline (`contracts/docs/v2/CLIENT-SPEC.md` Admin pre-rotation).
- Compute the digest offline, commit it with `POST /org/admin/next`, and compare it with `next_admin_digest` in the answer. `did_kanon.v2_0.client.next_admin_digest` needs this plugin installed with ACA-Py. On a machine without them, the SDK's `nextAdminDigest` (`@ajna-inc/kanon-sdk/v2`) gives the same digest.
- A 502 that names a tx hash means the commit may still land, so check `GET /org/admin/next` before making a new cold key or salt.
- After a rotation the cold key is the admin and this agent's key is out of the org, so its writes fail. The cold key signs `addMember` for an agent key offline, then the agent calls `POST /org/accept`. If the old key may be exposed, use a new one (for a per tenant key, `POST /key` with `replace: true`).

## key-pq

With `pq_key: true` every DID the plugin registers also gets `#key-pq`, a `Multikey` with an ML-DSA-44 public key, next to the Ed25519 `#key-1`. Its `publicKeyMultibase` is `u` plus base64url without padding of the multicodec header `0x90 0x24` (draft `mldsa-44-pub`, `0x1210`) and the 1312 byte key: 1753 characters starting with `ukC`. Nothing in the plugin signs with it yet.

- `#key-pq` is published in `verificationMethod` only, no verification relationship names it. ACA-Py 1.6 picks the key for an LD proof or a JWT from every `assertionMethod` entry and raises `MultikeyManagerError` on a multikey it does not know, so listing it there would break `/vc/credentials/issue`, issue-credential v2 `ld_proof` and `/wallet/jwt/sign` by DID. It moves to `assertionMethod` once ACA-Py and verifiers handle ML-DSA.
- `pq_key` (or `KANON_PQ_KEY`) is off by default and needs the `pq` extra. With `pq_key: true` and no ML-DSA in the installed `cryptography` the plugin refuses to start, so a bad image fails at deploy instead of on a tenant's first DID registration. An agent that also installs a package pinning `cryptography` below 48 cannot turn it on until that pin moves. In CrMS, `kanon_storage`, `signing`, `vaults` and `pq_bridge` are among the agent plugins that pin it to 44.
- The private key never leaves the agent. Its 32 byte seed is a wallet key named `kanon_pq_key_v2:seed:<did>` (`kanon_pq_key_v2:next_seed:<did>` while a new key waits for its write), so Askar and kanon_storage encrypt it like `#key-1`. It is never in a storage record, a response, the DID document or a plugin log line.
- `POST /did/key-pq` adds `#key-pq` to a DID that has none, or replaces it with a new key, through `updateDid`, whatever `pq_key` says. Only the wallet that holds the DID, with `#key-1` on chain on its key, can call it. It swaps only the `#key-pq` entry and takes it out of any relationship, every other entry keeps its bytes on chain. The new seed is stored before the write, so a retry after a lost receipt publishes the same key, and once that write is mined a retry only finishes the wallet step. Without ML-DSA it answers 501 `pqUnavailable`.
- `POST /did/rotate-key` and a `PUT /did` with only `services` keep `#key-pq` as it is on chain. A `PUT /did` with a full `document` writes the `#key-pq` that document has, or none, and is refused with 400 `writeRejected` if a relationship lists `#key-pq`.
- Gas on the local hardhat chain: `registerDid` takes about 336k without `#key-pq` and about 1.68M with it. Adding it later through `updateDid` takes about 1.46M. The exact numbers move by a few gas with the org id.

Limits while a DID has `#key-pq`:

- ACA-Py verifies an LD proof against that DID document only if it can fetch `https://w3id.org/security/multikey/v1`, which is not in its static context cache. Offline it fails with `Could not expand input before framing`.
- The released Kanon SDK v2 `buildChainDidDocument` refuses a `u` Multikey, so SDK and credo-ts-kanon clients cannot write the DID document back until the SDK change that accepts it ships.

## KNR-2 revocation

- Create a revocable cred def with `support_revocation=false` and `options.kanon_revocable=true`. The plugin refuses `support_revocation=true`, a value with a `revocation` key, and a revocable schema with more than 16 attributes. It registers a new `revRegId` in the same `registerCredDef` call.
- The leaf record is keyed on the cred def of the issuer's offer, which is what ACA-Py issues under. A credential request that names another cred def is refused before issuance (`kanon::revocation::failed`).
- The holder puts `kanon:hc1:<hex64 commitment>` in the credential request `entropy`. A request without it is stored `unbound` and the plugin emits the `kanon::revocation::unbound` webhook event (topic `kanon_revocation`). Issuance is not blocked, but that credential never passes a Kanon verifier.
- Before any did:kanon credential goes out, revocable or not, the plugin refuses issuance when the VDR is inactive, the issuer org, its DID or the cred def is `REVOKED` or `ARCHIVED`, the schema or its owner org is `REVOKED` (`authorization` can never pass again), or the org lacks `canIssue`. Under a revocable cred def a `SUSPENDED` org, DID or cred def still issues, and the leaf waits in the queue until reinstatement. A non-revocable credential has no leaf to hold it back, and a verifier trusts a `SUSPENDED` org or DID, so non-revocable issuance needs the org, its DID and the cred def `APPROVED`. The chain cannot enforce this for an agent that does not run this plugin.
- Every chain read (that standing check, is the cred def revocable, does its registry have room for one more leaf after the queued ones, its attribute names) runs before the original `issue_credential`. A failed RPC read is retried twice (after 1 s and 2 s). If it still fails, or anything else in that step raises, issuance is refused: the plugin emits `kanon::revocation::failed` and raises `V20CredManagerError`, so ACA-Py stores the exchange `abandoned` with `error_msg` "did:kanon pre-issue check failed: <reason>" and sends the holder an `issuance-abandoned` problem report, with `auto_issue` and with the issue route alike. The issuer sends a new offer. So a revocable credential never goes out without its leaf record.
- The plugin wraps `V20CredManager.receive_request` and `issue_credential`. ACA-Py strips `cred_request` and `cred_issue` from the event payloads unless `debug.webhooks` is on, so the event payload alone cannot carry the entropy.
- One batcher per tenant and cred def sends `insertLeaves` every `batch_interval_s` or at 128 queued leaves, and emits `kanon::revocation::registered`. A retry after a lost receipt hits `DuplicateLeaf`, which carries the index, so the leaf is never added twice. Each record is flagged `insert_unconfirmed` before its insert is sent, and the flag is cleared only when the leaf's index is known or the insert was refused. A crash, a cancel or an RPC error after the send therefore leaves the flag in storage.
- A failed insert leaves the records `queued` with `error` set and `error_kind` either `refused` (the contract or the client refused it: paused, org or DID or cred def not `APPROVED`, VDR inactive, no key) or `transient` (an RPC error, the insert may have landed). Only `refused` means the chain is refusing writes. After a failed insert the batcher backs off, doubling the wait up to 5 minutes, and goes back to `batch_interval_s` once an insert lands, so a reinstated org or an unpause is picked up within 5 minutes.
- Some refusals are final: `RegistryFull`, `NotRevocable`, and a status refusal while the org, its DID or the cred def is `REVOKED` or `ARCHIVED`, or the schema or its owner org is `REVOKED`. Those records move to state `failed` (with `error`, `error_kind: refused`) and the plugin emits `kanon::revocation::failed` once per credential. Such a credential can never pass a Kanon verifier. When a batch does not fit in the 2^24 leaves of a registry, the leaves that fit are inserted first, and the rest fail with "revocation registry full, create a new cred def". Revoking a `failed` record marks it revoked without a transaction.
- A credential goes out before its leaf is inserted. If its org, DID or cred def is suspended while the leaf is still `queued`, the credential stays unusable until reinstatement. If the org, DID or cred def is archived or revoked first, the leaf fails for good and the credential never passes a Kanon verifier, even though it was issued while `APPROVED`. So before VDR governance executes a suspend, archive or revoke of an org, drain its queue: call `POST /revocation/flush` for each of its tenants until it returns `queued: 0`.
- Revoking a queued record looks its leaf up with `leafIndexOf` first. A flagged leaf that is not there yet is inserted and then revoked, so it beats a pending insert. A batcher that learns where a leaf landed never turns a revoked record active again, it revokes the new index. When that insert is refused or reverts (VDR inactive, no key, paused, org `SUSPENDED`) and the leaf is still not found, the record is stored `revoked` with `insert_unconfirmed` still set and `error` "insert unconfirmed and writes refused, retry the revoke". Retry the revoke once writes work again.
- Revoke goes out at once in chunks of 32. A not yet issued credential is dropped and never gets a leaf.
- After a restart the plugin queues the leaves left over: for the base wallet at startup, for a tenant on its first issuance or revocation call, or on `POST /revocation/flush`. Call that route per tenant at CrMS startup so a quiet tenant does not wait. It also builds the leaf of a credential that went out right before a crash. When that exchange record is already gone (auto-remove), the leaf cannot be built, so the record gets an `error` and the plugin emits `kanon::revocation::failed` once.
- One ACA-Py process owns a signer key. The batcher lock and the nonce handling are per process, so do not run two replicas that sign with the same tenant key.
- The Azure key backend has no create-if-absent call, so its no-overwrite check is a read then a write guarded by an in-process lock. Two replicas creating or importing a key for the same tenant at once can both write, and the last one wins. Run one replica per tenant key.

## VER-001 and VER-002

After the AnonCreds proof passes, the plugin reads the latest block once and rejects the presentation if it is more than 30 s old. Every VER-001 and VER-002 read then runs at that block, on the RPC endpoint that served it. Every `did:kanon` cred def in the presentation must have `authorization(...).authorized == true` and an active VDR, and each `identifiers[i].schema_id` must be the schema the cred def's chain record names (the holder can edit `schema_id` and anoncreds-rs checks schema restrictions against it). A `did:kanon` schema id with a cred def of another method fails too. Otherwise the presentation is rejected and the result carries `kanon_ver001::<reason>` messages. `authorized` includes the issuer org DID layer (`did`). A profile that has no Kanon service bound rejects every `did:kanon` presentation (`kanon_ver001::did:kanon plugin not configured for this profile`).

VER-002 then runs for every `did:kanon` cred def whose `revRegId` is set, whatever the proof request declared. It needs the `kanon_nonrev` referent and its value, recomputes the reveal digest from the CL proof and calls `verifyNonRevocation`, or `verifyNonRevocationAt` for a past date, with `eth_call` at the same block with 1,000,000 gas. On `ROOT_NOT_ACCEPTED` or `INVALID_AS_OF` it waits up to 6 s for a newer fresh head and checks again there. The `eth_call` runs with that block's timestamp, so a credential revoked just before the head was read can still pass for up to `graceSeconds` plus the head's age (at most 30 s) plus one block, about 92 s with the default 60 s grace. Failures are `kanon_ver002::<reason>::<cred_def_id>` with reason `kanon_rev_missing`, `kanon_rev_request`, `kanon_rev_unbindable`, `kanon_rev_binding`, `kanon_rev_rpc`, `kanon_rev_stale`, `kanon_rev_as_of`, `kanon_rev_invalid`, `kanon_rev_past_date` or `kanon_revoked`. The `ver001` mode applies to both checks, except that `warn` never accepts `kanon_revoked`.

`requested_attributes.kanon_nonrev` says which moment is asked about, and the plugin reads it from its own saved request, never from the presentation. `{"name": "kanon_nonrev"}` asks about now. `{"name": "kanon_nonrev_at:<unix seconds>"}` asks whether the credential was not revoked at that past moment, by the revoke date recorded on chain. Any other shape, or a name that starts with `kanon_nonrev` anywhere else in the request, fails with `kanon_rev_request`. A dated request that no revocable `did:kanon` credential answers fails with `kanon_ver002::kanon_rev_missing::-`. A check for a date is never tried again as a check for now, or the other way round. When the request answers a holder's proposal, the proposal's `kanon_nonrev` is dropped and the plugin always adds its own, for now, so a holder without Kanon support has to self attest it.

A holder may share a credential the wallet knows is revoked. The presentation then carries no proof for it, `verified` is false and `kanon_revoked` is the last message. The messages also carry one line with the wording to show, `kanon_nonrev_status::<now or dated>::<unix seconds or ->::<wording>`, so the standard present-proof record and webhook (`verified_msgs`) have it:

| Request | Result | Wording |
|---|---|---|
| now | passed | `not revoked now` |
| now | `kanon_revoked` is the only failure | `revoked` |
| dated | passed | `no revocation recorded as of 2026-06-01T00:00:00Z` |
| dated | failed | `could not confirm the status as of 2026-06-01T00:00:00Z` |

Any other failure of a check for now has no such line.

VER-002 does not read `non_revoked`, so a past date in it is refused. Leave it out and ask with `kanon_nonrev_at` instead. A request asks for a past date when the `non_revoked.to` that applies to an attribute or predicate (its own `non_revoked`, else the top-level one) is more than 60 s before the request is made, or before the proposal arrived when the request answers one. No `to`, or a later one, means now and is accepted. `POST /proof-request/prepare`, `/present-proof-2.0/create-request`, `send-request` and `records/{pres_ex_id}/send-request` answer 400 when such an item has a restriction that names a `did:kanon` v2 id. When the request names none and a `did:kanon` credential is presented for it, the presentation fails with `kanon_rev_past_date`. That check compares `to` with the creation time of the verifier's exchange record, so a request for now can be answered later. ACA-Py drops `non_revoked` for `did:kanon` cred defs before it verifies (`AnonCredsVerifier.non_revoc_intervals`), which is why the plugin has to check it.

ACA-Py 1.6 to 1.8 has no injectable hook for this: the present-proof v2 `anoncreds` format handler builds `AnonCredsVerifier(profile)` directly. The plugin wraps `AnonCredsVerifier.verify_presentation` at setup, which covers present-proof v2 with the `anoncreds` format. It also wraps `verify_presentation_w3c`, the DIF `DataIntegrityProof` path. A W3C presentation cannot carry `kanon_nonrev`, so it runs VER-001 and fails VER-002 with `kanon_rev_missing` for every revocable `did:kanon` cred def. The `indy` format handler never reaches `AnonCredsVerifier`, so the plugin wraps its `verify_pres` too and rejects every presentation that names a `did:kanon` id there, in `warn` mode as well. `did:kanon` presentations must use the `anoncreds` format. The checks on `non_revoked` and `kanon_nonrev` wrap `V20PresManager.create_exchange_for_request`, and `create_bound_request` and `verify_pres` of the `anoncreds` format handler. A dated `kanon_nonrev` in an `indy` format request is refused, because VER-002 never runs there.

## Tests

```bash
pip install -e ".[dev]"
pytest                      # unit tests, chain tests are skipped
```

Chain tests run against a local hardhat node with the v2 contracts deployed:

```bash
cd <contracts> && npx hardhat node --port 8622
KANON_LOCAL_RPC=http://127.0.0.1:8622 npx hardhat run scripts/v2/deploy-local.ts --network localhost
KANON_V2_RPC=http://127.0.0.1:8622 KANON_V2_DEPLOYMENT=<contracts>/deployments/v2/31337.json pytest
KANON_V2_RPC=http://127.0.0.1:8622 KANON_V2_DEPLOYMENT=<contracts>/deployments/v2/31337.json \
  python -m tests.v2.e2e.run_anoncreds_interop_v2
```

The contracts repo's `localhost` network points at port 8545. For another port, add `url: process.env.KANON_LOCAL_RPC` to that entry in a local copy of `hardhat.config.ts`, since the governance helper passes the RPC that way. Orgs, governed schemas, grants and status changes are set up through VDR governance proposals by `tests/v2/integration/hardhat/kanon_gov.ts`, which reuses `proposeAndExecute` from the contracts `scripts/v2/lib.ts`.

`scripts/copy_abis.py <contracts>` refreshes the ABI files from compiled contracts. `tests/v2/data/identifiers.json` and `tests/v2/data/revocation-v2.json` are copies of the sdk vectors, and `tests/v2/data/pre-rotation-v2.json` of the contracts `test/v2/vectors/pre-rotation-v2.json`. The chain tests reuse the vector org and cred def ids, so start each run from a fresh node. `test_revocation.py` verifies the vectors' dev Groth16 proof against the deployed `KanonNrVerifierV2`, so the vector copy must come from the same circuit build as the contracts.

The v1 tests under `tests/unit` need the `zk` extra and are not in the default test path.

## License

Apache-2.0. See `LICENSE`.
