# Design RFC: External Anchoring v2 and Durable Jobs

**Status:** withdrawn — external anchoring is removed in v0.9

This RFC defines the v2 external-anchor objects, APIs, and durable job
processing model. It is a proposal for a future implementation, not a
description of the current gateway. Current behavior is described in
[Workers](workers.md) and [Anchoring model](anchoring-model.md); for example,
the current anchor manager persists successful proofs only after the configured
minimum is reached. Nothing in this RFC claims that a provider record is
verified.

## Compatibility and scope

v2 is a clean breaking change with **no legacy support**: no v1 readers, dual
writes, field aliases, old endpoint support, row conversion, or backfills. On
startup, an unsupported database schema or migration history MUST fail closed
with no writes. v2 accepts a fresh database, or an explicitly operator-confirmed
destructive **full database reset** only. Reset is never automatic; operators
must export anything needed before deleting the complete database, and the
implementation MUST NOT silently reinterpret old rows.

This RFC changes external anchoring and its jobs only. These core invariants
are unchanged and MUST remain byte- and behavior-compatible:

- attestation fields, canonical attestation serialization, and Ed25519
  threshold signature verification;
- RFC 9162 Merkle hashing, batch membership, STH construction, and STH-chain
  consistency; and
- federation cross-anchor contents, signatures, network identities, and
  verification rules.

Anchoring is post-confirmation durability evidence. It MUST NOT alter an
attestation, batch root, STH, sequence, federation result, or core proof level.

## Canonical `AnchorSubjectV2`

Every provider receives the same subject for a closed existing
`AttestationBatch`. The subject is not the document and contains no document
content. It is the domain-separated byte encoding below, followed by its
SHA-256 digest where a provider needs a fixed-size value:

```text
ASCII("witness-anchor-subject/v2") ||
u32be(len(network_id_bytes)) || network_id_bytes ||
u64be(batch_id) ||
merkle_root ||
u64be(period_start) ||
u64be(period_end) ||
u64be(attestation_count)
```

`network_id_bytes` are the existing `AttestationBatch` network ID bytes,
length-prefixed by byte length. There is no invented NUL/content constraint or
normalization. `batch_id` is the existing unsigned 64-bit batch ID;
`merkle_root` is exactly 32 bytes; and period start, period end, and attestation
count are the existing unsigned 64-bit batch values. The domain tag is fixed
and has no separator because the following field has an explicit length.

`anchor_subject` is `SHA-256` of exactly those bytes. Providers MAY carry the
decoded batch fields for their native protocol, but MUST carry or deterministically
derive this subject. JSON serialization, map ordering, locale formatting, and
provider-specific field ordering MUST NOT define it. Invalid lengths, an
inconsistent batch snapshot, or a root of the wrong size is a terminal
data/configuration error, not a retryable provider failure.

## Typed providers, identities, and evidence

Provider configuration is a tagged typed value. The v2 provider set is:

```text
InternetArchive { collection, save_base_url }
TransparencyLog { endpoint, log_id, public_key? }
DnsTxt          { domain, resolver_policy }
Evm             { chain_id, rpc_url, destination, confirmation_policy }
```

The wire representation MUST preserve the tag and reject unknown variants.
Provider-specific fields are validated before a job is admitted. Each typed
provider also has typed evidence, including at least:

| Type | Required evidence (besides provider ID, subject, and timestamps) |
| --- | --- |
| Internet Archive | submitted data-URL digest, returned capture/archive locator when available, and response metadata |
| Transparency log | `log_id`, entry/leaf identifier, returned inclusion material when available, and response metadata |
| DNS TXT | canonical queried name, observed TXT RRset/value digest, resolver observation metadata, and TTL when available |
| EVM | `chain_id`, destination, transaction hash when known, receipt/block identifiers when known, calldata/subject digest, and receipt status |

The public-safe provider identity/policy object is separate from the
secret-bearing execution configuration. Public-safe fields MAY include a
stable provider ID, provider type, policy identifiers, IA collection identity,
transparency-log ID/public key, DNS domain/resolver policy, EVM chain and
destination policy, and explicitly safe provider locators. The execution
configuration contains endpoints, authentication material, wallet private
keys, API/RPC credentials, and opaque secret references. Opaque secret refs
are handles only; their resolved values MUST never enter public objects.

No public object, `NetworkVerificationConfig`, `AnchorTrustConfigV2`, anchor
status, bundle, log, or error text may contain a bearer token, API key, wallet
key, private key, credential, or secret-bearing endpoint. A public fingerprint
MUST be computed only from canonical public-safe identity/policy fields and
MUST never hash or otherwise encode secret-bearing configuration. Safe public
locators may be exposed only when the provider policy explicitly permits it.

Each configured provider has an operator-assigned immutable `provider_id`. It
is a stable logical identity, not a URL, credential, array index, or display
name. A job stores that ID and an immutable configuration revision snapshot.
Evidence remains attributable to that provider and snapshot after configuration
changes.

Evidence is an observation, not automatically a verified proof. Its verification
result is exactly one of:

```text
unverified_presence
unsupported
invalid
verified { policy }
```

Until a provider-specific policy and verifier exists, v2 MUST use
`unverified_presence` or `unsupported` as applicable and MUST NOT claim that an
IA, transparency-log, DNS, or EVM record has been cryptographically verified.

## Jobs, leasing, and verification semantics

The provider job state is exactly one of:

```text
pending | submitted | retryable | indeterminate | evidence_recorded | failed
```

Leasing is orthogonal metadata, not a job state. A job may carry an opaque
random lease token, lease expiry, attempt count, and claim timestamps while its
state remains one of the six values above. `submitted` means a submission
reference was durably recorded and follow-up/reconciliation may be needed.
`evidence_recorded` means the provider response was typed-decoded and exactly
bound to the expected subject, batch, network, provider ID, and configuration
revision. `indeterminate` means an outbound operation may have taken effect but
its result cannot safely be identified. `failed` is terminal under the retry
policy; it is not evidence.

The core proof level remains exactly `Basic`, `MerkleConsistent`, or `Federated`,
computed only from unchanged core layers. `MerkleConsistent` is structural
self-consistency of supplied Merkle data, not authenticated batching or a
published-log commitment. No job state or evidence verification result,
including `verified { policy }`, MAY promote those levels. Anchor availability
is separate per-provider information; anchor failure MUST NOT demote a valid
core level.

## Secret-free trust configuration

Public verification uses the existing `NetworkVerificationConfig` plus a
secret-free `AnchorTrustConfigV2`. The anchor trust config contains only public
provider identity and policy fields, such as provider IDs, public-safe
configuration revisions/fingerprints, IA collection identity, transparency-log
keys/log IDs, DNS domain/resolver policy, and EVM chain/destination policy. It
MUST contain no bearer token, API key, wallet key, private key, secret ref, or
secret-bearing execution endpoint.

A verifier uses this config to decide which provider identity and policy it
trusts; it does not trust an endpoint or provider label copied from an
untrusted object. Until provider policies/verifiers are specified, clients
display evidence as an unverified observation and retain the core result
independently.

## v2 APIs

These are the only canonical routes in this design; v1 routes are unsupported.

### `GET /v2/attestations/{hash}/anchors`

The hash path is parsed as the canonical hash representation. A malformed hash
returns `400`; a well-formed hash with no attestation returns `404`. A known
attestation returns `200`, including before batching. The endpoint is a read
only status operation: it MUST NOT create work, retry a job, or expose secrets.

The response contains the attestation hash, optional closed batch and
`anchor_subject`, `required_provider_count`, and aggregate job information:

```text
aggregate_state: pending | submitted | retryable | indeterminate |
                 evidence_recorded | failed
counts: {
  pending, submitted, retryable, indeterminate, evidence_recorded, failed
}
recorded_provider_count
required_satisfied
providers: [ ... per-provider state and completed evidence ... ]
```

`counts` covers the complete immutable provider snapshot for the batch. The
aggregate state is deterministic: `evidence_recorded` when the required count
is satisfied; otherwise `indeterminate` if any job is indeterminate;
`retryable` if any job is retryable; `submitted` if any is submitted; `failed`
if all jobs are failed; and `pending` otherwise. Counts remain authoritative
when more than one state is present. Distinct jobs in
`evidence_recorded` count once toward `recorded_provider_count`; workers
continue all configured jobs after `required_satisfied` becomes true.

For an attestation not yet in a closed batch, the provider set is empty, the
subject is null, and this is not an anchor failure. Per-provider entries use
stable IDs and immutable snapshot revision data, plus job state and completed
evidence where present. Pending, failed, and indeterminate job information is
valid status output; it is not evidence and is never included in a bundle.

### `GET /v2/bundles/{hash}`

Malformed hash returns `400`; an unknown hash returns `404`. A known hash
returns a bundle containing the unchanged signed attestation and applicable
completed core material, plus only typed evidence from jobs in
`evidence_recorded`. The v2 bundle MUST NOT contain an STH, provider job state,
pending/failed/indeterminate state, negative/absence state, or provider secret.
It also MUST NOT contain a not-yet-typed or not-exactly-bound provider response.

Evidence in a bundle carries its provider identity, immutable snapshot binding,
subject binding, and exactly one verification result from the set above. An
`invalid` result is a completed verifier result on included evidence, not a
job failure or evidence-lifecycle state. Until a policy verifier exists,
verification is `unverified_presence` or `unsupported`, never `verified`.
The bundle's core verification result is independent of these observations and
can never be promoted by them.

## Atomic creation and durable processing

Closing a batch and creating its anchoring work is one database transaction.
The transaction MUST insert the existing batch, all membership rows, and
exactly one job for each uniquely identified provider enabled by the effective
configuration snapshot. `required_provider_count` is validated as
`1..=unique_enabled_provider_ids` at closure. Job uniqueness is exactly
`(batch_id, provider_id)`; configuration revision is immutable snapshot data,
not part of the uniqueness key. No job is created for an attestation outside a
closed batch.

Each job stores the subject, provider identity, immutable public-safe and
execution snapshot references, state, attempt count, next-attempt time,
bounded error code, an internal operation ID, and timestamps. Claims atomically
attach a lease to due `pending` or `retryable` jobs. Completion and every state
transition require the current live lease token. Startup and normal scans
reclaim expired leases. Restart recovery requires no in-memory queue.

The internal operation ID is persisted before any outbound operation and is
stable for the job's logical submission. Providers receive an idempotency key
only where that provider supports idempotency keys; when supported, it is
derived from the v2 operation identity and persisted. Otherwise the provider's
documented deterministic lookup/reconciliation mechanism is required.

After a provider accepts a submission or returns a provider reference, the
worker MUST persist the submission reference immediately, before follow-up
polling or receipt work. An error after the request may have reached the
provider is indeterminate: the worker first reconciles by supported idempotency
key, submission reference, deterministic subject lookup, transaction hash, or
provider read operation. If the result cannot be established, it records
`indeterminate` and MUST NOT blindly submit again.

Evidence is persisted only after typed decoding succeeds and exact binding to
the expected subject, closed batch, network, provider ID, and immutable
configuration revision succeeds. Each provider's evidence is committed in its
own immediate transaction; the worker MUST NOT wait for
`required_provider_count` or another provider before making that evidence
visible. A provider response cannot be treated as evidence merely because it
has an HTTP success status.

`job_scan_interval` is the durable scheduler's scan/wake interval. It is not
batch coalescing, a condition for combining jobs, retry backoff, or a provider
timeout. V2 removes `anchor_period`; it MUST NOT accept or interpret that v1
field. Due time and retry policy are stored per job; retry backoff has separate
bounded configuration and fields. A scan finds every due job, including jobs
created between scans and recovered jobs.

## Provider execution requirements

- Every outbound HTTP, RPC, archive, log, and resolver operation has explicit
  connect, request, and total deadlines. No provider can hold a lease forever.
- Retryable transport failures use bounded exponential backoff with jitter and
  a maximum attempt/age policy. HTTP status and provider response classes are
  mapped explicitly; malformed responses are not successful evidence.
- Every configured URL is validated at startup and immediately before use.
  SSRF policy rejects loopback, private, link-local, multicast, unspecified,
  reserved, and metadata-network addresses; redirects are disabled or
  revalidated; DNS resolution and connect targets are checked to prevent
  rebinding. The same policy applies to EVM RPC and transparency-log endpoints.
  DNS TXT uses only the configured resolver policy and canonical query names.
- TLS certificate and hostname verification remain enabled. Credentials are
  sent only to the configured provider and redacted from diagnostics, metrics,
  traces, and errors.
- EVM execution persists transaction intent before broadcast and reconciles
  known transaction hashes, receipts, chain ID, destination, and confirmation
  policy. An unknown broadcast outcome is `indeterminate`, never a reason to
  broadcast again.

## Configuration changes and operations

Configuration is snapshotted at batch closure. Adding a provider affects future
batches only. Removing or disabling a provider affects future batches only;
incomplete jobs from an older snapshot retain that snapshot and continue, or
receive an explicit terminal operator action. They MUST NOT be silently
rewritten to the new provider set. Historical evidence remains immutable.

A credential or endpoint rotation creates a new immutable revision. A change
of provider meaning, trust identity, chain, log, DNS domain, or archive
collection requires a new `provider_id`; existing jobs and evidence are never
rewritten or backfilled. `required_provider_count` and other minimum/config
changes are future-only and do not alter closed batches, their job set, or core
proof levels. `job_scan_interval` changes scan cadence only; V2 has no
`anchor_period` field.

Operators MUST monitor retryable and indeterminate jobs, lease expiry,
provider latency, evidence persistence, and credentials. They MUST resolve
indeterminate side effects before destructive reset or provider identity reuse.

## Unresolved verifier-policy decisions

This RFC intentionally leaves these decisions open for a maintainer/provider
policy RFC. Implementation MUST not silently choose them or claim verification:

1. Internet Archive authenticity, capture selection, and retention policy;
2. transparency-log identity, signed-head/inclusion requirements, and
   checkpoint trust;
3. DNS authoritative-chain/DNSSEC requirements, resolver trust, and TTL policy;
4. EVM finality depth, reorganization handling, destination contract policy,
   and acceptable receipt semantics; and
5. whether a future provider verification result is display-only or can add a
   separately named assurance level, never by changing `Basic`,
   `MerkleConsistent`, or
   `Federated`.

## Documentation, schema, and acceptance criteria

Before implementation is accepted, update the v2 API, configuration,
proof-format, operations, verification, SDK, and CLI documentation to match
the final wire objects and policies. Add release documentation and canonical
subject test vectors. Document destructive reset warnings, credential handling,
secret-reference boundaries, and the unsupported-schema fail-closed behavior.

The implementation and generated schema artifacts must include acceptance
tests covering:

- exact `AnchorSubjectV2` vector bytes/digest from an existing
  `AttestationBatch`, typed provider/evidence decoding, stable IDs, and
  exclusion of secrets from status, bundles, logs, metrics, and errors;
- schema generation and rejection of unknown/malformed variants, unsupported
  database/migration history, automatic reset attempts, and incomplete reset;
- atomic batch/membership/job creation, exact `(batch_id, provider_id)`
  uniqueness, required-count bounds, continuation after satisfaction, and
  future-only provider/minimum changes;
- orthogonal leases, concurrent claims, expiry/restart recovery, aggregate
  state/count calculation, bounded retry scheduling, and
  `job_scan_interval` semantics with rejection of `anchor_period`;
- immediate per-provider submission-reference/evidence visibility, typed
  decode and exact-binding rejection, and preservation of all six job states;
- idempotent replay where supported, deterministic reconciliation where not,
  every indeterminate-side-effect path, and EVM unknown-broadcast recovery;
- URL/DNS SSRF, rebinding, redirect, TLS, timeout, credential-redaction, and
  secret-reference security tests; and
- `/v2/attestations/{hash}/anchors` and `/v2/bundles/{hash}` malformed/unknown
  hash responses, SDK/CLI decoding, bundles excluding STH/jobs/pending/negative
  state, and core levels unchanged for every provider outcome.
