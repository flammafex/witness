# Changelog

All notable changes to Witness should be recorded here.

This project is pre-1.0. Minor versions may include breaking changes until a
stable API policy is published.

## Unreleased (v0.11)

- **Long-term evidence records.** A gateway can timestamp each receipt's
  document hash and signed receipt through an RFC 3161 time-stamp authority
  and export standard RFC 4998 evidence records with the certificates and
  CRLs needed to check them later. The new `witness-custodian` imports those
  records under its own trust settings and renews them through another
  authority, so evidence survives the issuing operator. Records validate with
  the European Commission's DSS library; `interop/evidence/handoff.sh` runs
  the complete handoff. New migration `0005`; issuance is off by default.
  Failed TSA requests back off and hold new receipts for the next batch, a
  changed TSA URL takes over waiting batches, and the gateway reports
  evidence metrics. `witness-custodian watch` renews continuously, `status`
  reports `ok`/`due`/`overdue`/`expired`, every option can be set in the
  environment, and a `witness-custodian` Docker image and optional Compose
  service (`--profile custodian`) are included.
- **Signer connections (security, breaking).** The old private-address
  filter checked only hostnames. It refused hostnames that resolve to private
  addresses, such as Docker Compose service names, yet let IP addresses
  through, and the admin health check skipped it. It is replaced by one rule:
  the gateway contacts only the URLs in its configuration. Signer endpoints
  are checked at startup, redirects are never followed, and `HTTP_PROXY`-style
  environment variables are ignored. Private addresses are allowed.
- **Cacheable log tiles.** The gateway serves C2SP Merkle hash tiles and uses
  a SQLite index to build proofs and checkpoints without rereading the whole
  log. Receipt records are not published as entry bundles.
- **Standard log checkpoints (security).** The gateway publishes C2SP signed
  notes and signs them with a separate log key. Signers verify that signature
  and check that the log still extends the last checkpoint they accepted.
- **Independent witnesses.** The gateway can collect extra signatures from
  C2SP witnesses. Clients can require signatures from witnesses they choose,
  and the auditor can compare their checkpoints with the gateway's.
- **Checkpoint freshness.** Age now comes from signer clock readings, not a
  gateway clock reading.
- **Breaking:** the log endpoints, proof format, key history, and configuration
  changed. Use new databases and signer state. See
  [Migration to v0.11](docs/migration-0.11.md).

## v0.10 — protocol v2

Breaking: nothing signed or stored by earlier versions verifies or loads. See
`docs/migration-0.10.md` and `docs/architecture/protocol-v2.md`.

### Added

- **Signer-attested time (security).** Each signature binds the signer's own
  clock reading (`signed_at`). Verification counts a signature only if
  `signed_at` is within `time_policy.max_skew_secs` of the receipt timestamp
  and reports `signed_at_latest` ("existed no later than"), which dishonest
  signers can only make later. Signers refuse to sign after a wall-clock step
  and, with `require_clock_sync` on Linux, while the kernel clock is
  unsynchronized; `/health` reports clock status.
- **Stateful checkpoint signing (security).** New signer endpoints
  `POST /v1/checkpoint` and `GET /v1/checkpoint/state`. Signers durably store
  the last checkpoint they signed and refuse rollbacks, forks, and checkpoints
  without a valid consistency proof. The gateway retries once from the
  signer's reported size.
- **Key epochs and transitions (security).** Receipts and checkpoints carry
  `key_epoch`. Key changes are `KeyTransition` documents signed by both the old
  and new key sets and bound to the old set's digest, served at
  `GET /v1/key-history` and verified by clients against their pinned key file.
  Receipts from a compromise-retired epoch are accepted only with log inclusion
  at the transition's final checkpoint. `witness-node sign-key-transition`,
  `witness keys verify`, `witness keys digest`.

- **Signer checkpoint publication and split-view detection (security).**
  Signers publish the latest checkpoint they signed at public
  `GET /v1/checkpoint` (`SignerCheckpoint`), persisted together with their
  checkpoint state before any signature is returned. The gateway adds
  `GET /v1/log/consistency-proof` (bare proofs between any two sizes).
  `witness-auditor --signer <id>=<url>` checks every signer's checkpoint
  against the gateway's history and records `split_view` anomalies with
  signed evidence.
- **Checkpoint freshness (security).** The gateway re-signs the current tree
  every `WITNESS_CHECKPOINT_REFRESH_SECS` (default 600, `0` disables) and
  replaces the stored checkpoint for that size. The auditor reports
  `stale_checkpoint` after `--max-checkpoint-age` (default 3600);
  `witness verify-proof` and `log sth --verify` accept `--max-checkpoint-age`.

### Changed

- Signing messages are domain-separated per object kind (receipt, checkpoint,
  key transition).
- Log and batch leaves commit to the full receipt record (`receipt_leaf`).
- `threshold` must be a majority of signers.
- `ProofBundle` carries an authenticated log inclusion proof instead of an
  unauthenticated per-batch path; verification fails if a present proof fails.
- Flat `signatures` lists on receipts and checkpoints; `signed_at` per
  signature.
- Gateway refuses to start if the job signing window exceeds the network's
  `max_skew_secs` or `network.json`'s epoch differs from the key history.

### Removed

- Federation and external-anchor code, types, config keys, and database
  tables; `/v1/anchors/:hash`; `/v1/proof/:hash`; `witness anchors`;
  `--peer-config`.

## v0.9

v0.8.6 is the pre-pivot pin tag. Downstream consumers should pin it before
upgrading to the v0.9 line.

### Removed

- **External anchoring and federation cross-anchoring (scope reduction).** The
  Internet Archive, Trillian, DNS TXT, and Ethereum anchor providers,
  `/v1/federation/*` routes, and federation cross-anchor verification are
  removed. `federation` and `external_anchors` keys in `network.json` are inert
  but tolerated so existing deployments keep loading; the keys may be dropped
  in a later release. Product scope is now self-hosted m-of-N co-signed
  timestamp receipts. See `docs/migration-0.9.md`.
- Removed the pre-launch Freebird integration, token-bearing request/config
  claims, guide, and smoke test. Public deployments now use bounded gateway
  admission and deployment-level controls.

### Added

- **Rust SDK — `witness-client` crate** (`crates/witness-client`): a typed,
  keyless client SDK covering the full attestation lifecycle, the
  transparency-log read surface, optional WebSocket push (`ws` feature), and
  local verification. Local `verify*` functions are thin wrappers over
  `witness-core` (single trust root). `witness-cli` now builds on this crate.
- **TypeScript SDK — `@witness/sdk`** (`sdk/ts/`): ESM-first package with the
  full client surface, a `./verify` subpath, a typed error hierarchy, and
  WebSocket support. Types are generated from `witness-core` serde definitions
  via a zero-diff CI gate (never hand-maintained).
- **WASM verifier — `witness-core-wasm` crate**: compiles `witness-core`'s
  verification functions to `wasm32-unknown-unknown` (spec §4.3 Path A),
  backing `@witness/sdk`'s local `WitnessVerifier` with a single trust root.
- **Golden vectors + conformance gate**: deterministic golden vectors in
  `sdk/vectors/` (generated by `crates/witness-core/src/bin/gen_vectors.rs`,
  verified by `crates/witness-core/tests/golden_vectors.rs`); the TS SDK runs
  every vector and must pass 100% (spec §4.2 release gate).
- **Typegen pipeline**: `schemars` derives on `witness-core` wire types and a
  generator bin (`gen_ts_types`) emitting JSON Schema → TS interfaces, with a
  drift CI gate.
- **Publishable TypeScript package**: `@witness/sdk` now carries the Apache-2.0
  license, targets Node 22+, declares scoped-public npm publication metadata,
  and includes a `npm pack --dry-run` release gate.
- **Authoritative generation drift gate**: `scripts/check-generated-drift.sh`
  regenerates the TS schema/types, golden vectors, and OpenAPI document, then
  fails closed on any diff; CI and TypeScript publication invoke it.

### Changed

- **Terminology (docs and public claims):** the product is described as a
  self-hosted timestamp service whose receipts need a minimum number of
  signatures from separate signing servers. Headline and claim positions no longer say threshold
  signature, quorum, or federation, and service claims no longer describe the
  service as anonymous. `docs/concepts/threshold-signatures.md` is the canonical
  definition: counted individual Ed25519 signatures, not a single cryptographic
  threshold signature. Config keywords and wire field names keep their existing
  spelling (`threshold`, `witnesses`, `witness_id`) because those are frozen.
- **Frozen wire contract:** the attestation-job API is public API for v0.9 and
  will not change shape: `POST /v1/attestations`, `GET /v1/attestations/:hash`,
  the `signed_attestation` and `witness_id` fields, `/v1/verify`, and the
  `/v1/network` verification-config fields. `docs/migration-0.9.md` records the
  full list for downstream consumers.
- **WebSocket:** pre-confirmation reservation broadcasts are removed and only
  confirmed attestations are broadcast; `WITNESS_WS_AUTH_TOKEN` is required,
  and when it is unset `/ws/events` is disabled with HTTP 503 rather than
  falling back to an unauthenticated stream.
- **Read-endpoint rate limiting:** unauthenticated `GET /v1/*` routes now use
  per-client-IP governor token buckets in two classes. Attestation polling
  (`GET /v1/attestations/{hash}`) defaults to
  `WITNESS_RATE_LIMIT_ATTESTATION_POLL_RPS=20` /
  `WITNESS_RATE_LIMIT_ATTESTATION_POLL_BURST=40`; the remaining read routes
  (config, network, anchors, proof, bundle, log sth/sth-at-size/consistency/
  proof) default to `WITNESS_RATE_LIMIT_READ_RPS=5` /
  `WITNESS_RATE_LIMIT_READ_BURST=10`. A rate of `0` disables that class.
  `/health`, `/metrics`, `/admin/*`, all POST routes, and `/ws/events` are
  exempt. Rejections return HTTP 429 with a `Retry-After` header, and the
  client IP is resolved with the same trusted-proxy-aware `real_ip` rules as
  attestation admission.
- **Batching (fix):** batch closure and signed checkpoints no longer depend on
  federation mode. Previously the documented v0.9 config (no federation block)
  issued receipts but never batched them or published checkpoints. The period
  is now `WITNESS_BATCH_PERIOD_SECS` / `--batch-period-secs` (default `60`, `0`
  disables); `federation.batch_period` is ignored.
- **Checkpoint reliability (fix):** checkpoint signing now verifies each
  signer response before counting it, so one bad response no longer causes a
  missed checkpoint when enough healthy signers exist. A missing or failed
  checkpoint is retried on every tick and at startup, without needing new
  submissions, and is never stored twice for the same tree size.
- **Breaking — verification defaults (security):** `witness verify` requires
  `--network-config` (pinned keys) or an explicit `--trust-gateway`, and accepts
  `--hash`/`--data` to bind the receipt to the expected file. `verify-proof`
  fails (non-zero) when any present proof layer fails and gains
  `--require-log-inclusion`, which requires an inclusion proof under a signed
  checkpoint. `log sth|consistency --verify` require a pin or
  `--trust-gateway`. `status`/`attest` no longer call an unverified signature
  count "verified".
- **Breaking — SDK hash binding (security):** the Rust and TypeScript clients
  reject attestation responses whose hash or inner attestation differs from the
  request. Added `verify_for_hash` / `verifyForHash`. Rust
  `verify_log_inclusion` now takes a `NetworkVerificationConfig` and checks the
  checkpoint signatures; the unauthenticated check is renamed
  `verify_log_inclusion_path`.
- **Deployment (security):** Docker Compose no longer mounts every signer's
  private key into every signer and the gateway; each signer has its own
  volume and the gateway sees only public keys and bearer tokens.
- **Docs:** README claims corrected — removed "instant receipts", the
  unbenchmarked 100–500 req/s figure, and "clock manipulation requires
  collusion"; added what a receipt does and does not prove, timestamp
  tolerance, and an accurate RFC 3161 comparison.
- **Repo hygiene:** documentation is reconciled with the v0.9 scope — removed
  anchor and federation guides are retitled as historical, stale threat-model
  claims about anchoring mitigations are dropped, and the "CI gates" gap entry
  is corrected (`.forgejo/workflows/ci.yml` runs fmt, clippy, workspace tests,
  and a release build).
- **Phase 3 verification contracts:** `witness-auditor check` and `watch` now
  require an independently supplied, validated network configuration and never
  use the audited gateway's `/v1/network` as a trust anchor. `witness verify`
  accepts confirmed saved job snapshots while rejecting nonconfirmed or malformed
  snapshots; failed verification exits non-zero in text and JSON. `verify-proof
  --hash` binds the fetched bundle to the requested hash, while `--online`
  remains an explicit online trust choice.
- **Proof semantics:** `/v1/proof/:hash` exposes the exact batch `tree_size`.
  `MerkleConsistent` now names structural Merkle self-consistency only; it is
  not authenticated batching or a published-log commitment. `Basic` remains
  home threshold-signature verification, and `Federated` requires valid
  structural inclusion plus the configured distinct peer cross-anchors.
- **Breaking (pre-launch):** Removed BLS support. Witness now accepts Ed25519
  multisignatures only; legacy BLS configurations and aggregate receipts are
  unsupported and rejected, with no compatibility migration.
- **Spec correction (not a protocol change):** hex decoding in the SDKs now
  matches actual `hex::decode` behavior — decoders accept mixed-case hex and
  reject odd-length strings and non-hex characters. The previous spec §3.4
  wording ("reject uppercase") was factually wrong about `hex::decode`, which
  accepts uppercase. Wire emission is unchanged (still lowercase). The pure-TS
  `decodeHex` was updated to accept uppercase; the WASM verification path
  already did. Golden vectors regenerated (`wire.json` gains `hex_adapters.decode`
  accept/reject cases). **Security-sensitive change.**
- **SDK:** added the missing Rust `verify_log_inclusion` mirror to
  `witness-client` (a thin wrapper over `witness-core`), and added a
  `tree_size`-vs-STH equality check to both the TS `verifyLogInclusion` and the
  new Rust `verify_log_inclusion` (position-awareness, spec §3.6). SDK minor
  version bumped to 0.8.0.
- **Wire/config contract:** `/v1/network` is documented as the secret-free
  `NetworkVerificationConfig`; `/v1/config` remains informational. Federation
  reaches `Federated` only with valid configured peer cross-anchors and pinned
  peer verification configs, and is not Byzantine consensus.
- **TypeScript wire behavior:** Rust `u64` fields are exposed as
  `number | bigint` through the lossless JSON codec; exact query values are
  preserved, unsafe numeric inputs are rejected, and echoed/request hashes are
  canonical lowercase hex. The explicit signature-union decoder rejects
  partial or ambiguous shapes.
- **WebSocket behavior:** `auth_required` is recognized in every message
  position; tokenless challenges raise `AuthRequiredError` without reconnecting,
  token-authenticated streams continue, first events are accepted when no
  challenge is sent, and close/abort cancels reconnect timers.
- **Release documentation:** added the npm publication procedure and dry-run
  package review to the release checklist. The SDK remains pre-1.0 and
  unaudited; publishing does not imply security audit or Byzantine-fault
  tolerance.
- **BLS documentation:** corrected the `blst::min_sig` orientation throughout
  the release notes, codemaps, and BLS example: 48-byte G1 signatures and
  96-byte G2 public keys.

### Security

- `AttestationSignatures` deserialization now implements the
  spec §3.5 discrimination rule via an explicit decoder in
  `signature_scheme.rs`, rejecting ambiguous payloads (those carrying both the
  multi-sig `signatures` key and either aggregated key) as a `DecodeError`
  instead of silently accepting them as `MultiSig` (the previous
  `#[serde(untagged)]` first-variant-wins behavior). `Serialize` output is
  byte-identical; only pathological inbound payloads are rejected. Golden
  vectors regenerated (`wire.json` version 2). **Security-sensitive change.**

## 0.7.0 - 2026-08-02

### Added

- Test hardening for witness-node signing admission (missing/wrong bearer token,
  token-rotation grace, timestamp skew, wrong network, corrupt key) and for
  gateway STH signing (Ed25519/BLS persistence and verification, threshold not
  met, garbage signatures rejected, empty-log short-circuit).
- `WitnessClientTrait` abstraction so STH signing in `BatchManager` and
  signature collection share one mockable seam for the test suite.

### Changed

- **Security:** Federation bearer-token validation now compares tokens in
  constant time (`witness_core::constant_time_eq`), matching the
  attestation-facing auth path and closing the last non-constant-time auth
  check in the gateway. **Security-sensitive change.**
- Internal: split `crates/witness-gateway/src/server.rs` (~1390 lines, the
  largest file) into a `server/` module directory — `mod.rs`, `routes.rs`,
  `ws.rs`, `federation_auth.rs`. Purely cosmetic; route registration, handler
  behavior, and public paths are unchanged.
- Internal: deduplicated hash decoding and Merkle inclusion-proof construction
  across the gateway handlers.
- Removed dead `/v1/timestamp` location blocks from the nginx template (the API
  moved to `/v1/attestations` in 0.6.5).
- Fixed `examples/start-triple.sh` launching gateway 3 on port 5002 (collision
  with gateway 2) instead of 5003.

### Fixed

- `examples/demo.sh` still called the pre-0.6.5 `timestamp`/`get` subcommands and
  verified the job-response wrapper instead of the signed attestation; it now
  uses `attest`/`status`, polls until the job is `Confirmed`, and verifies the
  extracted `signed_attestation`.
- Example config generators (`setup.sh`, `setup-gateway.sh`, `setup-triple.sh`,
  `federation/setup.sh`, `bls/setup.sh`) emitted `localhost` witness endpoints,
  which the gateway's SSRF `SafeResolver` rejects; they now emit `127.0.0.1`
  literals (the nodes' actual bind host), so the example network works while
  keeping SSRF protection intact.

## 0.6.5 - 2026-07-18

### Added

- Durable, idempotent attestation jobs with leased recovery and bounded retry
  backoff across quorum outages and gateway restarts.

### Changed

- **Breaking:** Replaced `POST`/`GET /v1/timestamp` with
  `POST`/`GET /v1/attestations`. Clients must submit and poll attestation jobs.
- Confirmation is now gated on local threshold-signature verification; only
  confirmed canonical attestations enter batches, logs, proofs, and bundles.

### Fixed

- Duplicate submissions now reuse one atomically reserved canonical tuple and
  sequence, including while work is pending or retried.

## 0.6.0 - 2026-06-26

### Changed

- **Breaking:** Attestation and signature JSON serialization now encodes byte
  fields (`[u8; 32]` hashes, `Vec<u8>` signatures) as lowercase hex strings
  instead of integer arrays. A new `serde_hex` module in `witness-core` backs
  this. Clients and auditors must decode hex where they previously read arrays.
  **Security-sensitive change (attestation serialization format).**
- Switched HTTP client TLS backend from native-tls (OpenSSL) to rustls. This
  eliminates the OpenSSL native dependency, simplifying cross-compilation and
  static linking. Certificate validation behavior is unchanged (system root
  store via rustls-native-certs). **Security-sensitive change.**
- Disabled default features on `metrics-exporter-prometheus` (drops the
  `push-gateway` feature and its `hyper-tls`/`native-tls` dependency). The
  gateway only uses the Prometheus scrape endpoint (`http-listener`), so this
  removes the last OpenSSL transitive dependency without behavior change.
- Updated Freebird token handling to accept only the current token file shape
  with `token_b64`.
- Updated Witness-to-Freebird verifier requests to send the current
  `{ "token_b64": "..." }` contract.

### Added

- Forgejo Actions release workflow (`.forgejo/workflows/release.yml`) that
  builds a native x86_64 Linux binary archive and publishes it to the Forgejo
  releases page with SHA-256 checksums.
- Added security policy, threat model, release packaging notes, contribution
  guide, and Freebird integration guidance.

### Fixed

- Applied Rust formatting across the workspace.
- Fixed clippy warnings in Merkle proof tests and gateway reconciler scaffolding.
