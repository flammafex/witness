# Repository Atlas: witness

## Project Responsibility

Witness is a self-hosted m-of-N co-signed timestamp receipt service. Clients
submit SHA-256 hashes; the gateway collects an m-of-N multi-signature (counted
individual Ed25519 signatures, one per signing server) over an attestation and
returns a receipt only after the configured required signer count is met. It is
a self-hosted timestamp service: the operator runs the gateway and the signing
servers, owns the keys, and serves secret-free verification configuration so
clients and auditors can verify receipts themselves. Bounded gateway admission
and deployment-level abuse controls protect capacity.

Pre-1.0 and unaudited. There is no consensus layer: the gateway is not
Byzantine-fault-tolerant, and receipts prove that the configured signers signed
a tuple, not that honest signers agree on a global history. Crate boundaries are
strict: signing and verification logic lives only in `witness-node` and
`witness-gateway`; `witness-core` is the shared trust root (types, crypto,
Merkle/log/proof verification). Migrations are forward-only SQL compiled in via
`sqlx::migrate!`.

External anchors (Internet Archive, Trillian, DNS, Ethereum) and federation
cross-anchoring are removed in v0.9; `network.json` still tolerates their config
keys so existing deployments load unchanged. See
[`docs/migration-0.9.md`](docs/migration-0.9.md).

## System Entry Points

- `crates/witness-gateway/src/main.rs` — main gateway binary (HTTP API, signature collection, storage, batching)
- `crates/witness-node/src/main.rs` — per-signer signing service binary (holds private key)
- `crates/witness-cli/src/main.rs` — `witness` CLI (client-only, local verification; confirmed job snapshots and proof-hash binding)
- `crates/witness-auditor/src/main.rs` — independent RFC 9162 STH-chain auditor (check/watch require a pinned config and never trust target `/v1/network`)
- `Cargo.toml` — workspace dependency manifest + release profile (opt-level 3, LTO, 1 codegen unit)
- `README.md` — user-facing documentation

## Repository Directory Map

| Directory | Responsibility Summary | Detailed Map |
|-----------|------------------------|--------------|
| `crates/` | Seven-crate Rust workspace: core (trust root), node (signing), gateway (API/aggregation), cli (client), auditor (STH-chain audit), client (Rust SDK), core-wasm (WASM verifier). | [View Map](crates/codemap.md) |
| `crates/witness-core/` | Shared trust root: all domain types, Ed25519 multi-signature verification, RFC 9162 Merkle/STH/log proof verification, ProofBundle verification, canonical `Attestation::to_bytes()` signing message. Pure library, no keys or I/O. | [View Map](crates/witness-core/codemap.md) |
| `crates/witness-node/` | Per-signer signing service: holds private key (zeroized on drop), countersigns attestations via `POST /v1/sign` behind constant-time bearer auth + per-IP rate limiting. | [View Map](crates/witness-node/codemap.md) |
| `crates/witness-gateway/` | Main binary: public HTTP API, bounded admission/dedupe, per-IP GET read rate limiting, durable lease-based workers collecting + verifying individual signer signatures, batch Merkle closure, RFC 9162 STH issuance, admin/metrics/auth-required confirmed-only WebSocket, SSRF-safe outbound HTTP. | [View Map](crates/witness-gateway/codemap.md) |
| `crates/witness-cli/` | `witness` binary: pure gateway HTTP client — submits hashes, polls attestation jobs, locally verifies co-signed attestations and full proof bundles with witness-core crypto against fetched or offline `NetworkVerificationConfig`s. | [View Map](crates/witness-cli/codemap.md) |
| `crates/witness-auditor/` | Independent auditor continuously walking a gateway's RFC 9162 log: verifies STH multi-signatures + consistency proofs against an independently pinned config, persists every accepted STH and anomaly in SQLite so rollbacks survive restarts, and never trusts target `/v1/network`. No keys, no signing. | [View Map](crates/witness-auditor/codemap.md) |
| `crates/witness-client/` | Rust SDK: typed keyless HTTP client for the attestation/read surface with optional WebSocket push and local verification wrappers over `witness-core`. | — |
| `crates/witness-core-wasm/` | WASM verifier: compiles `witness-core` verification functions to `wasm32-unknown-unknown`, backing the TypeScript SDK from the single trust root. | — |
| `configs/` | Deployment + access-control config: `server/nginx.conf` reverse proxy with per-route IP allowlists (compensating control for gateway `CorsLayer::permissive()`), plus root Docker/compose/entrypoint assets. | [View Map](configs/codemap.md) |
| `examples/` | Runnable example networks covering the standard 3-signer, dual/triple gateway variants via a uniform setup → start → demo → stop lifecycle. | [View Map](examples/codemap.md) |
| `scripts/` | Repository validation scripts, including generated-contract drift checks. | [View Map](scripts/codemap.md) |
| `docs/` | Threat model, release notes, API, architecture, guides, and operator/security documentation (not code-mapped). | — |

## Data & Control Flow

1. Client posts a SHA-256 hash → gateway `POST /v1/attestations`.
2. Gateway applies bounded admission/deduplication, persists an attestation job (lease-based, recoverable across restarts), and enforces its signing window.
3. Gateway fans out to signing servers → each returns one individual signature → gateway verifies each signature, rejects duplicates/unknown IDs, and requires the configured signer count.
4. Gateway closes batches, builds RFC 9162 Merkle trees, issues signed tree heads co-signed by the same signer set.
5. Clients retrieve and locally verify receipts / proof bundles via the CLI or SDKs; the auditor independently verifies the STH chain.

## Security-Sensitive Areas (flag before modifying)

- Signing/verification logic (Ed25519) — `witness-core/src/{crypto,signature_scheme}.rs`, `witness-node/src/server.rs`
- Attestation serialization format — `Attestation::to_bytes()` in `witness-core/src/types.rs`
- Merkle roots, inclusion/consistency proofs, signed tree heads — `witness-core/src/{merkle,log}.rs`
- Auth tokens (signer, admin/metrics/WebSocket), `network.json` shape
- Gateway admission, read rate limits, signing-window, worker-capacity, and trusted-proxy configuration
- Outbound HTTP client + SSRF filter — `witness-gateway/src/{http_client,dns_resolver}.rs`
- Database migrations (forward-only) — `crates/*/migrations/`
- `CorsLayer::permissive()` on the gateway router
