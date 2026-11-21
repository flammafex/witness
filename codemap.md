# Repository Atlas: witness

## Project Responsibility

Witness is a self-hosted timestamp receipt service. Clients submit SHA-256
hashes; the gateway saves a job and collects individual Ed25519 signatures
with signer times. The receipt requires a majority threshold. Each signer
keeps its last signed log checkpoint on disk, and each receipt and checkpoint
identifies its key epoch. Clients verify public key history against a pin.

Witness is pre-1.0, unaudited, and not Byzantine-fault-tolerant. Signing
servers hold keys; the gateway arranges signing; `witness-core` defines
shared wire formats, signing primitives, and verification. Migrations are
forward-only SQL compiled in via `sqlx::migrate!`. See
[Protocol v2](docs/architecture/protocol-v2.md).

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
| `crates/witness-core/` | Wire types, Ed25519 signing and verification, RFC 9162 Merkle proofs, key history, and proof bundle verification. No network I/O or key custody. | [View Map](crates/witness-core/codemap.md) |
| `crates/witness-node/` | Per-signer signing service with clock checks and persistent checkpoint state; receipt and checkpoint routes use bearer auth. | [View Map](crates/witness-node/codemap.md) |
| `crates/witness-gateway/` | Main binary: public HTTP API, bounded admission/dedupe, per-IP GET read rate limiting, durable lease-based workers collecting + verifying individual signer signatures, batch Merkle closure, RFC 9162 STH issuance, admin/metrics/auth-required confirmed-only WebSocket, SSRF-safe outbound HTTP. | [View Map](crates/witness-gateway/codemap.md) |
| `crates/witness-cli/` | `witness` binary: submits hashes, polls jobs, and locally verifies receipts, log proofs, and key history. | [View Map](crates/witness-cli/codemap.md) |
| `crates/witness-auditor/` | Independent RFC 9162 log monitor: verifies checkpoints using epoch keys from authenticated history, checks consistency, and saves accepted checkpoints and failures in SQLite. No signing. | [View Map](crates/witness-auditor/codemap.md) |
| `crates/witness-client/` | Rust SDK: typed keyless HTTP client for the attestation/read surface with optional WebSocket push and local verification wrappers over `witness-core`. | — |
| `crates/witness-core-wasm/` | WASM verifier: compiles `witness-core` verification functions to `wasm32-unknown-unknown`, backing the TypeScript SDK from the single trust root. | — |
| `configs/` | Deployment + access-control config: `server/nginx.conf` reverse proxy with per-route IP allowlists (compensating control for gateway `CorsLayer::permissive()`), plus root Docker/compose/entrypoint assets. | [View Map](configs/codemap.md) |
| `examples/` | Runnable example networks covering the standard 3-signer, dual/triple gateway variants via a uniform setup → start → demo → stop lifecycle. | [View Map](examples/codemap.md) |
| `scripts/` | Repository validation scripts, including generated-contract drift checks. | [View Map](scripts/codemap.md) |
| `docs/` | Threat model, release notes, API, architecture, guides, and operator/security documentation (not code-mapped). | — |

## Data & Control Flow

1. Client posts a SHA-256 hash → gateway `POST /v1/attestations`.
2. Gateway applies bounded admission/deduplication, persists an attestation job (lease-based, recoverable across restarts), and enforces its signing window.
3. The gateway collects and checks signer signatures and `signed_at` values until the threshold is met.
4. The gateway builds RFC 9162 trees whose leaves commit to full receipt records. Signers check consistency with their saved state before signing a new checkpoint.
5. Clients verify receipts and optional log inclusion against pinned keys and authenticated key history; the auditor independently checks checkpoint consistency.

## Security-Sensitive Areas (flag before modifying)

- Signing/verification logic (Ed25519) — `witness-core/src/{crypto,signature_scheme}.rs`, `witness-node/src/server.rs`
- Signed messages and key transitions — `witness-core/src/{message,types,keys}.rs`
- Merkle roots, inclusion/consistency proofs, signed tree heads — `witness-core/src/{merkle,log}.rs`
- Auth tokens (signer, admin/metrics/WebSocket), `network.json` shape
- Gateway admission, read rate limits, signing-window, worker-capacity, and trusted-proxy configuration
- Outbound HTTP client + SSRF filter — `witness-gateway/src/{http_client,dns_resolver}.rs`
- Signer clock checks and checkpoint state — `witness-node/src/{clock,checkpoint}.rs`
- Database migrations (forward-only) — `crates/*/migrations/`
- `CorsLayer::permissive()` on the gateway router
