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
- `crates/witness-auditor/src/main.rs` — independent C2SP checkpoint auditor (check/watch require a pinned config and never trust target `/v1/network`)
- `Cargo.toml` — workspace dependency manifest + release profile (opt-level 3, LTO, 1 codegen unit)
- `README.md` — user-facing documentation

## Repository Directory Map

| Directory | Responsibility Summary | Detailed Map |
|-----------|------------------------|--------------|
| `crates/` | Nine-crate Rust workspace: core (trust root), node (signing), gateway (API/aggregation), cli (client), auditor (checkpoint audit), client (Rust SDK), core-wasm (WASM verifier), evidence (RFC 3161/4998), custodian (evidence renewal). | [View Map](crates/codemap.md) |
| `crates/witness-core/` | Wire types, Ed25519 signing and verification, RFC 9162 Merkle proofs, key history, and proof bundle verification. No network I/O or key custody. | [View Map](crates/witness-core/codemap.md) |
| `crates/witness-node/` | Signing service with clock checks, persistent checkpoint state, and C2SP witness endpoints. | [View Map](crates/witness-node/codemap.md) |
| `crates/witness-gateway/` | Main binary: public HTTP API, bounded admission and deduplication, read rate limiting, durable workers, C2SP checkpoint publication, admin/metrics/authenticated WebSocket, outbound HTTP pinned to configured signer and witness URLs. | [View Map](crates/witness-gateway/codemap.md) |
| `crates/witness-cli/` | `witness` binary: submits hashes, polls jobs, and locally verifies receipts, log proofs, and key history. | [View Map](crates/witness-cli/codemap.md) |
| `crates/witness-auditor/` | Independent RFC 9162 log monitor: verifies checkpoints using epoch keys from authenticated history, checks consistency, and saves accepted checkpoints and failures in SQLite. No signing. | [View Map](crates/witness-auditor/codemap.md) |
| `crates/witness-client/` | Rust SDK: typed keyless HTTP client for the attestation/read surface with optional WebSocket push and local verification wrappers over `witness-core`. | — |
| `crates/witness-evidence/` | RFC 3161 time-stamp requests and token checks, CRL evidence, and RFC 4998 evidence records (create, renew, verify). Test-only TSA behind the `test-tsa` feature. No network access of its own. | — |
| `crates/witness-custodian/` | `witness-custodian` binary: imports evidence packages under independent trust settings, renews them through a chosen TSA, and exports them. Own SQLite database. | — |
| `crates/witness-core-wasm/` | WASM verifier: compiles `witness-core` verification functions to `wasm32-unknown-unknown`, backing the TypeScript SDK from the single trust root. | — |
| `configs/` | Deployment + access-control config: `server/nginx.conf` reverse proxy with per-route IP allowlists (compensating control for gateway `CorsLayer::permissive()`), plus root Docker/compose/entrypoint assets. | [View Map](configs/codemap.md) |
| `examples/` | Runnable example networks covering the standard 3-signer, dual/triple gateway variants via a uniform setup → start → demo → stop lifecycle. | [View Map](examples/codemap.md) |
| `scripts/` | Repository validation scripts, including generated-contract drift checks. | [View Map](scripts/codemap.md) |
| `docs/` | Threat model, release notes, API, architecture, guides, and operator/security documentation (not code-mapped). | — |

## Data & Control Flow

1. Client posts a SHA-256 hash → gateway `POST /v1/attestations`.
2. Gateway applies bounded admission/deduplication, persists an attestation job (lease-based, recoverable across restarts), and enforces its signing window.
3. The gateway collects and checks signer signatures and `signed_at` values until the threshold is met.
4. The gateway builds RFC 9162 trees and signs C2SP checkpoint notes with its log key. Signers check its signature and consistency with their saved state before adding signatures.
5. Clients verify receipts and optional log inclusion against pinned keys and authenticated key history; the auditor independently checks checkpoint consistency.
6. Optionally, the gateway timestamps receipts through an outside TSA and exports RFC 4998 evidence records; `witness-custodian` imports and renews them (see `docs/architecture/evidence-records.md`).

## Security-Sensitive Areas (flag before modifying)

- Signing/verification logic (Ed25519) — `witness-core/src/{crypto,signature_scheme}.rs`, `witness-node/src/server.rs`
- Signed messages and key transitions — `witness-core/src/{message,types,keys}.rs`
- Merkle roots, inclusion/consistency proofs, signed checkpoints — `witness-core/src/{merkle,log,note,checkpoint}.rs`
- Auth tokens (signer, admin/metrics/WebSocket), `network.json` shape
- Gateway admission, read rate limits, signing-window, worker-capacity, and trusted-proxy configuration
- Outbound signer/witness HTTP client — `witness-gateway/src/http_client.rs`; TSA/CRL client — `witness-gateway/src/evidence/fetch.rs`
- Signer clock checks and checkpoint state — `witness-node/src/{clock,checkpoint}.rs`
- Database migrations (forward-only) — `crates/*/migrations/`
- `CorsLayer::permissive()` on the gateway router
- Time-stamp token, certificate path, and CRL checks; evidence record verification — `witness-evidence/src/{token,validation,record}.rs`
