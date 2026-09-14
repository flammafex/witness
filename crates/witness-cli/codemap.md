# crates/witness-cli/

## Responsibility

`witness-cli` builds the `witness` binary: an HTTP client for the Witness network. It submits SHA-256 hashes (of files or raw hex) to the gateway to reserve/canonicalize attestation jobs, polls job status, verifies threshold-signed attestations and full proof bundles (threshold signature + structural Merkle consistency + cross-anchors + external anchors), inspects RFC 9162 log state (STHs, consistency proofs), and displays external anchor proofs. It is a **client only** — it holds no signing keys and performs no signing, per the strict crate boundaries.

## Design

- Single `[[bin]]` named `witness`; no library target. `clap` command tree under `Cli { gateway, command }` with the gateway URL configurable via `--gateway`/`-g` or the `WITNESS_GATEWAY` env var (default `http://localhost:8080`).
- Subcommands: `attest`, `status`, `verify`, `config`, `anchors`, `log` (with `sth` and `consistency` sub-subcommands), and `verify-proof`. Each command is a thin module in `src/commands/` that formats user input, calls `WitnessClient`, and prints `text` or `json` output.
- **`WitnessClient`** (`client.rs`) is a `reqwest` wrapper with a 30 s timeout — one method per gateway route, parsing responses into `witness-core` types. 404 on anchors remains a typed `NotFound` error; a known but unbatched attestation returns `[]`.
- **Verification is local**: `verify`, `log --verify`, and `verify-proof` run `witness-core` cryptographic verification (`verify_signed_attestation`, `verify_signed_tree_head`, `verify_log_consistency`, `verify_proof_bundle`) — the gateway's verification answer is never trusted for the verdict. `verify` and `log --verify` fetch their home config from the selected gateway; `verify-proof` can instead use local files.
- `verify` accepts a direct `SignedAttestation` or a confirmed saved job snapshot and rejects malformed/nonconfirmed snapshots. Failed verification exits non-zero in text and JSON. `verify-proof --hash` binds the fetched bundle to the requested hash.
- `verify-proof` supports fully offline operation (bundle + network config + peer configs from files) and an explicit `--online` mode (fetch home config and any missing peer configs referenced by cross-anchors from gateways).
- Dev-dependency on `axum` to spin up mock gateways for route-contract tests.
- A `tests` module asserts the CLI exposes the current command set (and rejects the legacy `timestamp`/`get` names).

## Flow

1. `main.rs` parses `Cli` and dispatches to the matching `commands::*::run(...)`.
2. Each command validates input (e.g. 64-char hex SHA-256 for hash-based commands), optionally computes SHA-256 from a file, and calls the appropriate `WitnessClient` method.
3. Results are rendered as pretty JSON or human-readable text; verification commands print a pass/fail verdict (failing verification exits non-zero).
4. `attest`/`status` print `AttestationJobResponse` state including the signed attestation's verified signature count once the job completes.

## Integration

- Talks **only** to the gateway's HTTP API: `POST /v1/attestations`, `GET /v1/attestations/{hash}`, `GET /v1/config`, `GET /v1/network`, `GET /v1/bundle/{hash}`, `GET /v1/log/sth`, `GET /v1/log/consistency?first=&second=`, `GET /v1/anchors/{hash}` (see `src/commands/codemap.md` for the per-command mapping).
- Uses `witness-core` for all domain types (`AttestationJobResponse`, `CreateAttestationRequest`, `ProofBundle`, `NetworkVerificationConfig`, `SignedTreeHead`, `LogConsistencyProof`, `ExternalAnchorProof`) and all verification functions.
- The CLI never contacts witness nodes directly — it is a pure gateway client, like `witness-auditor`.
