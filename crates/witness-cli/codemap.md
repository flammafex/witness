# crates/witness-cli/

## Responsibility

`witness-cli` builds the `witness` binary. It submits SHA-256 hashes, polls jobs,
verifies receipts and log proofs, inspects RFC 9162 checkpoints and consistency,
and authenticates key histories. It holds no signing keys.

## Design

- Single `[[bin]]` named `witness`; no library target. `clap` command tree under `Cli { gateway, command }` with the gateway URL configurable via `--gateway`/`-g` or the `WITNESS_GATEWAY` env var (default `http://localhost:8080`).
- Subcommands: `attest`, `status`, `verify`, `config`, `keys`, `log`, and `verify-proof`. The commands call `witness-client` for HTTP and render text or JSON.
- **Verification is local**: `verify`, `verify-proof`, `log checkpoint --verify`, and `log consistency --verify` require a pinned config or explicit `--trust-gateway`. History from file or gateway is checked against the pin and selects the keys for each object's epoch.
- C2SP notes replace JSON STHs without compatibility. `keys vkeys --network-config` exports log and cosigner verifier keys. `--witness-policy` on checkpoint/consistency requires `--verify`; on `verify-proof` it requires inclusion evidence. Freshness uses verified `fresh_as_of`, the threshold-th newest signer cosignature timestamp.
- `verify` accepts a direct `SignedAttestation` or a confirmed saved job snapshot and rejects malformed/nonconfirmed snapshots. Failed verification exits non-zero in text and JSON. `verify-proof --hash` binds the fetched bundle to the requested hash.
- Verification uses `--key-history` if supplied; otherwise it tries the gateway's history even for the pinned epoch. A fetch failure can fall back to the pin when all epochs match (warning and JSON `key_history: "unchecked"`). A history that fails verification is an error.
- `verify-proof` can run offline with saved history and all required evidence. It can fetch missing inclusion evidence and uses the final transition checkpoint for compromised receipts.
- Dev-dependency on `axum` to spin up mock gateways for route-contract tests.
- A `tests` module asserts the CLI exposes the current command set (and rejects the legacy `timestamp`/`get` names).

## Flow

1. `main.rs` parses `Cli` and dispatches to the matching `commands::*::run(...)`.
2. Each command validates input (e.g. 64-char hex SHA-256 for hash-based commands), optionally computes SHA-256 from a file, and calls the appropriate `WitnessClient` method.
3. Results are rendered as pretty JSON or human-readable text; verification commands print a pass/fail verdict (failing verification exits non-zero).
4. `attest`/`status` print `AttestationJobResponse` state including the signed attestation's verified signature count once the job completes.

## Integration

- Uses `witness-client` for the gateway's HTTP API (see `src/commands/codemap.md`) and `witness-core` for domain types and all verification functions.
- The CLI never contacts witness nodes directly — it is a pure gateway client, like `witness-auditor`.
