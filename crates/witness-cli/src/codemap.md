# crates/witness-cli/src/

## Responsibility

The clap command tree (`main.rs`) and command implementations (`commands/`).
The CLI delegates all gateway HTTP to `witness-client`.

### `main.rs`

- **Responsibility**: CLI definition and dispatch. `Cli` carries `--gateway` (default `http://localhost:8080`, env `WITNESS_GATEWAY`); `Commands` holds `Attest`, `Status`, `Verify`, `Config`, `Keys`, `Log`, and `VerifyProof`; `Config {}` is handled inline.
- **Key args**: mutually exclusive input sources (`--file`/`--hash` on `attest`, `--bundle`/`--hash` on `verify-proof`) and trust sources (`--network-config`/`--trust-gateway` for verification); optional `--key-history` for epoch-aware verification.
- **Flow**: parse → `match cli.command` → delegate to `commands::*::run` / `witness_client::WitnessClient::new().public_config()`.
- **Consumers**: the `witness` binary only; tests assert the exposed command surface.

### `witness-client` (external dependency)

- **Responsibility**: the CLI delegates all gateway HTTP to the `witness-client` crate (`WitnessClient`), which returns typed `witness-core` responses and a typed `Error` enum. The CLI maps `witness_client::Error` to `anyhow` via `?`.
- **Key methods used**: `create_attestation`, `get_attestation`, `public_config`, `network`, `key_history`, `bundle`, `sth`, `consistency`, and `log_proof`.
- **Consumers**: every `commands/*` module; `Config` in `main.rs`. The SDK's own `witness-client` test suite pins the `/v1/attestations*` contracts against an `axum` mock gateway.

### `commands/mod.rs`

- **Responsibility**: module declarations, hash decoding, and shared formatting
  of receipt time bounds. `timestamp.rs`/`get.rs` implement `attest`/`status`.
- **Consumers**: `main.rs` dispatch.
