# crates/witness-node/src/

## Responsibility

Protocol v2 signing service and key transition CLI.

### `main.rs`

- **Responsibility**: binary entry point; clap arg parsing; optional keypair generation; server wiring.
- **Key items**: `Args` (`--config`, `--port`, `--host`, `--generate-key`), `Command::SignKeyTransition`, `write_key_transition_signature`.
- **Flow**: initialize stderr tracing; generate a keypair if requested; otherwise load the config and either sign an operator-supplied transition or start the HTTP server.
- **Consumers**: the `witness-node` binary itself (crate boundary: no library target, so nothing external imports this).

### `config.rs`

- **Responsibility**: load and validate `witness.json`; derive signing/verifying keys; zeroize secrets.
- **Key types**: `WitnessNodeConfig`, including required `key_epoch` and `checkpoint_state_path` and clock-health settings.
- **Key functions**: `WitnessNodeConfig::load` (parses JSON, validates the key and token, resolves state path); `ed25519_signing_key` / `ed25519_verifying_key`; `public_key`; `Drop` impl zeroizing `private_key` and both tokens.
- **Security-sensitive**: the private key is a hex string in plaintext config; `#[serde(skip_serializing)]` on `private_key` and tokens prevents accidental re-export; `zeroize::Zeroize` on drop.
- **Consumers**: `main.rs` (load/boot), `server.rs` (sign and info handlers read keys and tokens through this type).

### `clock.rs` and `checkpoint.rs`

- **Clock**: injectable wall and monotonic samples; rejects wall-clock steps until recovery and optionally queries Linux kernel synchronization. Returns a timestamp from the same sample used to check clock health.
- **Checkpoint store**: loads durable state and the optional last signed checkpoint, rejects malformed or mismatched state. Writes both as one snapshot in a same-directory temp file at mode 0600, fsyncs, renames, then fsyncs the directory. If post-rename durability is uncertain, refuses checkpoint operations until restart.

### `server.rs`

- **Responsibility**: Axum routes for receipt signing, checkpoint signing, authenticated checkpoint state, public signed checkpoint evidence, `/health`, and `/v1/info`.
- **State**: `WitnessServer` holds configuration, a clock, a per-IP `RateLimiter` shared by the signing endpoints, a separate per-IP limiter for public checkpoint reads, and a checkpoint store protected by a `tokio::sync::Mutex`.
- **Checkpoint flow**: authenticate and rate limit → lock store → verify identity and clock → resolve size conflicts, rollback, fork, and proof checks → sign → atomically persist state and signed evidence → recheck time before returning. A blocking worker owns the mutex through signing and the disk operation.
