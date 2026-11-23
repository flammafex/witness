# crates/witness-auditor/src/

## Responsibility

Five modules implementing the auditor: the CLI entry point (`main.rs`), module re-exports (`lib.rs`), the audit loop (`audit.rs`), the gateway HTTP client (`client.rs`), and SQLite persistence (`storage.rs`).

### `main.rs`

- **Responsibility**: CLI, pin and optional policy loading, storage setup, and command dispatch. `--signer` and `--monitor-witness` add direct monitoring endpoints.
- **Key items**: `Cli { gateway, database, network_config }`, `Commands::{Check, Watch{interval}, Status, History{limit}}`; `load_required_pinned_config()`; `tracing_subscriber::fmt::init()`.
- **Flow**: for `check`/`watch`, load the pin before opening storage. `check` runs one `Auditor::tick()` and exits 1 on `Failed`; `watch` repeats the check. `status` and `history` read saved checkpoints and failures without a pin.
- **Consumers**: the `witness-auditor` binary.

### `lib.rs`

- **Responsibility**: library facade; declares `pub mod audit; pub mod client; pub mod storage;`.
- **Consumers**: `main.rs` (`witness_auditor::{audit, storage}`).

### `audit.rs`

- **Responsibility**: core auditor logic — one poll-and-verify cycle against a gateway and an operator-pinned trust anchor.
- **Key types**: `TickResult::{NoChange, NewCheckpoint(VerifiedCheckpoint), Failed}`.
- **Key functions**: `Auditor::tick` authenticates history, then checks signatures, policy, freshness, and continuity with the latest accepted checkpoint. Direct comparisons check signed notes from signers and independent witnesses.
- **Evidence**: recorded conflicts retain the signed notes, not just their roots.
- **Consumers**: `main.rs` (`check`, `watch`).

### `client.rs`

- **Responsibility**: minimal `reqwest` HTTP client for the gateway's log endpoints (30 s timeout).
- **Key types**: `GatewayClient { client, gateway_url }` (normalizes trailing `/`).
- **Key routes**: gateway `GET /checkpoint`, `/v1/log/consistency`, `/v1/log/consistency-proof`, and `/v1/key-history`; witnesses `GET /<origin hash>/checkpoint`. The pin is never fetched from the gateway.
- **Consumers**: `audit.rs`.

### `storage.rs`

- **Responsibility**: persistent auditor state — the anti-rollback memory. WAL SQLite via `sqlx`.
- **Key types**: `Storage`, `FailureType`, `RecordedFailure`.
- **Key functions**: `record_checkpoint` stores the signed note and verified data in the existing JSON column; `latest_checkpoint` and `recent_checkpoints` read accepted checkpoints. `record_failure` appends a record.
- **Consumers**: `audit.rs`; `main.rs` (`status`, `history`).
