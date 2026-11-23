# crates/witness-cli/src/commands/

## Responsibility

Per-subcommand implementations for the `witness` CLI. Each module formats user input, calls `WitnessClient`, and prints `json` or `text` output. **Clients only — no signing.** `attest` additionally computes SHA-256 over a file; verification commands run `witness-core` crypto locally against fetched or file-supplied `NetworkVerificationConfig`s.

### `attest` — `timestamp.rs`

- **Args**: `--file` (SHA-256 computed client-side) xor `--hash` (64-hex SHA-256), `--output`, `--save`.
- **Route**: `POST /v1/attestations` via `WitnessClient::create_attestation(hash)`.
- **Behavior**: reads file/hash, submits the attestation job, prints `AttestationJobResponse` (status, hash, timestamp, network, sequence, attempts, signature count once signed) and optionally persists the job snapshot to `--save`.

### `status` — `get.rs`

- **Args**: positional `hash`, `--output`.
- **Route**: `GET /v1/attestations/{hash}` via `WitnessClient::get_attestation(hash)`.
- **Behavior**: polls/looks up the durable attestation job for a hash and prints its current status (including verified signature count when complete).

### `verify` — `verify.rs`

- **Args**: attestation JSON file, `--network-config` or `--trust-gateway`,
  optional `--key-history`, `--data` or `--hash`, and `--output`.
- **Routes**: `/v1/network` only with explicit gateway trust; `/v1/key-history`
  whenever no history file is supplied, including for the pinned epoch.
- **Behavior**: parses either a direct `SignedAttestation` or an
  `AttestationJobResponse` with `status=confirmed` and a matching nested signed
  object; rejects malformed and nonconfirmed snapshots. It then **locally**
  verifies against the pin or authenticated history; prints the verdict,
  signature counts, key epoch and bound from counted signer clocks.
  Exit code 1 on invalid in both text and JSON output.

### `config` — inline in `main.rs`

- **Route**: `GET /v1/config` via `WitnessClient::get_config()`.
- **Behavior**: pretty-prints the gateway's configuration as JSON.

### `keys` — `keys.rs`

- **Verify**: authenticates key history from `--key-history` or `/v1/key-history`
  against `--network-config` and displays verified epochs and current epoch.
- **Digest**: prints the hex `key_set_digest` of `--network-config`.
- **Vkeys**: prints the log vkey and signer cosignature vkeys from validated `--network-config`, without network access.

### `log checkpoint` — `log.rs`

- **Args**: `--output`, `--verify`, `--max-checkpoint-age`, `--witness-policy`.
- **Route**: `GET /v1/log/checkpoint` via `WitnessClient::checkpoint()`; with `--verify`, authenticate the C2SP note against pinned key history and optional witness policy.
- **Behavior**: displays the checkpoint note. Verified age comes from `fresh_as_of`, not the newest cosignature. The old `sth` command is rejected.

### `log consistency` — `log.rs`

- **Args**: `--first <tree_size>`, `--second <tree_size>` (must match published checkpoints), `--output`, `--verify`, `--witness-policy`.
- **Route**: `GET /v1/log/consistency?first={}&second={}` via `WitnessClient::consistency`;
  with `--verify`, authenticate both notes and optional policy via `verify_consistency`.
- **Behavior**: fetches and displays the RFC 9162 consistency proof linking the two tree sizes (old/new roots + proof hashes).

### `verify-proof` — `verify_proof.rs`

- **Args**: `--bundle <file>` or `--hash`; `--network-config` or `--trust-gateway`;
  optional `--key-history`, `--require-log-inclusion`, `--max-checkpoint-age`, `--witness-policy`, and `--output`.
- **Routes**: `/v1/bundle/{hash}` for a fetched bundle; `/v1/log/checkpoint` and
  `/v1/log/proof` for required evidence missing from the bundle.
- **Behavior**: binds fetched bundles to the expected hash and verifies the
  receipt and any inclusion evidence locally. For compromised receipts the
  inclusion proof must match the final checkpoint in trusted key history.
