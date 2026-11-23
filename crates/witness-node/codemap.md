# crates/witness-node/

## Responsibility

`witness-node` holds one signer's Ed25519 key. It signs v2 receipts and log checkpoints for the gateway, and signs operator-supplied key transition bodies from the CLI. See the [protocol v2 spec](../../docs/architecture/protocol-v2.md).

## Design

- Single `[[bin]]` (`witness-node`) — no library. The CLI serves requests, generates a keypair with `--generate-key`, or prints a `WitnessSignature` with `sign-key-transition --body <file>`.
- **Private key material lives in the config file**: `WitnessNodeConfig.private_key` is a hex-encoded 32-byte Ed25519 seed, deserialized from `witness.json`. Both `private_key` and the signing bearer tokens are marked `#[serde(skip_serializing)]` so they are never written back out, and the whole config `Drop` impl calls `zeroize()` on the key and tokens.
- **Receipt authentication**: `POST /v1/sign` uses constant-time bearer token comparison. `previous_signing_auth_token` is accepted during rotation; using it logs a warning.
- **Checkpoint authentication**: `POST /add-checkpoint` checks the configured log origin and log signature. It does not use bearer tokens.
- **Public evidence**: `GET /<origin hash>/checkpoint` returns the latest saved note, or `404` until the signer accepts its first checkpoint. Each of these three routes has a separate 60 requests/minute per peer IP limit.
- **Time and identity checks**: receipt requests must match `network_id` and `key_epoch`, and must be within `max_clock_skew` (default 300 s). Both kinds of signatures require a healthy signer clock and bind the signer's clock reading.
- **Checkpoint state**: one request at a time verifies consistency with the last accepted checkpoint. Extensions and same-tree refreshes are signed and written atomically to a mode-0600 state file before returning the signature. Keep this file across restarts and key changes. Run only one service instance per witness identity and state path.

## Flow

1. `main.rs` parses args; `--generate-key` prints an Ed25519 keypair with instructions for wiring it into the config, then exits.
2. `WitnessNodeConfig::load` validates the key and token, requires `key_epoch` and `checkpoint_state_path`, and resolves relative state paths against the config directory. The parent directory must exist for the first write. Clock step detection is always on; `clock_recovery_secs` defaults to 60. `require_clock_sync` defaults to false and is only available on Linux.
3. `sign-key-transition --body body.json --config witness.json` signs the body with the configured key and prints JSON. Otherwise the service loads checkpoint state (a missing file represents an empty tree; corrupt or wrong-origin state prevents startup) and serves the Axum router.
4. `GET /v1/info` reports `id`, `public_key`, and `network_id`; `GET /health` reports clock health and returns 503 while the clock is unhealthy.

## Integration

- Depends on `witness-core` for shared v2 types, canonical signing functions, and RFC 9162 consistency proof verification.
- The gateway calls the signing routes and collects signatures into a `SignedAttestation` or C2SP checkpoint note. A checkpoint signing conflict returns the signer's saved size so the gateway can retry with a proof from that size.
- The signer's public key is distributed to the gateway and verifiers via network configuration.
- Auditors can fetch each signer's public checkpoint directly and verify it against the trusted keys for its network and epoch.

**Security-sensitive** (flag before modifying, per AGENTS.md): the private key and `signing_auth_token` are stored in plaintext in `witness.json` (an operational secret); `zeroize` on config drop; constant-time token comparison; token rotation semantics; the rate-limiter defense layer; and any change to the signing call path. The node is pre-1.0 and unaudited — all signing behavior is high-stakes.
