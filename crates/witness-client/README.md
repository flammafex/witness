# witness-client

A typed, keyless client SDK for the [Witness](https://git.carpocratian.org/sibyl/witness)
timestamping network. It covers the full attestation lifecycle (submit, poll,
fetch receipts and proof bundles), the transparency-log read surface, optional
WebSocket push events, and — most importantly — **local** verification.

`witness-cli` is built on this crate.

> **Pre-1.0, unaudited, not Byzantine-fault-tolerant.** This project has had no
> external security audit. Publishing this SDK does **not** constitute a
> security audit. Treat all signing, verification, and serialization code as
> unverified-by-third-parties.

## Local verification is the default — pin your config first

The gateway's answer is **never** trusted for the verdict. The plainly-named
`verify*` functions run client-side against `witness-core` semantics and are
the default, trust-minimizing path. Talking to `POST /v1/verify` is available
only under the explicitly-labelled `WitnessClient::verify_remote` ("the
gateway's opinion"), which is **non-authoritative**.

Authenticated verification takes a caller-supplied `NetworkVerificationConfig`.
Obtain it from a trusted source independently of the gateway and pin it locally.
Existing operator `network.json` files are accepted as a superset, but prefer a
secret-free verification config.

```rust,no_run
use witness_client::{verify_for_hash, NetworkVerificationConfig, WitnessClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pinned: NetworkVerificationConfig =
        serde_json::from_slice(&std::fs::read("pinned-network.json")?)?;
    let client = WitnessClient::new("https://gateway.example.com")?;

    let hash = [0u8; 32]; // your SHA-256 content hash
    client.create_attestation(hash).await?;
    let signed = client.wait_for_confirmation(hash, Default::default()).await?;
    let verified = verify_for_hash(&signed, hash, &pinned)?;
    println!("Verified {} signatures, latest signer clock: {}",
        verified.verified_signatures, verified.signed_at_latest);

    Ok(())
}
```

Use `client.network().await?` in place of the pinned file only if you explicitly
trust that gateway to choose the network's keys and signature threshold.
`public_config()` (`/v1/config`) is **informational only** and is insufficient
for verification.

## Client surface

`WitnessClient` is a thin, keyless HTTP client. It performs **no** URL
filtering — the gateway-side SSRF hardening protects server-initiated traffic,
not client endpoint choice.

| Area | Method |
|---|---|
| Write | `create_attestation(hash)` — idempotent on duplicate hash |
| Read | `get_attestation(hash)`, `wait_for_confirmation(hash, poll)`, `bundle(hash)`, `health()` |
| Config | `public_config()` (informational), `network()` (explicit gateway trust), `key_history()` (unverified) |
| Log | `checkpoint()`, `checkpoint_at_size(size)` (C2SP note strings), `consistency(first, second)`, `log_proof(hash, size)`, `consistency_proof(first, second)` |
| Witness monitoring | `signer_checkpoint(base_url, origin)` — public C2SP origin-hashed monitoring endpoint |
| Push (`ws` feature) | `subscribe_events(token)` |
| Remote (non-authoritative) | `verify_remote(&signed)` — the gateway's opinion |

`wait_for_confirmation` polls until the job reaches a terminal state, honoring
the server's `next_attempt_at` hint (effective sleep is never below it) and
clamped to the configured timeout. `confirmed` without a `signed_attestation`
is a protocol violation and returns a `Decode` error (never a silent success);
`failed` returns `Error::JobFailed`; timeout returns `Error::ConfirmationTimeout`
carrying the last observed status. Dropping the future stops polling.
Submission, lookup, and polling reject a job for another hash or a nested receipt
that doesn't match the job's attestation. None of these methods verify signatures.

`bundle` rejects a returned receipt for a different hash. `log_proof` uses a
hash to locate the receipt, but the proof commits to the exact receipt record.

`WitnessClientBuilder` configures the per-request timeout (default 30s) and
`User-Agent`.

## Local verification functions

These are thin wrappers over `witness-core` — the single trust root. This crate
never re-implements any cryptography.

| Function | Verifies | Returns |
|---|---|---|
| `verify_for_hash(&signed, hash, &config)` | threshold-signed attestation for the expected content hash | `ReceiptVerification` |
| `verify(&signed, &config)` | threshold-signed attestation, without comparing an expected hash | `ReceiptVerification` |
| `verify_with_history(&signed, &history)` | receipt from a non-compromised epoch in verified history | `ReceiptVerification` |
| `verify_proof_bundle(&bundle, &history, now, policy)` | receipt and any log inclusion evidence | `ProofBundleVerification` |
| `verify_checkpoint(&note, &history, now, policy)` | log signature, signer quorum and optional witness policy | `VerifiedCheckpoint` |
| `verify_consistency(&proof, &history, now, policy)` | RFC 9162 consistency between authenticated checkpoints | `(VerifiedCheckpoint, VerifiedCheckpoint)` |
| `verify_log_inclusion(&proof, receipt_leaf(&attestation), &history, now, policy)` | inclusion of the full receipt record under an authenticated checkpoint | `VerifiedCheckpoint` |

Checkpoint verification takes Unix seconds `now` and an optional `WitnessPolicy`.
An explicit policy fails closed if checkpoint evidence or required cosignatures
are absent, including for compromise-transition-only anchoring. Freshness uses
`VerifiedCheckpoint::fresh_as_of` (the threshold-th newest signer timestamp),
or the bundle result's `checkpoint_fresh_as_of`, never a single newest signature.
The old JSON STH surface is removed without compatibility.

Authenticate remote history with `client.key_history().await?.verify(&pinned)?`
before using it. After a known compromise, obtain and pin the new config
out of band; following the history from a compromised pin is not sufficient.

`ReceiptVerification` reports counts and the earliest and latest times over
counted signatures. If at least one counted signer is honest, the latest time
is an existence bound (subject to that signer's clock error). A supplied invalid
inclusion proof fails verification. For a compromised epoch, bundle verification
requires inclusion at the authenticated final checkpoint and reports the
transition's effective time as `existed_no_later_than`.

## Error handling

Every gateway failure mode a consumer must branch on is a typed variant of the
`thiserror` `Error` enum — consumers never string-match on messages:

- `InvalidHash` — a hash was not a valid 32-byte value.
- `Transport` — connect/TLS/timeout failure.
- `Http { status, body }` — a non-2xx status that is not a 404 on a read endpoint.
- `NotFound` — 404 on a read endpoint (e.g. unknown attestation).
- `JobFailed { hash, attempts, last_error }` — the job reached the terminal `failed` state.
- `ConfirmationTimeout { hash, elapsed, last_status }` — polling timed out.
- `Decode` — undecodable response, or a protocol violation (e.g. `confirmed` without signatures).
- `ResponseMismatch` — the gateway job doesn't match the requested hash or contains a mismatched receipt.
- `WebSocket` — a WebSocket-level failure.
- `HashMismatch` — a receipt doesn't cover the expected hash passed to `verify_for_hash`.
- `Verification` — local verification failed (wrapped from `witness_core`).

`Result<T>` is an alias for `std::result::Result<T, Error>`.

## WebSocket push (`ws` feature)

```toml
witness-client = { version = "0.8", features = ["ws"] }
```

`subscribe_events(token)` connects to `/ws/events` and performs the
first-message auth handshake (`{"type":"auth_required"}` → reply `{"token": ...}`
within the server's 5s window). A close code of 4001 indicates an auth failure.

## Security notes

- Never log WS auth tokens.
- Verification against a gateway-supplied config trusts that gateway to choose
  the keys and threshold; prefer an independently pinned config.
- The SDK accepts a caller-supplied gateway URL and performs no URL filtering.

## License

Apache-2.0.
