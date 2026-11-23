# Testing Guide

## Prerequisites

- Rust 1.70+ with cargo
- SQLite
- curl (for API testing)

## Quick Test

```bash
# Build
cargo build --release

# Run unit tests
cargo test

# Set up and run example network
./examples/setup.sh
./examples/start.sh
./examples/demo.sh
./examples/stop.sh
```

## Manual Testing

### 1. Build

```bash
cargo build --release
```

Binaries will be in `target/release/`:
- `witness-node`
- `witness-gateway`
- `witness` (CLI)

### 2. Generate Keys and Configuration

```bash
./examples/setup.sh
```

Creates protocol v2 configs:
- `examples/witness1.json`, `witness2.json`, `witness3.json`
- `examples/network.json`

The signer configs name separate checkpoint state files, written when
signers first accept a checkpoint.

### 3. Start Network

```bash
# Start all witnesses and gateway
./examples/start.sh

# Or manually in separate terminals:
cargo run --release -p witness-node -- --config examples/witness1.json
cargo run --release -p witness-node -- --config examples/witness2.json
cargo run --release -p witness-node -- --config examples/witness3.json
WITNESS_JOB_SIGNING_WINDOW_SECS=300 \
  cargo run --release -p witness-gateway -- --config examples/network.json --port 8080
```

### 4. Test Health Endpoints

```bash
curl http://localhost:3001/health  # Witness 1
curl http://localhost:8080/health  # Gateway
```

Expect `clock: "ok"` on the signer. A clock that the signer marks
unhealthy returns `503`.

### 5. Create and Poll an Attestation Job

```bash
echo "Hello, Witness!" > /tmp/test.txt
cargo run -p witness-cli -- attest --file /tmp/test.txt --save /tmp/attestation-job.json
```

### 6. Verify

```bash
# Look up by hash
HASH=$(sha256sum /tmp/test.txt | awk '{print $1}')
cargo run -p witness-cli -- status $HASH

# Once confirmed, save the latest snapshot; verify accepts the confirmed snapshot
curl http://localhost:8080/v1/attestations/$HASH > /tmp/attestation-job.json
curl http://localhost:8080/v1/network > /tmp/pinned-network.json
cargo run -p witness-cli -- verify /tmp/attestation-job.json \
  --network-config /tmp/pinned-network.json --data /tmp/test.txt

# A standalone signed object remains accepted
jq '.signed_attestation' /tmp/attestation-job.json > /tmp/attestation.json
cargo run -p witness-cli -- verify /tmp/attestation.json \
  --network-config /tmp/pinned-network.json --hash $HASH

# Expect "Existed no later than" from the latest counted signer time.
# Once a covering checkpoint is published, require log inclusion.
cargo run -p witness-cli -- verify-proof --hash $HASH \
  --network-config /tmp/pinned-network.json --require-log-inclusion
```

## API Testing

```bash
# Get public verification settings and signed key history
curl -fsS http://localhost:8080/v1/network | jq
curl -fsS http://localhost:8080/v1/key-history | jq

# Reserve an attestation job
curl -fsS -X POST http://localhost:8080/v1/attestations \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg hash "$HASH" '{hash: $hash}')" | jq

# Poll until status is confirmed
curl http://localhost:8080/v1/attestations/$HASH | jq

# Get inclusion proof (once a covering checkpoint is published)
SIZE=$(curl -fsS http://localhost:8080/checkpoint | sed -n '2p')
curl -fsS "http://localhost:8080/v1/log/proof?hash=$HASH&tree_size=$SIZE" \
  | jq '{leaf_index, tree_size, audit_path}'

# Verify via API
jq '{attestation: .}' /tmp/attestation.json | \
  curl -fsS -X POST http://localhost:8080/v1/verify \
  -H "Content-Type: application/json" \
  --data-binary @- | jq
```

## Unit Tests

```bash
cargo test --workspace
```

## Integration Tests

### Threshold Behavior

1. Start only 1 witness (below threshold of 2)
2. Submit a job; it should remain `retryable` and expose `next_attempt_at`

### Witness Failure

1. Start all 3 witnesses; a submitted job reaches `confirmed`
2. Stop 1 witness; jobs still confirm with 2 remaining
3. Stop another signer; jobs retry until enough signers return or the signing
   window expires.

### Duplicate Handling

1. Submit the same hash twice while pending
2. Both responses must contain the same receipt record, including the epoch.
3. After confirmation, another submission returns the same signed result

### Restart Recovery

1. Submit a job while witnesses are unavailable and observe `retryable`
2. Restart the gateway using the same SQLite database
3. Restore enough signers before the deadline and verify that the same record
   reaches `confirmed`.

### Signing-window expiry

1. Start the gateway with `WITNESS_JOB_SIGNING_WINDOW_SECS=31` (the minimum
   accepted value; production deployments should use a larger window).
2. Keep the job below threshold until the window expires.
3. Confirm polling returns terminal `failed` with
   `last_error: "signing_deadline_exceeded"`; the timestamp must not change.
4. Submit the same hash again and confirm that the same failed job is returned;
   no new receipt record is created.

### Admission capacity and worker bounds

Set `WITNESS_ATTESTATION_WORKERS` and `WITNESS_MAX_ACTIVE_JOBS` to small values
in a test environment. New jobs beyond active capacity return `503` with
`Active job capacity exhausted`, while duplicate hashes still return their
existing job. Verify that active signing attempts are cancelled on shutdown
and that their leases can be reclaimed after expiry.

### Trusted proxy identity

Start behind nginx or another known proxy with
`WITNESS_TRUSTED_PROXIES=<proxy-cidr>`. Verify that the proxy replaces, rather
than appends to, `X-Forwarded-For`, and that direct clients cannot spoof a
forwarded address. Without a matching proxy CIDR, the gateway must use the
socket peer address.

### Breaking API Regression

`GET /v1/bundle/{hash}` must return `404` for a pending job. For a confirmed
job that a signed checkpoint does not cover, the bundle must contain the
receipt and omit `log_inclusion`.

### Verification regressions

1. Verify a confirmed saved job snapshot and a direct signed-attestation file;
   both must succeed.
2. Verify pending, retryable, failed, and malformed snapshots; each must be
   rejected.
3. Tamper with a proof bundle fetched using `verify-proof --hash`; the command
   must reject a bundle whose embedded attestation hash differs from the
   requested hash.
4. Make a valid signature or proof fail and run with both text and JSON output;
    each invocation must exit non-zero (JSON must also report `"valid": false`).
5. Check that a matching epoch and valid, in-skew signatures pass, while a
   changed `signed_at`, unknown epoch, or too few in-skew signatures fails.
6. Check that signers persist and accept a valid checkpoint extension, but
   refuse rollback, a different root at the same size, or a bad consistency
   proof. Restart a signer and confirm its `/<origin hash>/checkpoint` still
   returns the same note.
7. Verify valid key history against an independent pin with `witness keys verify`.
   Reject a non-matching pin, and check that a compromise-retired epoch needs a
   proof at the transition's exact final checkpoint.
8. Without `--key-history`, check that verification looks for a retirement
   even for a receipt matching the pin's epoch. When history cannot be
   reached, a same-epoch pin can still verify but must report
   `key_history: "unchecked"` in JSON. A history that does not verify against
   the pin must fail.

### Independent auditor

With a separately obtained verification config, run one audit cycle and then a
watch loop:

```bash
cargo run -p witness-auditor -- --gateway http://localhost:8080 \
  --network-config /path/to/pinned-network-verification.json check
cargo run -p witness-auditor -- --gateway http://localhost:8080 \
  --network-config /path/to/pinned-network-verification.json watch --interval 1
```

`check` and `watch` must reject a missing or invalid `--network-config`; they
must not fetch the target gateway's `/v1/network`. Verify a checkpoint
under the correct epoch using authenticated history. Tamper with an STH or its
consistency response and confirm that the auditor records a failure and that
`check` exits non-zero. `status` and `history` inspect the auditor database
without requiring a network config.

## Test Checklist

- [ ] All crates build
- [ ] Unit tests pass
- [ ] Witness nodes start
- [ ] Gateway starts
- [ ] Attestation submission returns a durable pending/confirmed job
- [ ] Status polling by hash works
- [ ] Verification passes for valid attestations
- [ ] Invalid attestations are rejected
- [ ] Threshold enforcement works
- [ ] Duplicates return the same saved record
- [ ] Checkpoint extension, state persistence, and key-history validation work
- [ ] Admin dashboard loads (`--admin-ui --admin-api-key <key>`)

## Troubleshooting

**Witness won't start:** Check private key format (64 hex chars), port availability, config JSON validity.

**Gateway can't reach witnesses:** Verify endpoints in network.json, check firewall rules.

**Insufficient signatures:** Ensure threshold witnesses are running and clocks are synchronized.

**Verification fails:** Check public keys match, attestation JSON is not corrupted.
