# 🙌 Witness

**A self-hosted timestamp service whose receipts must be signed by several
separate signing servers (for example, 2 of 3).**

You submit a SHA-256 hash of a file, never the file itself. The gateway assigns
a timestamp label and sequence number and asks your signing servers to sign
that record. Each signer adds an ordinary Ed25519 signature **and its own
clock reading**. You get a receipt once a majority of signers have signed. No
account is needed.

Receipts are also added to a Merkle log. Signers sign a new log checkpoint
only if it extends the last one they signed, so to get two different histories
signed the gateway needs some signers to sign both: at least `2m - N` of them
for a threshold of `m` of `N` (just one for 2 of 3; more with a higher
threshold). Each signer publishes the last checkpoint it signed, so an auditor
that compares them detects such a split after the fact.
Checkpoints use the [C2SP format](docs/architecture/checkpoints.md). You can
ask independent witnesses to sign them and require those signatures when you
verify.

**What a valid receipt proves:** a majority of the signing keys you trust
signed this exact hash, gateway timestamp, network ID, sequence number, and key
epoch, and — if at least one of those signers is honest — the hash existed no
later than the latest signer clock reading. **What it does not prove on its
own:** that the keys are controlled by independent people, that the signers'
clocks are right, that the submitter possessed the file, or that the receipt
was logged (check that with `--require-log-inclusion`). See
[Security Model](#security-model) and [Protocol v2](docs/architecture/protocol-v2.md).

## Features

- **Multi-signer receipts:** a receipt is valid only with a majority of
  distinct valid signatures; forging or backdating one requires that many
  signing keys.
- **Signer-attested time:** each signature includes the signer's clock
  reading; signers refuse to sign when their clock has jumped or (on Linux,
  optionally) is unsynchronized.
- **Checkpoints signers won't fork:** each signer remembers the last log
  checkpoint it signed and requires proof that a new one extends it.
- **Verifiable key changes:** receipts name their key epoch; key changes are
  signed by both the old and new key sets and verified from your pinned key
  file.
- **Self-hosted:** gateway, signers, storage, and verification all run on
  infrastructure you control.
- **No account, no content upload:** clients submit a SHA-256 hash only.
- **Local verification against pinned keys:** the CLI and SDKs verify receipts,
  Merkle inclusion proofs, and signed checkpoints against a public-key file you
  keep, and check that the receipt is for the hash you expected.
- **Automatic Merkle log:** confirmed hashes are batched and covered by signed
  checkpoints (RFC 9162 Merkle rules) every `WITNESS_BATCH_PERIOD_SECS`
  (default 60).
- **Cacheable log tiles:** clients can build proofs from public
  [hash tiles](docs/architecture/log-tiles.md) without downloading receipts.
- **Long-term evidence:** optionally timestamp receipts through an outside
  time-stamp authority and export standard
  [evidence records](docs/architecture/evidence-records.md) that another
  operator can import and renew with `witness-custodian`.
- **Request limits:** built-in per-IP and global limits, plus access rules at
  your reverse proxy.
- **Separate checkpoint monitor:** `witness-auditor` checks that each new
  checkpoint extends the last one it saw, using keys you pin rather than keys
  the gateway serves.

## Project Documents

- [Security Policy](SECURITY.md): vulnerability reporting, production baseline, and known limitations.
- [Threat Model](docs/threat-model.md): security goals, assumptions, non-goals, actors, and current gaps.
- [Operator documentation](docs/operators/index.md): gateway deployment, TLS/proxy setup, monitoring, backups, and upgrades.
- [Release Packaging](docs/release.md): release artifacts, checksums, container tags, and pre-tag checklist.
- [Testing Guide](TESTING.md): local, unit, integration, and manual test workflows.
- [Contributing](CONTRIBUTING.md): development checks and security-sensitive change guidance.
- [Changelog](CHANGELOG.md): release notes and compatibility changes.
- [Migration to v0.11](docs/migration-0.11.md): C2SP checkpoints and log keys.
- [Migration to v0.10](docs/migration-0.10.md): protocol v2 (signer-attested time, checkpoint signing, key epochs).
- [Protocol v2](docs/architecture/protocol-v2.md): exact signed messages and verification rules.

## Documentation site

The documentation site is built with Material for MkDocs. Install its pinned
Python dependency, then serve or build the site from the repository root:

```bash
python -m pip install -r requirements.txt
mkdocs serve
mkdocs build --strict
```

Start with the [documentation home](docs/index.md) or the [quick start](docs/quick-start.md).

## Quick Start

### Docker

```bash
# Start the network (gateway + 3 signers)
docker compose -f docker-compose.yaml -f docker-compose.build.yaml up --build

# Reserve an attestation job for the SHA-256 hash of "hello"
curl -X POST http://localhost:8080/v1/attestations \
  -H "Content-Type: application/json" \
  -d '{"hash":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}'
```

Poll `GET /v1/attestations/:hash` until the job is `confirmed`; the response
then contains `signed_attestation`.

### From Source

```bash
# Prerequisites: Rust 1.70+, SQLite

# Build
cargo build --release

# Set up example network (generates keys + config)
./examples/setup.sh

# Start network
./examples/start.sh

# Create an attestation job for a file
cargo run -p witness-cli -- attest --file README.md
```

## Architecture

```
Client → Gateway → durable job in SQLite
                    ↓ leased retry worker
             Signers (co-sign, count signatures) → verified receipt
                    ↓
              Batch Manager → RFC 9162 Merkle log
```

| Component | Description |
|-----------|-------------|
| **witness-core** | Types, Ed25519 multi-signature verification, merkle trees |
| **witness-node** | Signing server that countersigns receipts (one per signer) |
| **witness-gateway** | Client API, signature collection, batching, storage |
| **witness-cli** | Command-line tool for timestamping and verification |
| **witness-auditor** | Independent signed-tree-head chain auditor |

## CLI Usage

```bash
# Attest a file
witness attest --file document.pdf

# Attest a hash
witness attest --hash abc123...

# Poll job status
witness status <hash>

# Verify a receipt against a public-key file you keep, for the file you expect
witness verify attestation.json --network-config pinned-network.json --data document.pdf

# Same, but trusting the gateway's current key list (explicit, weaker)
witness verify attestation.json --trust-gateway --data document.pdf

# Verify a proof bundle and require that the hash is in a signed checkpoint
witness verify-proof --hash <hash> --network-config pinned-network.json --require-log-inclusion

# View network config
witness config
```

## API Reference

### Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/attestations` | Atomically reserve or retrieve an attestation job |
| `GET` | `/v1/attestations/:hash` | Read a stable job snapshot |
| `POST` | `/v1/verify` | Verify a signed attestation |
| `GET` | `/v1/bundle/:hash` | Receipt plus inclusion proof under the latest signed checkpoint (once logged) |
| `GET` | `/checkpoint` | Latest checkpoint as a plain-text signed note |
| `GET` | `/tile/{level}/{index}[.p/{width}]` | C2SP Merkle hash tile (binary) |
| `GET` | `/v1/evidence/{hash}` | Long-term evidence package for a receipt |
| `GET` | `/v1/log/checkpoint` | Latest signed checkpoint, wrapped in JSON |
| `GET` | `/v1/log/proof?hash=&tree_size=` | Inclusion proof for a receipt |
| `GET` | `/v1/log/consistency?first=&second=` | Consistency proof between two checkpoints |
| `GET` | `/v1/key-history` | Signed key transitions (verify against your pinned key file) |
| `GET` | `/v1/config` | Get informational network configuration summary |
| `GET` | `/v1/network` | Get secret-free verification configuration |
| `GET` | `/ws/events` | WebSocket for confirmed attestation events (requires `WITNESS_WS_AUTH_TOKEN`; disabled with 503 when unset) |
| `GET` | `/health` | Health check |
| `GET` | `/metrics` | Prometheus metrics |
| `GET` | `/admin` | Admin dashboard (if enabled and authenticated) |

### Attestation Job Request

```bash
curl -X POST http://localhost:8080/v1/attestations \
  -H "Content-Type: application/json" \
  -d '{"hash":"a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"}'
```

New and nonconfirmed jobs return `202 Accepted`. A duplicate already-confirmed
job returns `200 OK`. Poll `GET /v1/attestations/:hash` until `status` is
`confirmed`. `pending` and `retryable` responses contain the immutable tuple but
never an unsigned `SignedAttestation`; `failed` is terminal. A confirmed response
includes `signed_attestation`.

### Pending response

```json
{
  "attestation": {
    "hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
    "timestamp": 1699454445,
    "network_id": "example-network",
    "sequence": 42
  },
  "status": "pending",
  "attempts": 0,
  "next_attempt_at": 1699454445
}
```

For `retryable`, `next_attempt_at` and a bounded `last_error` describe the next
worker attempt. Signer outages, invalid responses, timeouts, and temporary
signing failures retry with bounded exponential backoff. The same persisted
tuple is signed on every attempt. If the immutable tuple reaches its signing
deadline, the job becomes terminal `failed` with the stable `last_error` value
`signing_deadline_exceeded`; its timestamp is never refreshed.

Batch and transparency-log order follows confirmation availability and batch
closure, not reservation time: each batch orders its eligible jobs by
`(sequence, hash)`, while a lower-sequence job that confirms after an earlier
batch is appended in a later batch. This prevents reservation gaps or old
timestamps from stranding recovered jobs.

### Breaking deployment migration

The attestation job API replaces the old timestamp API. There are no
`/v1/timestamp` routes and the bundled CLI no longer has `timestamp` or `get`
commands. Deploy the migrated gateway database and the new gateway/CLI together;
older clients receive `404 Not Found`. Jobs left pending before a restart are
unlocked by migration or reclaimed after lease expiry and resumed by the worker.

### Gateway admission and workers

The gateway requires a signing window at startup:

```bash
export WITNESS_JOB_SIGNING_WINDOW_SECS=300
```

The value must be greater than the 30-second worker lease. There is one saved
job per hash: submitting the same hash again returns the original job,
including a failed one, rather than creating a new timestamp.

`WITNESS_BATCH_PERIOD_SECS` (default `60`) controls how often confirmed hashes
are added to the Merkle log and a signed checkpoint is published; `0` disables
batching and checkpoints. If a checkpoint cannot be signed (for example, too few
signers are reachable), the gateway retries on later ticks and on startup even
when no new hashes arrive.

The window is measured from the reserved attestation timestamp. A job that
cannot complete before `timestamp + window` is terminally failed rather than
given a new timestamp. The failed job remains the canonical record for its
hash, so a later submission returns the same failed job rather than creating a
new tuple. `WITNESS_ATTESTATION_WORKERS` controls the bounded worker pool
(default `4`, maximum `64`), and `WITNESS_MAX_ACTIVE_JOBS` bounds active
pending/retryable jobs (default `1000`). Existing duplicate hashes are returned
even when active-job capacity is full.

## Configuration

### Network Configuration (`network.json`)

```json
{
  "id": "my-network",
  "key_epoch": 1,
  "threshold": 2,
  "signature_scheme": "ed25519",
  "time_policy": {"max_skew_secs": 300},
  "witnesses": [
    {"id": "signer-1", "pubkey": "...", "endpoint": "http://localhost:3001", "auth_token": "<random-secret>"},
    {"id": "signer-2", "pubkey": "...", "endpoint": "http://localhost:3002", "auth_token": "<random-secret>"},
    {"id": "signer-3", "pubkey": "...", "endpoint": "http://localhost:3003", "auth_token": "<random-secret>"}
  ]
}
```

`threshold` is the minimum number of distinct valid signatures a receipt must
carry, and `witnesses` is the signer list. `network.json` carries signer `auth_token`s in plaintext, so treat it
as an operational secret. `threshold` must be more than half of the signers.
`key_epoch` names the current key set (see
[key management](docs/operators/key-management.md)), and
`time_policy.max_skew_secs` is the furthest a signer's clock reading may be
from the gateway's timestamp label for its signature to count.

Give clients and auditors a copy of the **public** part (the `GET /v1/network`
output, or `network.json` with tokens removed) through a channel other than the
gateway, and pass it with `--network-config`. Fetching it from the gateway at
verification time means trusting the gateway's key list.

### Signature Scheme

**Ed25519** (default)
- Fast signing (~50μs)
- Multiple signatures stored (N × 64 bytes)
- Best for: low latency, few signers

Only Ed25519 is supported. The `signature_scheme` value must be `ed25519`. See
the [signature model](docs/concepts/threshold-signatures.md): a receipt carries
several ordinary signatures plus a minimum count, not a single aggregate
signature.

### Admin Dashboard Auth

Admin UI requires an API key when enabled:

```bash
# Option 1: CLI flag
WITNESS_JOB_SIGNING_WINDOW_SECS=300 \
cargo run --release -p witness-gateway -- \
  --config examples/network.json \
  --port 8080 \
  --admin-ui \
  --admin-api-key "replace-with-random-secret"

# Option 2: environment variable
export WITNESS_ADMIN_API_KEY="replace-with-random-secret"
export WITNESS_JOB_SIGNING_WINDOW_SECS=300
cargo run --release -p witness-gateway -- \
  --config examples/network.json \
  --port 8080 \
  --admin-ui
```

For browser access, use HTTP Basic Auth (`username: admin`, `password: <admin-api-key>`).  
For API access, send either:
- `Authorization: Bearer <admin-api-key>`
- `X-Admin-Key: <admin-api-key>`

## Production Deployment

### Topology

Run one gateway in front of several signing servers, spread across hosts,
providers, or datacenters so that no single failure or operator decision
reaches the required signer count. Separate machines are not enough on their
own: if one administrator, CI credential, backup, or clock source controls every
signer, the signatures are not independent. Generate each signer's key on its
own host; the gateway never needs signer private keys. The bundled Docker
Compose file is a disposable demo, not a custody boundary.

```
                     ┌──────────────┐
   Client ──────────▶│   Gateway    │  admission, jobs, batching, storage
                     └──────┬───────┘
        ┌──────────────┬────┴─────┬──────────────┐
        ▼              ▼          ▼              ▼
   ┌─────────┐   ┌─────────┐  ┌─────────┐   ┌─────────┐
   │ Signer 1│   │ Signer 2│  │ Signer 3│   │ Signer 4│
   │  DC A   │   │  DC B   │  │  DC C   │   │  DC A   │
   └─────────┘   └─────────┘  └─────────┘   └─────────┘
                     threshold: 3 of 4 (majority)
```

Clients and auditors verify receipts against a pinned, secret-free
`NetworkVerificationConfig`; they do not have to trust the gateway's own claim.

### Production Checklist

- [ ] 3-7 signers per network, run by separate people on separate hosts
- [ ] Threshold a majority (enforced; for example 4 of 7)
- [ ] Independent, synchronized time sources per signer; `require_clock_sync: true` on Linux signers
- [ ] Each signer's `checkpoint_state_path` on persistent, backed-up storage
- [ ] Public key file (and later the key history) distributed to clients outside the gateway
- [ ] TLS on all endpoints
- [ ] Signer bearer tokens high-entropy and deployment-specific
- [ ] Database backups configured
- [ ] Admin dashboard enabled (`--admin-ui --admin-api-key ...`)
- [ ] WebSocket auth configured (`WITNESS_WS_AUTH_TOKEN`); without it the endpoint stays disabled (503)

## Examples

### Basic Network (Ed25519)

```bash
./examples/setup.sh
./examples/start.sh
./examples/demo.sh
```

The dual- and triple-gateway example scripts (`examples/setup-gateway.sh`,
`examples/start-triple.sh`) still work for running more than one gateway
locally.

## Security Model

### Threats Mitigated

| Threat | Mitigation |
|--------|------------|
| Single signer compromise | m-of-N co-signing: the receipt needs the required signer count |
| Signature forgery | Ed25519 cryptographic security |
| Backdating | Each signer signs its own clock reading; the "existed no later than" bound is the latest counted reading, so all counted signers must collude to move it earlier |
| Gateway showing different log histories | Signers only sign checkpoints that extend their last one; needs `2m - N` signers to sign both histories (1 for 2 of 3), and `witness-auditor --signer` compares every signer's published checkpoint to detect it |
| Gateway that stops publishing | Checkpoints are re-signed every `WITNESS_CHECKPOINT_REFRESH_SECS`; the auditor and `--max-checkpoint-age` reject stale ones |
| Signing key compromise | Signed key transitions; old-epoch receipts need log inclusion at the last trusted checkpoint |
| Receipt for a different file | CLI/SDK verification checks the receipt hash against the expected hash |
| Gateway serving false keys | Verify against a pinned public-key file, not the gateway's current list |
| Content exposure | Only hashes submitted |
| Denial of service | Per-IP/global limits plus reverse-proxy access rules |

### Residual Risks

- **Gateway compromise:** limited by separate signers and local verification,
  not eliminated. The gateway chooses the timestamp and sequence.
- **Timestamp accuracy:** the time bound is only as good as the honest
  signer's clock. Signers that share a wrong time source can all sign a wrong
  time; use independent time sources.
- **Log completeness:** the gateway can leave a receipt out of the log or stop
  publishing checkpoints. Require inclusion when it matters, and run the
  auditor. A signer that loses its checkpoint state file weakens fork
  protection until it signs again.
- **Key custody:** you run the signers, so you own key protection. After a
  compromise, clients must re-pin the new key file out of band.
- No consensus protocol and no Byzantine fault tolerance beyond the majority
  assumption.

## Performance

| Metric | Value |
|--------|-------|
| Signature size (3 signers) | 192 bytes |
| Default submission limit | 600/min global, 30/min per client IP |
| Default signer limit | 60 signing requests/min per gateway IP, per signer |

These defaults, not raw signing speed, bound sustained throughput in a default
deployment (about 10 new submissions per second at most). `POST
/v1/attestations` returns as soon as the job is saved; the signed receipt
usually follows within a second or two, and the hash appears in a signed
checkpoint after the next batch period. No published benchmark exists yet;
measure in your own topology before relying on a capacity number.

## FAQ

**Q: What does "2 of 3" mean?**

A: Each receipt carries one individual Ed25519 signature per participating
signer, and the verifier requires a configured number of distinct valid
signers. This is several ordinary signatures plus a minimum count, not a
threshold-signature scheme with key shares.

**Q: Is my submission private?**

A: The content is not uploaded and no account is required, but the service is
not anonymous: the gateway and its infrastructure can observe IP addresses,
timing, and request patterns, and a guessable hash can be recognized. See the
[privacy model](docs/concepts/privacy-model.md).

**Q: Do signers see my data?**

A: No. You only submit SHA-256 hashes, not the content itself. A low-entropy
hash can still be guessed by anyone who knows the candidate content.

**Q: How is this different from a traditional timestamp authority?**

A: An RFC 3161 TSA token carries one TSA signature, a policy identifier, and a
time from a source the TSA commits to keeping trustworthy. TSAs can be run
in-house, and RFC 3161 itself suggests obtaining tokens from two different TSAs
to survive one key compromise. Witness instead puts several signatures on one
shared record, which is simpler to check as a unit, but it uses its own format
(no OpenSSL or standard tooling support) and does not yet publish a time-source
or accuracy policy. If you need standard tooling or regulatory acceptance, use
RFC 3161 TSAs.

**Q: Is a receipt evidence in a legal sense?**

A: A receipt is cryptographic evidence that the configured signing keys signed
that hash with that gateway-assigned timestamp. Whether that is sufficient for a
given legal or compliance regime is a policy question, not something the
software can assert.

## License

Apache 2.0 - see LICENSE file for details.
