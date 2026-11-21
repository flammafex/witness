# Run a gateway

The gateway accepts hash submissions, persists jobs in SQLite, collects and
verifies witness signatures, and exposes attestations and proofs. It is the
public-facing component and should be treated as an untrusted network boundary
around the witness services.

## Build and start

Build from the workspace root:

```bash
cargo build --release -p witness-gateway
```

The gateway's relevant flags are:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--config` | `network.json` | Network configuration |
| `--host` | `127.0.0.1` | Listen interface |
| `--port` | `8080` | HTTP listen port |
| `--database` | `gateway.db` | SQLite path |
| `--admin-ui` | disabled | Enable `/admin` |
| `--admin-api-key` | environment | Admin credential |
| `--ws-auth-token` | environment | WebSocket credential |
| `--metrics-token` | environment | Metrics credential |
| `--trusted-proxy` | none | Repeatable trusted reverse-proxy CIDR |
| `--global-rate-limit-per-minute` | `600` | Global attestation admission limit |
| `--batch-period-secs` (`WITNESS_BATCH_PERIOD_SECS`) | `60` | Seconds between Merkle batches and signed checkpoints; `0` disables both |

Example with persistent local storage:

```bash
WITNESS_JOB_SIGNING_WINDOW_SECS=300 \
target/release/witness-gateway \
  --config /etc/witness/network.json \
  --host 127.0.0.1 \
  --port 8080 \
  --database /var/lib/witness/gateway.db
```

The signing window is required and must be greater than the 30-second worker
lease. The example uses 300 seconds.

The gateway speaks plain HTTP. For an internet-exposed service, terminate TLS
at a trusted reverse proxy or load balancer, restrict operational routes
there, and set `WITNESS_TRUSTED_PROXIES` (or repeat `--trusted-proxy`) only for
the proxy CIDRs that are authoritative for `X-Forwarded-For`. For a local nginx
upstream, use `WITNESS_TRUSTED_PROXIES=127.0.0.1/32`.

## Network and witness configuration

`network.json` defines the network ID, signature scheme, threshold (the
required signer count), signer public keys and endpoints. Legacy
`federation`/`external_anchors` keys are still parsed but are inert in v0.9.
Every witness entry must have a non-empty `auth_token`; startup aborts
otherwise.
Treat the file as a secret because the operational form contains bearer
tokens. The public verification configuration is a different, secret-free
artifact; distribute it to clients and auditors through a channel other than
the gateway so they can pass it with `--network-config`.

The gateway never needs signer private keys. Generate each signer's key on the
signer's own host and copy only its public key and bearer token into
`network.json`. Do not mount signer key files into the gateway.

Witnesses should be reachable only over trusted/private network paths. Keep
their signing endpoints out of the public route unless the deployment has an
explicit, reviewed boundary for them.

## Public routes and admission

New requests arrive at `POST /v1/attestations`; clients retrieve jobs and
proofs through the documented `/v1/...` routes. Job creation is asynchronous,
and a confirmed result has passed the gateway's threshold verification before
being persisted. The gateway has a 30 requests/minute/IP admission limit, but
this is only defense in depth. See [abuse and rate limiting](abuse-and-rate-limiting.md).

The timestamp is reserved once, at job creation, and is not refreshed on retry.
Set the required `WITNESS_JOB_SIGNING_WINDOW_SECS`; when it expires, the stable
terminal result is `status: "failed"` with
`last_error: "signing_deadline_exceeded"`. Do not expect a new timestamp for
the same canonical job; submitting the hash again returns that failed job
instead of creating a replacement tuple.

Configure admin, metrics, and WebSocket authentication before exposure. When
`WITNESS_WS_AUTH_TOKEN` is unset (or empty/whitespace), `/ws/events` is
disabled: the upgrade is rejected with HTTP 503 and startup logs that the
endpoint is disabled. There is no unauthenticated WebSocket mode. When a token
is set, subscribers must answer the first-message `auth_required` challenge,
and the stream carries confirmed attestations only (never reservations). The
hardened outbound client is used for witness signing requests; the removed
federation and anchor-provider clients no longer make outbound calls.

Use a persistent local filesystem for SQLite. Do not place the database on a
network filesystem or run multiple gateway processes against one database.
