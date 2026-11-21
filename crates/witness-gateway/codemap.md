# crates/witness-gateway/

The gateway accepts SHA-256 hashes, saves jobs in SQLite, checks signatures
from the signing servers, and publishes Merkle log checkpoints and proofs.
It never needs signer private keys. Shared protocol types and verification
live in `witness-core`.

## Entry points

- `src/main.rs` loads `network.json`, checks the signing window and optional
  key history, runs migrations, starts the workers, and starts the HTTP
  server. Every signer needs a nonempty `auth_token`.
- `src/server/mod.rs` wires the public API, admission and read limits,
  authenticated WebSocket, optional admin UI, and metrics. The public
  verification settings and key history are separate from the secret
  operator config.
- `src/reconciler.rs` claims jobs under an expiring lease, requests signatures,
  and validates signature identity, clock skew, and threshold before storing
  a confirmed receipt. Retries preserve the original record.
- `src/batch_manager.rs` closes batches and builds the RFC 9162 log from
  `receipt_leaf` inputs. For a new checkpoint, it sends signers the head and
  proof from their previous size. On a `409` with a different signer state
  it retries once with a proof from the reported size.
- `src/node_client.rs` calls signer `/v1/sign`, `/v1/checkpoint`, and
  `/health`. Keep the outbound HTTP client and DNS safeguards enabled.
- `src/storage.rs` owns SQLite transactions, job leases, and log
  reconstruction. Migrations are compiled in and forward-only. Use a
  fresh database when moving from protocol v1 to v2.

## Integration

`POST /v1/attestations` accepts a hash and returns a job snapshot; use
`GET /v1/attestations/{hash}` to poll. Clients read `GET /v1/bundle/{hash}`,
`/v1/network`, `/v1/key-history`, and the log endpoints for independent
verification. `POST /v1/verify` is the gateway's own opinion. The WebSocket
emits events only for confirmed receipts.

See [Gateway architecture](../../docs/architecture/gateway.md) and the
[HTTP API](../../docs/api/http-api.md) for route details. Security-sensitive
areas include bearer tokens, trusted proxies, CORS, admission controls,
SSRF safeguards, signing deadlines, serialization, and migrations.
