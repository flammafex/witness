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
  `receipt_leaf` inputs. It signs a C2SP checkpoint and requests signatures
  from the network signers and optionally from independent witnesses. On a
  `409` it retries once with a proof from the reported size.
- `src/log_key.rs` reads the gateway's private log key and checks that it
  matches the public key in `network.json`.
- `src/evidence/` issues evidence batches through the configured TSA (reserve, timestamp, complete) and holds the TSA/CRL HTTP client, which only contacts configured URLs. `src/storage/evidence.rs` stores batches and objects (migration `0005`).
- `src/node_client.rs` calls signer `/v1/sign`, `/add-checkpoint`, and
  `/health`. Keep the outbound HTTP client and DNS safeguards enabled.
- `src/storage.rs` owns SQLite transactions, job leases, and log
  batch closure; `src/storage/log_index.rs` indexes the closed log in the
  batch write transaction and builds the index on first upgrade.
- `src/log_proofs.rs` builds roots and proofs from indexed subtrees;
  `src/server/tiles.rs` serves hash tiles covered by published checkpoints.

## Integration

`POST /v1/attestations` accepts a hash and returns a job snapshot; use
`GET /v1/attestations/{hash}` to poll. Clients read `GET /v1/bundle/{hash}`,
`/v1/network`, `/v1/key-history`, and the log endpoints for independent
verification. `POST /v1/verify` is the gateway's own opinion. The WebSocket
emits events only for confirmed receipts.

See [Gateway architecture](../../docs/architecture/gateway.md) and the
[HTTP API](../../docs/api/http-api.md) for route details. Security-sensitive
areas include bearer tokens, trusted proxies, CORS, admission controls,
outbound destinations, signing deadlines, serialization, and migrations.
