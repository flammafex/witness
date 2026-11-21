# Gateway

`witness-gateway` is the coordinator and public HTTP server. It is a Rust/Axum
binary backed by SQLite. It does not hold witness private keys; it uses the
configured signing-server endpoints to request individual Ed25519 signatures.

## Startup and state

At startup the gateway:

1. reads and validates `network.json`;
2. rejects a witness set with a missing or empty `auth_token`;
3. opens SQLite in WAL mode and runs embedded, forward-only migrations;
4. initializes the witness signing client and the confirmation broadcast
   channel; and
5. starts the reconciler workers, batch manager, health/metrics tasks, and HTTP
   server.

The operational configuration includes secrets. The server's public network
configuration projection omits witness credentials. Legacy
`federation`/`external_anchors` configuration keys are parsed but inert.

## Request groups

The implemented routes fall into these groups:

| Group | Routes / purpose |
| --- | --- |
| Liveness and discovery | `/health`, `/v1/config`, `/v1/network` |
| Admission and status | `POST /v1/attestations`, `GET /v1/attestations/:hash` |
| Verification and proofs | `POST /v1/verify`, `/v1/proof/:hash`, `/v1/bundle/:hash` |
| Anchors | `/v1/anchors/:hash` (read-only historical records; no route produces new anchors) |
| Transparency log | `/v1/log/sth`, `/v1/log/sth/:tree_size`, `/v1/log/consistency`, `/v1/log/proof` |
| Operations | `/metrics`, optional `/admin`, `/ws/events` |

Access control for these routes is partly application-level and partly a
deployment concern. The gateway applies permissive CORS at the Axum router; a
reverse proxy should enforce the intended network-level allowlists. Witness
signing requests require bearer tokens. `/ws/events` is token-gated: with no
`WITNESS_WS_AUTH_TOKEN` the endpoint is disabled and the upgrade is rejected
with HTTP 503.

Unauthenticated `GET /v1/*` reads are metered per client IP by two token-bucket
classes (attestation polling vs. the remaining read routes); `/health`,
`/metrics`, `/admin/*`, all POST routes, and `/ws/events` are exempt. Limits are
configurable with the `WITNESS_RATE_LIMIT_*` variables and rejections return
HTTP 429 with `Retry-After`. The client IP uses the same trusted-proxy-aware
`real_ip` resolution as attestation admission.

## Admission and deduplication

Admission validates the hash, applies the per-IP and global rate limits, and
atomically reserves the canonical SQLite job subject to the active-job limit.
The reservation and per-network sequence allocation use one transaction. On a
duplicate, capacity is bypassed and the existing tuple is returned.

Job creation and reservation emit no WebSocket event. The only event send site
is the reconciler after `complete_verified_job` commits the signed result; at
that point the attestation is confirmed, signed, and servable via
`GET /v1/attestations/:hash`. Batch closure and STH issuance emit nothing, and
there is no pre-confirmation digest or reservation feed. Events are delivered
only to subscribers that answered the token challenge; with no
`WITNESS_WS_AUTH_TOKEN` the endpoint is disabled (HTTP 503).

## Signature collection and verification

The reconciler performs the fan-out and accepts only valid, unique responses.
The gateway verifies individual responses before aggregation and verifies the
final `SignedAttestation` again before persistence. This applies to
Ed25519 multisignatures only. A witness response that has the
wrong ID or cannot be verified does not count toward the required signer count.

The gateway's crypto and serialization implementation comes from
`witness-core`; it does not define a second signing format.

## Background responsibilities

```text
                    +------------------+
new job ----------->| Reconciler       |----> confirmed attestation
                    +------------------+      (sole WebSocket broadcast point)
                              |
                              v
                    +------------------+
confirmed jobs ---> | Batch manager    |----> batch + STH
                    +------------------+
```

No background task performs external anchoring or cross-anchor fan-out in v0.9;
those flows were removed. `GET /v1/anchors/:hash` and proof-bundle
`cross_anchors`/`external_anchors` fields only read historical rows.

The [workers page](workers.md) describes lease and retry behavior in detail.

## Outbound requests

The gateway makes outbound HTTP requests only to configured signing servers,
through its hardened client and resolver. The provider-specific anchor clients
were removed with anchoring in v0.9, and federation cross-anchor fan-out was
removed with federation. Production signer URLs are expected to be HTTPS;
plaintext loopback is an explicit development exception. Review every
configured signer URL as an operational control; the filter is defense in
depth, not a universal SSRF guarantee or a replacement for network
segmentation.

## What the gateway can and cannot vouch for

The gateway can return signed and structurally linked records. Its local
database and its remote verification endpoint are not independent evidence of
honest operation. Clients can reduce this dependency by retaining signed
objects, pinning public verification configuration, checking STH consistency,
and using an independent auditor.
