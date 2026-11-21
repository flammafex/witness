# Monitoring and routine operations

Monitoring should distinguish service availability from cryptographic or
operational trust. A healthy HTTP response does not prove that a gateway is
honest, that a threshold was independently checked, or that a log is
append-only.

## Health and metrics

Use `/health` for a load-balancer health check:

```bash
curl -f https://gateway.example.com/health
```

The gateway exposes `/metrics`. Configure `WITNESS_METRICS_TOKEN` and send
`Authorization: Bearer <token>`, or block the endpoint at the reverse proxy.
Without either control, metrics are public.

Useful signals include:

- total attestations and attestations in the last 24 hours;
- signatures collected per witness;
- batch counts;
- witness health;
- request duration and process uptime.

The currently documented metric names include
`witness_attestations_total`, `witness_signatures_collected`,
`witness_batches_total`, `witness_attestations_24h`,
`witness_witness_health`, `witness_uptime_seconds`, and
`witness_request_duration_seconds`.

Watch for threshold failures, witness availability changes, unusual admission
volume, database errors, and unexpected authentication failures. Per-IP limits
are only defense in depth and should not be treated as an abuse-control
perimeter.

Monitor WebSocket connections and route exposure as well. `/ws/events` requires
`WITNESS_WS_AUTH_TOKEN`; when it is unset the endpoint is disabled (HTTP 503 on
upgrade) and startup logs a warning. There is no unauthenticated stream.
Authenticated subscribers receive confirmed attestations only — one event after
the reconciler persists a signed, servable attestation — so there is no
pre-confirmation reservation or submission-timing feed.

## Independent STH auditing

Run `witness-auditor` with a separately obtained and reviewed
`NetworkVerificationConfig` pin. `check` performs one cycle and `watch` keeps
polling; both require the pin and validate every STH and consistency proof
against it:

```bash
witness-auditor --gateway https://gateway.example.com \
  --network-config /etc/witness/network-verification.json check
witness-auditor --gateway https://gateway.example.com \
  --network-config /etc/witness/network-verification.json watch --interval 60
```

The auditor never uses the target gateway's `/v1/network` response as its trust
anchor. Keep its SQLite database on persistent storage, preferably in a
separate failure domain from the gateway. Use `status` and `history` to inspect
accepted checkpoints and recorded anomalies; those read-only commands do not
require a network pin.

## Common operational symptoms

If startup reports a missing witness `auth_token`, every witness entry in
`network.json` needs a non-empty token. Do not bypass this check by placing a
public signing endpoint in front of an unauthenticated witness.

If SQLite reports that the database is locked, confirm that only one gateway
process uses the database file. The gateway is not a multi-writer SQLite
cluster.

If timestamp requests have high tail latency, inspect witness health and
latency. An unreachable or slow witness can delay threshold collection even
though collection stops once the configured threshold is reached.

After a prolonged witness outage, inspect the age of pending/retryable jobs and
the configured signing window. Their reservation timestamps do not move. Once
the window expires, the stable terminal result is
`last_error: "signing_deadline_exceeded"`; do not expect a refreshed timestamp.
The expired job remains canonical for its hash, so a duplicate submission
returns the same failed job rather than creating a replacement tuple.

External anchoring was removed in v0.9. Any `external_anchors` block in a
configuration is inert: it produces no outbound provider traffic, so there is
no provider-specific SSRF path to review, and no anchor driver to monitor.
Historical anchor proof rows remain readable through `/v1/anchors/{hash}`.

## Logs

Set `RUST_LOG` to control tracing verbosity. Use normal verbosity for routine
operation and increase it temporarily for troubleshooting. Review log and
reverse-proxy retention because source IPs, timing, User-Agent strings, paths,
and application identifiers can be identifying metadata. Never log private
keys, bearer tokens, or full secret-bearing configuration.

Operational logs and the SQLite database are not automatically tamper-evident.
For independent evidence, clients should verify attestations and proof
bundles, and auditors should verify signed tree-head and consistency-proof
chains.

## Incident first actions

If a key, bearer token, API key, database, or deployment configuration may have
been exposed:

1. Restrict the affected service and preserve relevant logs and configuration
   safely.
2. Determine which network, witness, route, or external provider was affected.
3. Check attestations, signed tree heads, consistency proofs, and independent
   verification for anomalous behavior.
4. Restore only from a known-good database/configuration backup when required.
5. Update the reviewed configuration and restart services deliberately.

Witness does not document a universal revoke mechanism. Operators must use the
credential and deployment controls available in their own environment and
review the resulting network configuration with clients.
