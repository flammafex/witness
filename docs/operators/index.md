# Operator documentation

Witness is pre-1.0, unaudited software. A deployment is experimental until
the operator has reviewed the code, configuration, and operational controls
against its own threat model. Witness is not Byzantine-fault-tolerant (BFT).
Threshold signatures provide the guarantees of the configured witness set and
threshold; they do not make the operators or witnesses mutually trustworthy.

This section is for operators of gateways and witness nodes:

- [Run a witness](run-a-witness.md) — operate one signing node.
- [Run a gateway](run-a-gateway.md) — operate the public API and aggregator.
- [Federation setup](federation-setup.md) — configure optional cross-anchoring.
- [Key management](key-management.md) — protect signing keys and bearer
  credentials.
- [Monitoring](monitoring.md) — health, metrics, logs, and incidents.
- [Backups](backups.md) — SQLite persistence and restore preparation.
- [Upgrades](upgrades.md) — reviewed, forward-only upgrades.
- [Abuse and rate limiting](abuse-and-rate-limiting.md) — IP, global, and
  deployment-level admission controls.
- [Jurisdictional diversity](jurisdictional-diversity.md) — an operational
  consideration, not a protocol guarantee.

Security decisions and limitations are documented separately in the
[security overview](../security/index.md), [threat model](../security/threat-model.md),
and [privacy properties](../security/privacy-properties.md).

## Deployment boundary

The gateway speaks plain HTTP and does not terminate TLS itself. Put it behind
a correctly configured TLS-terminating reverse proxy or load balancer for
production traffic. Witness signing endpoints should be reachable only from
trusted gateways or private networks and must use high-entropy bearer tokens.

Keep `network.json`, private signing keys, bearer tokens, API keys, database
files, and backups access-controlled. Do not put secrets in source control,
public images, logs, or examples.

Unless `WITNESS_WS_AUTH_TOKEN` is configured or the route is blocked upstream,
`/ws/events` is unauthenticated and immediately broadcasts each newly reserved
digest and reservation timestamp. Restrict it when hash or submission-timing
exposure is not acceptable.
