# Security overview

Witness is pre-1.0 and has not received an external security audit. It is not
Byzantine-fault-tolerant and does not implement consensus. Operators must review
the code, configuration, and deployment against their own threat model before
relying on it.

Witness separates these boundaries:

- signing servers hold private signing keys and sign only for their configured
  network;
- gateways admit requests, collect and count individual signatures, persist
  records, expose proofs, and coordinate batching;
- auditors independently walk signed tree-head and consistency-proof chains;
- clients verify co-signatures and proof bundles against a reviewed network
  verification configuration.

Witness timestamps SHA-256 hashes, not user content. Hashing is not a promise
of anonymity or confidentiality when content is guessable or when clients
leak content and identifiers elsewhere.

## Security controls and boundaries

- Signing endpoints use bearer authentication and should be reachable only from
  trusted gateways or private networks.
- Admin routes require an API key when enabled, and should also be restricted
  by a reverse proxy, VPN, or network policy.
- Metrics are public unless `WITNESS_METRICS_TOKEN` is set or the route is
  blocked. WebSocket events require `WITNESS_WS_AUTH_TOKEN`; without it
  `/ws/events` is disabled (HTTP 503). There is no unauthenticated mode, and
  only confirmed attestations are broadcast.
- Production traffic must use HTTPS at the edge. The gateway itself speaks
  plain HTTP; configure explicit trusted proxy CIDRs before accepting
  `X-Forwarded-For`.
- The built-in SSRF filter must remain enabled for outbound signing requests.
  The anchor providers that previously used unrestricted HTTP clients were
  removed in v0.9.
- Built-in per-IP/global limits are defense in depth. Public gateways need an
  operator-controlled admission boundary when timestamp abuse is in scope.
- Legacy `federation` and `external_anchors` config keys are accepted but inert.
  Do not assume a configuration mentioning them still enables anything.

## Read next

- [Threat model](threat-model.md) — goals, assets, actors, threats,
  assumptions, and non-goals.
- [Privacy properties](privacy-properties.md) — hash privacy and observable
  metadata.
- [Non-goals](non-goals.md) — claims Witness explicitly does not make.
- [Cryptographic assumptions](cryptographic-assumptions.md) — signature, signer
  count, hash, and proof assumptions.
- [Audit status](audit-status.md) — unaudited status and known gaps.
- [Operational risks](operational-risks.md) — deployment failure and trust
  boundaries.

For vulnerability reporting and version policy, see the repository's
`SECURITY.md`. For production procedures, see the
[operator documentation](../operators/index.md).
