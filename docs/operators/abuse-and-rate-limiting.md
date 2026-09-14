# Abuse and rate limiting

Witness accepts hashes without accounts. That makes admission simple but lets
a spam client submit many cheap requests unless an operator adds an admission
boundary. Rate limits are defense in depth, not a complete abuse-control
system.

## Current built-in limits

- Gateway attestation creation is limited to 30 requests per IP per minute.
- A witness node's `/v1/sign` endpoint is limited to 60 requests per IP per
  minute, after bearer authentication.

The gateway uses a direct connection IP unless the immediate peer matches a
CIDR in `WITNESS_TRUSTED_PROXIES` (or `--trusted-proxy`). Behind a proxy, trust
`X-Forwarded-For` only from explicitly configured proxy CIDRs. A spoofable
forwarded header can defeat per-IP controls and corrupt operational
observations.

These limits do not provide identity, anonymity, or internet-scale resistance
to distributed abuse. Restrict witness signing routes to trusted gateways.

## Deployment-level admission

The built-in per-IP and global limits are defense in depth. Public operators
should add an authenticated edge, network allowlist, or another reviewed abuse
control appropriate to their deployment. Set `WITNESS_MAX_ACTIVE_JOBS` and
`WITNESS_ATTESTATION_WORKERS` to bound database backlog and witness work.
