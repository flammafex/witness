# Operational risks

The following risks are part of the current deployment model. They are not
claims that the controls eliminate the risk.

## Keys, credentials, and configuration

Witness private signing keys, signing bearer tokens, admin keys, metrics tokens,
WebSocket tokens, and secret-bearing configuration are high-value assets. A
host, database, backup, log, or deployment-config compromise can expose them.
Restrict access, use high-entropy deployment-specific values, and never publish
secret-bearing configuration.

## Gateway and storage

A malicious or compromised gateway can omit data, equivocate, expose metadata,
or alter its SQLite database. SQLite is persistent operational state, not an
automatically tamper-evident security log. Clients must verify attestations and
proofs; independent auditors can inspect signed tree-head chains. Use local
persistent disk and tested backups, but do not treat a backup as proof of
historical honesty.

## Network and authentication

The gateway and signing servers speak plain HTTP. Internet-facing traffic
requires TLS termination at a trusted reverse proxy or load balancer. Signing
routes should be private or network-restricted. Admin routes need an API key
and additional proxy/network restriction; metrics stay public unless
`WITNESS_METRICS_TOKEN` or proxy controls protect them. WebSocket events require
`WITNESS_WS_AUTH_TOKEN`; without it the endpoint is disabled (HTTP 503), and
there is no unauthenticated mode. Events carry confirmed attestations only, so
no reservation or submission stream is exposed. Trust forwarded client IP
headers only behind a trusted proxy.

## Outbound requests and SSRF

The gateway makes outbound requests to configured signing servers. The hardened
client and resolver protect those paths; review every configured signer URL and
treat SSRF handling as an operational control. Do not weaken it to make an
unreviewed topology work. The provider-specific anchor paths that used
unrestricted HTTP clients were removed with anchoring in v0.9, so a stale
`external_anchors` block no longer creates that exposure — but it also no
longer does anything useful.

## Availability and abuse

Signing servers, gateways, and SQLite disks may be unavailable. Signature
collection can fail or become slow when too few signers respond. Gateway and
node IP limits are defense in depth. Deployment-level admission controls and
reverse-proxy policy remain operator responsibilities and do not hide transport
metadata.

## Signer count and independence

A compromised signer can sign misleading data, and a colluding set that reaches
the required signer count can produce a receipt accepted by the configured
policy. Geographic or jurisdictional diversity can add real independence, but
it does not provide consensus, global ordering, or immunity from collusion.
Three keys on one host are one signer with extra steps.
