# Security Policy

Witness is pre-1.0 software. Treat public deployments as experimental unless
you have reviewed the code, configuration, and operational controls for your
own threat model.

## Reporting Vulnerabilities

Use the repository's private vulnerability reporting channel if one is
available. If private reporting is not available, open a public issue asking
the maintainers for a private security contact and do not include exploit
details, secrets, logs, private keys, bearer tokens, or proof-of-concept code in
the public issue.

Useful reports include:

- affected commit or release
- deployment mode and relevant feature flags
- reproduction steps
- expected and actual behavior
- whether the issue affects gateway, signing servers, CLI, auditor, admin
  routes, WebSocket auth, or deployment assets

## Supported Versions

Until tagged stable releases exist, security fixes target the main development
branch. Operators should pin a reviewed commit or release tag and update
deliberately after reading the changelog or commit diff. v0.8.6 is the last tag
before the v0.9 scope reduction; the
[v0.9 migration note](docs/migration-0.9.md) lists what changes.

## Known Security Boundaries

Witness separates four concerns:

- signing servers hold signing keys and sign attestations for a configured
  network only
- gateways collect individual signatures, count them against the required
  signer count, store attestations, and expose proofs
- auditors monitor signed tree heads and consistency proofs
- clients verify co-signatures and proof bundles against network configuration

Witness timestamps hashes, not content. This protects content confidentiality
only if clients hash locally and do not leak content through filenames,
transport metadata, logs, or application-specific identifiers.

## Known Limitations

- The project has not had an external security audit.
- The gateway is not a consensus system. It produces an m-of-N co-signed
  attestation from the configured signing servers; it does not run agreement
  among them.
- Gateway compromise is mitigated by independent signers and client-side
  verification, but it is not eliminated.
- Public gateways need an operator-controlled admission and abuse-control layer.
  Built-in IP/global limits are defense in depth and are not sufficient for
  internet-scale abuse.
- Signing endpoints require bearer tokens, but signing servers still should be
  reachable only from trusted gateways or private networks.
- Admin routes require an API key when enabled, but public deployments should
  also restrict them at the reverse proxy, VPN, or network-policy layer.
- Metrics are public unless `WITNESS_METRICS_TOKEN` is configured or `/metrics`
  is blocked at the reverse proxy.
- WebSocket events require `WITNESS_WS_AUTH_TOKEN`. When the token is unset
  (or empty), `/ws/events` is disabled and the upgrade is rejected with HTTP
  503; there is no unauthenticated mode. The stream carries confirmed
  attestations only, so it is not a feed of unconfirmed reservations or
  submitted digests.
- Audit logs and gateway databases are operational records, not automatically
  tamper-evident security logs.
- External anchor providers and federation cross-anchoring were removed in
  v0.9. Their config keys are inert, so a stale configuration will not warn
  loudly that a feature it expects no longer runs.

## Production Baseline

For an internet-exposed gateway:

- terminate TLS at a reverse proxy or load balancer
- configure `WITNESS_TRUSTED_PROXIES` with only the reverse-proxy CIDRs; do not
  trust forwarded headers based on a boolean switch
- keep the gateway bound to loopback or a container-internal interface when
  possible
- set high-entropy signing `auth_token` values in `network.json`
- set the required `WITNESS_JOB_SIGNING_WINDOW_SECS` above the 30-second worker lease
- size `WITNESS_ATTESTATION_WORKERS` and `WITNESS_MAX_ACTIVE_JOBS` for the host
- set `WITNESS_ADMIN_API_KEY` before enabling `--admin-ui`
- set `WITNESS_METRICS_TOKEN` or block `/metrics`
- set `WITNESS_WS_AUTH_TOKEN` (without it `/ws/events` is disabled with a 503)
  and give it only to intended subscribers
- keep the SSRF filter enabled for outbound requests
- back up the SQLite database and deployment configuration
- pin container images or release artifacts by version or digest

See also:

- [Threat Model](docs/threat-model.md)
- [Operator documentation](docs/operators/index.md)
- [Release Packaging](docs/release.md)
