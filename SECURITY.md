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
deliberately after reading the changelog or commit diff. See the
[v0.11 migration guide](docs/migration-0.11.md) for the log checkpoint changes.

## Known Security Boundaries

Witness separates four concerns:

- signers hold private keys, sign records with their own clock readings,
  and remember the last checkpoint they signed
- gateways confirm receipts at the majority threshold, sign checkpoints with
  a separate log key, and serve log proofs and signed key history
- auditors check that new checkpoints extend previously accepted checkpoints
- clients verify receipts, log proofs, and key history against independently
  pinned keys

Witness timestamps hashes, not content. This protects content confidentiality
only if clients hash locally and do not leak content through filenames,
transport metadata, logs, or application-specific identifiers.

## Known Limitations

- The project has not had an external security audit.
- Witness is not Byzantine-fault-tolerant and does not implement consensus.
  The gateway can withhold receipts or stop publishing checkpoints. Check
  inclusion explicitly when a receipt must be logged.
- The "existed no later than" bound normally depends on at least one honest
  counted signer and its clock accuracy. Clock checks do not detect a
  consistently wrong shared time source.
- After a signing-key compromise, re-pin the new keys independently. Receipts
  from the compromised epoch require inclusion at the exact checkpoint in
  the signed key transition.
- Gateway compromise is mitigated by independent signers and client-side
  verification, but it is not eliminated. A 2-of-3 network can sign two
  histories if just one signer helps the gateway sign both. Clients can
  require extra signatures from independent witnesses they choose.
- Public gateways need an operator-controlled admission and abuse-control layer.
  Built-in IP/global limits are defense in depth and are not sufficient for
  internet-scale abuse.
- Receipt signing requires a bearer token; checkpoint signing requires the
  gateway's log signature. Restrict both signing endpoints to trusted
  gateways or private networks. Checkpoint reads can be public.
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

## Production Baseline

For an internet-exposed gateway:

- terminate TLS at a reverse proxy or load balancer
- configure `WITNESS_TRUSTED_PROXIES` with only the reverse-proxy CIDRs; do not
  trust forwarded headers based on a boolean switch
- keep the gateway bound to loopback or a container-internal interface when
  possible
- set high-entropy signing `auth_token` values in `network.json`
- set `WITNESS_JOB_SIGNING_WINDOW_SECS` above the 30-second worker lease and
  no higher than `time_policy.max_skew_secs`
- size `WITNESS_ATTESTATION_WORKERS` and `WITNESS_MAX_ACTIVE_JOBS` for the host
- set `WITNESS_ADMIN_API_KEY` before enabling `--admin-ui`
- set `WITNESS_METRICS_TOKEN` or block `/metrics`
- set `WITNESS_WS_AUTH_TOKEN` (without it `/ws/events` is disabled with a 503)
  and give it only to intended subscribers
- point signer `endpoint` values only at your own signers; the gateway sends
  bearer tokens to exactly those URLs and never follows redirects
- protect the gateway log seed in a separate, access-controlled file
- back up SQLite, deployment configuration, log key, signed key history, and each
  signer's checkpoint state; do not roll state back to old snapshots
- pin container images or release artifacts by version or digest

See also:

- [Threat Model](docs/threat-model.md)
- [Operator documentation](docs/operators/index.md)
- [Release Packaging](docs/release.md)
