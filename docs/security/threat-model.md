# Threat model

This is the current security model for Witness, not a formal security audit.
Witness is pre-1.0, unaudited, and not Byzantine-fault-tolerant; it does not
implement consensus. Its guarantees come from the configured required signer
count, the signing keys, client verification, and operational controls.

## Security goals

Witness aims to provide:

- evidence that a SHA-256 hash existed at or before a stated time, carried in a
  receipt co-signed by a configured set of independent signing servers;
- content privacy by accepting hashes instead of user content;
- public verification of attestations against a network configuration;
- secret-free distribution of public verification configuration;
- append-only log proofs for light clients and auditors; and
- bounded admission and deployment-level abuse control on public gateways.

## Non-goals

Witness does not currently provide:

- proof of content authorship or ownership;
- global ordering across independent Witness networks;
- consensus, finality, or Byzantine fault tolerance beyond the configured
  required signer count;
- content confidentiality if clients upload content elsewhere or include
  identifying metadata;
- anonymity against an operator that correlates IP addresses, timing,
  User-Agent strings, application identifiers, or reverse-proxy logs;
- protection from timestamp spam beyond configured admission controls;
- tamper-evident operator logs outside the signed tree-head/proof model; or
- third-party durability from anchor providers or peer networks (both removed
  in v0.9).

## Assets

Important assets include:

- signing server private keys;
- signing bearer tokens;
- gateway SQLite databases;
- gateway network configuration files;
- admin API keys, metrics tokens, and WebSocket tokens;
- release artifacts and container image provenance; and
- published SDK contents and dependency metadata.

## Actors

| Actor | Capability |
| --- | --- |
| Honest client | Submits a hash and verifies the returned attestation. |
| Spam client | Attempts to create many attestations cheaply. |
| Malicious gateway | Attempts to omit data, equivocate, or expose metadata. |
| Compromised signer | Signs invalid or misleading attestations. |
| Signer collusion | Controls enough signers to satisfy the required signer count. |
| Network attacker | Observes or modifies traffic when TLS/proxy policy is wrong. |
| Admin attacker | Obtains an admin key/session, database access, or deployment config. |

## Assumptions and trust decisions

- Clients verify returned attestations against the correct network
  configuration.
- `GET /v1/network` is a source for a secret-free `NetworkVerificationConfig`;
  `/v1/config` is informational and is not a trust anchor. Clients pin or
  independently review verification configs when stronger trust is required.
- Signing keys are generated with a secure RNG and stored on protected hosts.
- Signing bearer tokens are high entropy and are not reused across unrelated
  deployments.
- Production traffic uses HTTPS at the edge.
- Reverse proxies forward client IP headers only when their CIDRs are explicitly
  configured in `WITNESS_TRUSTED_PROXIES`.
- Public gateways require an operator-controlled admission boundary.
- Operators back up gateway databases and configuration before upgrades.
- Operators verify that signing servers are operationally independent; the
  protocol cannot detect a stacked deployment.

## Threats and mitigations

### Key and credential compromise

Loss of a signing private key or bearer token can let an attacker impersonate a
signer. Admin, metrics, and WebSocket credentials expose additional control or
metadata. Keep secrets out of source control and logs, restrict filesystem and
network access, use distinct high-entropy values, and review configuration
changes. Counting individual signatures reduces dependence on one signer but
does not protect against compromise of enough signers.

### Compromised signers and signer collusion

A compromised signer can sign invalid or misleading attestations. A colluding
set that controls enough configured signers can satisfy the required count and
produce evidence that clients may accept. That count is an operator-chosen trust
assumption, not agreement; use independent operators and client-side
verification where the distinction matters.

### Gateway omission, equivocation, and database compromise

A gateway may omit records, expose metadata, or present inconsistent views.
Gateway SQLite state is persistent operational data, not automatically a
tamper-evident log. Clients should verify attestations and proof bundles;
auditors should independently verify signed tree-head and consistency-proof
chains. Federation cross-anchors are no longer available as a second network's
view of a batch, so local verification and independent auditing carry the whole
burden.

### Admin compromise

An attacker with an admin key/session, database access, or deployment
configuration may alter operations, expose metadata, or access credentials.
Admin API authentication must be paired with reverse-proxy or network-policy
restriction, and database/configuration access must be limited to the service
and trusted operators.

### Spam, replay, and resource exhaustion

A spam client can submit hashes cheaply. The gateway's per-IP/global limits and
active-job capacity are defense in depth; public deployments need an additional
operator-controlled admission boundary.

### Network interception and proxy confusion

Without TLS, a network attacker can observe or modify traffic, including hashes
and bearer credentials. A misconfigured proxy can also make forwarded client IPs
spoofable. Terminate TLS at a trusted edge, keep internal paths trusted, and
configure only authoritative proxy CIDRs in `WITNESS_TRUSTED_PROXIES`.

### SSRF and malicious outbound destinations

The gateway makes outbound requests to configured signing servers. The hardened
client and resolver cover those paths; review signer URLs as an operational
control and treat the filter as defense in depth. The anchor-provider paths that
used unrestricted HTTP clients and preflight-only URL checks were removed with
anchoring in v0.9.

### Availability and durability failure

Signing servers may be unavailable, and a gateway or disk may fail. Use
signer-count-aware monitoring, persistent local SQLite storage, tested backups,
and deliberate forward-only upgrades. Availability failure below the required
signer count prevents new receipts; it does not invalidate already-verified
receipts, while a database backup does not prove historical honesty.

## Privacy model

Witness receives SHA-256 hashes. Hash privacy depends on the entropy and
guessability of the underlying content: a public document or small dictionary
value can be guessed by anyone who knows candidate content. Witness does not
hide source IP, timing/frequency, User-Agent, application identifiers, or
reverse-proxy/load-balancer logs. As of v0.9, `/ws/events` requires an auth token
by default and broadcasts confirmed attestations only.
See [Privacy properties](privacy-properties.md).

## SDK and release controls

The TypeScript SDK uses `lossless-json` for HTTP responses, request bodies,
WebSocket events, and WASM JSON inputs. Generated Rust `u64` values use
`number | bigint`; unsafe JavaScript numbers and invalid values are rejected.
The explicit `AttestationSignatures` decoder rejects partial and ambiguous
multi-signature shapes and rejects legacy BLS aggregate receipts. Hashes emitted
or echoed by the SDK are canonical lowercase hex, but representation is not
cryptographic verification. WebSocket authentication challenges without a token
stop reconnecting and raise `AuthRequiredError`.

The npm package is public, pre-1.0, and unaudited. Its release gate covers
build, tests, typecheck, generation-drift checks, and `npm pack --dry-run`;
publishing does not imply an audit or Byzantine-fault tolerance.

## Current high-priority gaps

- external cryptographic and protocol audit;
- signed release artifacts and image provenance;
- public API schemas and versioned test vectors;
- an operator-facing rule for choosing signer count and signer independence.
