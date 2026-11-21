# Privacy model

## Implemented behavior

Witness accepts a SHA-256 hash rather than the content being timestamped. The
gateway forwards and persists the attestation fields and signatures; signing
servers sign those fields. The normal API therefore does not require the
document, file bytes, or a user account. Public verification configurations omit
signer endpoints and bearer tokens.

Admission controls are deployment policy, not a privacy guarantee. The gateway
applies bounded per-IP/global limits, while operators may add reverse-proxy or
network controls. None of these controls hide transport metadata.

As of v0.9, `/ws/events` requires an auth token by default and broadcasts only
confirmed attestations. Previously the gateway broadcast each newly reserved
digest and timestamp before confirmation, unauthenticated, which let anyone
able to reach the route observe submission activity. Read receipts as
content-private, not anonymous: the gateway still sees who asked and when.

## Assumptions

Hash privacy depends on the entropy of the underlying content. A public file,
short phrase, or small dictionary value can be guessed and hashed by an
observer. Clients are also responsible for not sending content or identifying
metadata through another channel and for using HTTPS at the edge.

## What operators can still observe

Witness does not hide:

- source IP address and connection information;
- request timing, frequency, and hash reuse patterns;
- User-Agent, client version, and application identifiers;
- reverse-proxy, load-balancer, gateway, and operational logs; or
- the fact that a particular hash was submitted or later published in a batch.

An operator or infrastructure provider may correlate these signals.

## Non-goals

"Content-private" is not content confidentiality, metadata anonymity,
unlinkability against an operator, or protection from a compromised deployment.
Witness does not provide accounts, identity proof, authorship proof, or a
guarantee that a hash cannot be guessed.

## TODO — maintainer review

Add a concrete data-retention and log-redaction policy, and review whether
batch publication, duplicate handling, and metrics behavior create additional
observable metadata that should be documented here.
