# Witness concepts

Witness is a self-hosted m-of-N co-signed timestamp receipt service. A client
submits a 32-byte SHA-256 hash, not the content. A configured set of signing
servers signs the same attestation, and the gateway accepts it only after the
configured required signer count of distinct, individually verified signatures
is reached.

These pages describe the behavior represented in the Rust workspace. They are
concepts, not a protocol specification or a security audit. The canonical
definition of the signature model lives in
[Co-signatures and the required signer count](threshold-signatures.md); other
pages that mention multi-signatures defer to it.

## In one request

1. The client sends a hash to `POST /v1/attestations`.
2. The gateway reserves a durable job containing the hash, a wall-clock Unix
   timestamp, the network ID, and a monotonic sequence number.
3. The gateway asks the configured signing servers to sign the same attestation.
4. It verifies each response individually and persists a confirmed receipt only
   when the required signer count is met.
5. A later batch can commit attestation hashes to an RFC 9162 Merkle tree and a
   signed tree head.

The gateway is asynchronous: a new job normally returns `202 Accepted`, and a
client polls until the job is confirmed. A duplicate confirmed hash returns the
existing job rather than creating another attestation.

## Concepts

- [Timestamping](timestamping.md) — the co-signed attestation and job lifecycle.
- [Signing servers](witnesses.md) — node roles, keys, and signing requests.
- [Required signer count](quorum.md) — configurable m-of-N acceptance and its limits.
- [Co-signatures](threshold-signatures.md) — counted Ed25519 signatures (canonical definition).
- [Merkle batches](merkle-batches.md) — batch roots and the RFC 9162 log.
- [Proof bundles](proof-bundles.md) — layered, offline-verifiable evidence.
- [External anchoring](external-anchoring.md) — historical; removed in v0.9.
- [Federation](federation.md) — historical; removed in v0.9.
- [Light clients](light-clients.md) — verification without a full history.
- [Privacy model](privacy-model.md) — what hashing does and does not hide.

## Current boundary

**Implemented:** counted Ed25519 multi-signatures, configurable required signer
count, hash-only submission, batch Merkle proofs, RFC 9162 Signed Tree Heads and
consistency verification.

**Removed in v0.9:** external anchor providers (Internet Archive, Trillian, DNS
TXT, Ethereum) and federation cross-anchoring between independent networks.

**Assumptions:** Operators publish and clients use the correct secret-free
`NetworkVerificationConfig`; signer keys and operational tokens are protected;
production traffic uses HTTPS; and independent signing servers are actually
independent enough for the selected signer count to be meaningful.

**Non-goals:** Witness does not implement consensus, global ordering across
independent networks, authorship or ownership proofs, or anonymity against
network and service operators.

**TODO — maintainer review:** Confirm which claims in these conceptual pages
should become versioned protocol requirements, especially timestamp semantics,
signer-count policy, and operational guarantees.
