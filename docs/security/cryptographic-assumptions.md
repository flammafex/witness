# Cryptographic assumptions

This page describes assumptions that a verifier or operator must make; it is
not an audit of the implementation. Witness is pre-1.0 and unaudited.

## Inputs and signatures

Witness timestamps a client-supplied SHA-256 hash. A client must calculate or
otherwise obtain the intended hash and verify the returned signed attestation
against the correct network verification configuration. A signature proves
that a configured signing key signed the canonical attestation data; it does
not prove authorship, ownership, or the contents that produced the hash. The
configured Ed25519 key membership and signer/key bindings must come from a
trusted registration process.

The network uses an m-of-N Ed25519 multi-signature: counted individual
signatures, not a single aggregate key. A result is accepted at the configured
required signer count after the verifier checks each individual signature. See
[Co-signatures and the required signer count](../concepts/threshold-signatures.md)
for the canonical definition. Legacy BLS configurations and aggregate receipts
are unsupported and rejected.

## Trust assumptions

- Key generation uses a secure random source.
- Private keys remain protected on signing hosts.
- Public keys and the network ID/signer count in the verifier's configuration
  are correct and independently reviewed when needed.
- Clients verify signatures, signer identities, the required signer count, and
  any requested proof bundle rather than trusting a gateway status alone.
- Signing and gateway clocks are sufficiently synchronized for the configured
  timestamp/skew policy.
- The cryptographic libraries, canonical serialization, Merkle/log proof code,
  and release artifacts are correct. This project has not had an external
  cryptographic or protocol audit.

## Logs and removed layers

Merkle inclusion and RFC 9162 consistency proofs provide evidence within the
signed-tree-head model. They do not make operator logs universally tamper-proof
or establish global ordering across networks.

Federation cross-anchoring and external anchor providers were removed in v0.9,
so no third-party commitment layer is part of the current trust story. A
historical bundle that still carries cross-anchor or anchor records should be
treated as describing a feature that no longer runs.

No cryptographic assumption removes the need for TLS at the edge, bearer
authentication between services, secure handling of key material, or review of
outbound destinations. The hardened SSRF-filtered client covers outbound calls
to configured signing servers and must stay enabled.
