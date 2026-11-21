# Proof bundles

A proof bundle is the portable JSON object returned by the gateway's
`/v1/bundle/:hash` endpoint. It can contain four layers, two of which are
historical as of v0.9:

1. **Home co-signatures:** the counted Ed25519 multi-signature over the
   attestation — see
   [Co-signatures and the required signer count](threshold-signatures.md).
2. **Batch inclusion:** an RFC 9162 Merkle proof connecting the attestation hash
   to a home-network batch root.
3. **Cross-anchors (historical):** signed commitments to that same batch root by
   configured peer networks. Removed in v0.9 with federation; the fields remain
   in the bundle shape so older bundles still parse, but the gateway no longer
   produces them.
4. **External anchors (historical):** provider-specific records for the batch
   root. Removed in v0.9 with the anchor providers; older bundles still parse
   and report anchor records as present.

The core `verify_proof_bundle` function verifies the home signature and checks
the batch leaf/index/tree-size/root linkage. It returns `Basic` for the home
co-signature set or `MerkleConsistent` when the optional inclusion data is
structurally self-consistent. `MerkleConsistent` is not authenticated batching:
bundles contain no signed tree head or published-log commitment. Historical
bundles that still carry peer cross-anchors can report `Federated`, which
requires structurally valid inclusion plus distinct peer cross-anchors meeting
policy; no current gateway produces that evidence.

The CLI can load a bundle from disk or fetch it, load a local verification
configuration (or fetch one in online mode), and run the same offline core
verification.

## Implemented behavior

The verification result reports verified signature count, required count, batch
inclusion status, per-peer cross-anchor status, and the number of external
anchor proofs present.

External anchor proofs are deliberately reported as **present**, not verified
cryptographically by `verify_proof_bundle`. Their provider-specific `proof` and
optional `anchored_data` had to be checked against the provider independently;
with the providers removed in v0.9 there is nothing left to check.

An STH is not automatically part of a `ProofBundle`; STH and log consistency
verification use the separate log endpoints and proof types.

## Assumptions

Offline verification is only as strong as the home `NetworkVerificationConfig`
supplied to it (and, for historical bundles, the peer configurations). A
configuration fetched from an untrusted gateway should be pinned or
independently reviewed when the trust anchor matters.

## Non-goals

A bundle is not proof that external providers will remain available, that a
provider's record is immutable, or that the content behind a hash is genuine.
Presence of an anchor object is not equivalent to successful independent
provider verification.

## TODO — maintainer review

Define a versioned bundle verification profile for v0.9: confirm whether the
historical cross-anchor and external-anchor fields stay in the serialized shape
for compatibility or are dropped with the removed features, and whether
`VerificationLevel::Federated` is kept as a decode-only variant.
