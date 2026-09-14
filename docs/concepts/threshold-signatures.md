# Threshold signatures

Witness uses one per-network signature representation.

## Ed25519 multi-signature

Ed25519 is the default. The signed attestation contains one 64-byte signature
record for each participating witness, together with its witness ID. The
verifier looks up each ID in the secret-free network configuration, verifies the
signature over `Attestation::to_bytes()`, rejects duplicate IDs, and requires
the configured threshold.

This is a multi-signature representation: signatures remain individually
visible. It is not a single cryptographic threshold signature.

## Implemented behavior

The gateway uses Ed25519 multisignatures for attestations and Signed Tree Heads,
and the same core verification rules are used by the gateway, CLI, and auditor.
The signature representation must agree with `signature_scheme`; a mismatch is
rejected. Ambiguous or partial signature shapes are rejected.

Legacy BLS configurations and BLS aggregate receipts are unsupported and
rejected rather than being interpreted as Ed25519 data.

## Assumptions

The public key set and signer IDs are authentic and stable for the verification
operation. The threshold policy supplies the minimum number of individually
verified signatures.

## Non-goals

Witness does not currently describe a DKG, secret-sharing ceremony, or native
single-key threshold-signature protocol. Ed25519 multisignatures retain the
individual signer records and do not remove the need to trust the public-key
configuration or operator threshold policy.

## TODO — maintainer review

Have a cryptography maintainer review the threshold-signature terminology and
security assumptions before this page is treated as a protocol guarantee.
