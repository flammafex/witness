# Co-signatures and the required signer count

This page is the **canonical definition** of how many signatures a Witness
receipt carries and what "enough signatures" means. Other pages defer to it.

Terminology: the `network.json` key and older documentation call this a
*threshold signature*. Witness does not implement that primitive. What it
implements is an **m-of-N multi-signature**: N independent signers each produce
a complete Ed25519 signature, and a verifier counts distinct valid signatures
against the configured required signer count (the `threshold` value, m).

## Ed25519 multi-signature

The signed attestation contains one 64-byte signature record for each
participating signer, together with its signer ID. The verifier looks up each ID
in the secret-free network configuration, verifies the signature over
`Attestation::to_bytes()`, rejects duplicate IDs, and requires the configured
required signer count.

Signatures remain individually visible in the receipt. There is no aggregated
key, no distributed key generation, and no single signature that stands in for
the group.

## Implemented behavior

The gateway uses counted Ed25519 signatures for attestations and Signed Tree
Heads, and the same core verification rules are used by the gateway, CLI,
auditor, and SDKs. The signature representation must agree with
`signature_scheme`; a mismatch is rejected. Ambiguous or partial signature
shapes are rejected.

Legacy BLS configurations and BLS aggregate receipts are unsupported and
rejected rather than being interpreted as Ed25519 data.

## Assumptions

The public key set and signer IDs are authentic and stable for the verification
operation. The configured required signer count supplies the minimum number of
individually verified signatures. "m-of-N" is only as strong as the actual
independence of those N signers; three keys on one host are one signer with
extra steps.

## Non-goals

Witness does not describe a DKG, secret-sharing ceremony, or native single-key
threshold-signature protocol. Counted Ed25519 signatures retain the individual
signer records and do not remove the need to trust the public-key configuration
or the operator's signer-count policy. They also do not provide consensus: the
gateway collects signatures, it does not run agreement.

## TODO — maintainer review

Have a cryptography maintainer confirm this terminology is used consistently
across the API, the SDKs, and the operator documentation, and decide whether the
wire field name for the signer list should ever change (it currently keeps the
historical `witnesses` spelling as frozen configuration surface).
