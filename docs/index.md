# 🙌 Witness

Witness is a self-hosted, m-of-N co-signed timestamp receipt service.

A client submits a SHA-256 hash and receives a receipt countersigned by several
independently operated signing servers. The receipt is valid only when the
configured required signer count has signed the same tuple, and it can be
verified offline against a secret-free network configuration. No account is
required and the content behind the hash is never uploaded.

## Why co-signed receipts

A single timestamping service creates one place to trust, compromise, or lose.
Witness spreads that responsibility across signing servers you operate (or that
you choose to trust), and counts individual signatures rather than relying on a
single key. A result is accepted only when enough distinct signers have signed
the same attestation, so collusion or failure by fewer signers is visible in the
trust model.

Witness is designed for evidence that should remain verifiable without handing
the service the underlying material. It records a digest and signed metadata,
not a document, message, or file.

## How Witness works

1. A client hashes its material locally with SHA-256.
2. The gateway accepts the digest and creates a durable attestation job.
3. Signing servers independently sign the same attestation.
4. The gateway collects and verifies individual signatures until the configured
   required signer count is reached.
5. The client receives the co-signed receipt and can verify it locally.

The gateway can group attestations into Merkle batches and issues RFC 9162
signed tree heads over them. Operators can combine the gateway's bounded
admission controls with their own reverse-proxy or network-level abuse controls.

## What Witness proves

A valid receipt can show that the specified digest was accepted by the
configured network and signed by its required signer count, with the timestamp
and network metadata contained in the attestation. A valid Merkle proof can
additionally show inclusion in a recorded batch. Neither says anything about the
content behind the hash.

Verification is meaningful only against an authentic network configuration and
the policy used to interpret that network. Start with [verification](verification/index.md)
and [offline verification](verification/offline-verification.md).

## What Witness does not prove

Witness does not prove what produced a digest, who authored or owned the
underlying material, that the material was true, or that it was kept secret. It
does not provide Byzantine consensus, a universal ordering across networks, or
anonymity from service and network operators. Hashes can be guessed or
correlated when the possible content is known.

## Quick start

Use the [quick start](quick-start.md) to run the standard example network,
submit a digest, retrieve its receipt, and verify the result. For a real
deployment, read the [operator documentation](operators/index.md) first.

## Current status

Witness is pre-1.0 and has not received an external security audit. The project
is not advertised as Byzantine-fault-tolerant. Treat keys, network
configuration, signer counts, storage, and verification policy as operational
security boundaries.

v0.9 removes external anchoring and federation cross-anchoring and narrows the
product to self-hosted m-of-N receipts. If you consume a pinned older tag, read
the [v0.9 migration note](migration-0.9.md) before upgrading.

## Use cases

- Timestamping files, messages, and software releases without uploading them.
- Preserving a verifiable record for journalism and human-rights work.
- Recording research priorities or publication claims.
- Adding evidence to software distribution workflows under your own keys.

These uses still require independent judgment about the material and the
operators behind the network.

## Security notice

Read the [threat model](security/threat-model.md) before relying on a result.
Review the [verification guidance](verification/index.md) and the
[operator guidance](operators/index.md) when running or evaluating a network.
For context on alternatives and trade-offs, see the [comparison](comparison.md)
and the [prior-art comparison](prior-art/comparison.md).

Do not treat a timestamp alone as proof of authorship, authenticity, or truth.
