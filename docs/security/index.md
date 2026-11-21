# Security overview

Witness provides receipts signed by a majority of configured signers.
Verify them against a public-key file obtained independently of the
gateway. Independent keys, hosts, administrators, and time sources matter:
the protocol cannot tell whether one party or one wrong time source
controls every signer.

Signers keep their last checkpoint on disk and only sign extensions of
that history. This limits conflicting log views, but the gateway can
still omit receipts or stop publishing checkpoints. Require inclusion
for any receipt that must be logged. After a key compromise, obtain
and pin replacement keys independently; do not rely on the old keys
to identify the replacements.

Witness is pre-1.0, unaudited, and not Byzantine-fault-tolerant.
Hash-only submission is not anonymity or a guarantee of confidentiality.

- [Threat model](../threat-model.md)
- [Cryptographic assumptions](cryptographic-assumptions.md)
- [Non-goals](non-goals.md)
- [Privacy properties](privacy-properties.md)
- [Operational risks](operational-risks.md)
- [Audit status](audit-status.md)
