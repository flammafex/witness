# Receipt signatures

A receipt carries a flat list of ordinary Ed25519 signatures. It does not
combine them into one signature. Each entry identifies the signer
(`witness_id`), its clock reading (`signed_at`), and its signature.

Each signature binds the hash, gateway timestamp, network ID, sequence,
key epoch, and that signer's clock reading. Receipt, checkpoint, and key
transition signatures use different message prefixes so a signature for
one purpose cannot be used for another.

The verifier checks the network and epoch against trusted keys. It rejects
unknown and duplicate signer IDs, and counts only valid signatures whose
clock readings are within `time_policy.max_skew_secs` of the gateway
timestamp. It needs at least the network's majority threshold.

If at least one counted signer is honest, the latest counted `signed_at` is
the "existed no later than" bound, subject to that signer's clock accuracy.
The gateway's timestamp is a label, not that bound. See
[Timestamping](timestamping.md) and
[Receipt signature verification](../verification/threshold-signature-verification.md).
