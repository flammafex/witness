# Witness concepts

Witness is a self-hosted timestamp service. Clients send a SHA-256 hash, not
the file itself. The gateway saves one job per hash and returns a receipt
when enough signing servers have signed the record.

Each signature includes the signer's own clock reading. If at least one
counted signer is honest and its clock is right, the hash existed no later
than the latest counted signer time. This is not evidence of authorship or
the exact time the file was created.

## Learn the pieces

- [Timestamping](timestamping.md) — receipt fields and what each time means.
- [Signing servers](witnesses.md) — separate keys, clocks, and checkpoint state.
- [Threshold](quorum.md) — why the minimum signature count must be a majority.
- [Receipt signatures](threshold-signatures.md) — what each signature covers.
- [Merkle batches](merkle-batches.md) — how receipts enter the log.
- [Proof bundles](proof-bundles.md) — a receipt with optional proof of inclusion.
- [Light clients](light-clients.md) — verifying without downloading the log.
- [Privacy model](privacy-model.md) — what hashing does and does not hide.

For exact signing messages and validation rules, see
[Protocol v2](../architecture/protocol-v2.md).
