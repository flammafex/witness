# 🙌 Witness

Witness is a self-hosted timestamp service. Submit a SHA-256 hash, not the
file. A receipt is valid only when a majority of the configured signing
servers have signed the record. You do not need an account.

## What a receipt shows

Each signer signs the receipt record and its own clock reading. If at
least one counted signer is honest and its clock is right, the hash existed
no later than the latest counted signer time. The gateway's timestamp is
a label, not that time bound. Verify the receipt against public keys
obtained independently of the gateway.

The gateway groups receipts into a Merkle log. Signers remember their
last checkpoint and only sign updates consistent with it. A proof bundle
can show that the exact receipt record was logged, but cannot show the log
contains every receipt.

## What it does not show

Witness does not prove authorship, ownership, truth, or the exact time a
file was created. Hashes do not hide predictable content or network
metadata. Separate signers can still share a wrong time source. Witness
is pre-1.0, unaudited, and not Byzantine-fault-tolerant.

## Start here

- [Quick start](quick-start.md): run a local network and verify a receipt.
- [Concepts](concepts/index.md): understand the threshold, keys, and log.
- [Verification](verification/index.md): check a receipt or proof bundle.
- [Operator documentation](operators/index.md): run and monitor a deployment.
- [Threat model](threat-model.md): decide what you can rely on.
- [Prior art](prior-art/comparison.md): compare other approaches.

Protocol v2 introduces signer times, stateful checkpoint signing, and signed
key changes. Older receipts, checkpoints, and databases are not compatible.
Read the [v0.10 migration guide](migration-0.10.md) before upgrading.
