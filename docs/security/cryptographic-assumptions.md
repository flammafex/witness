# Cryptographic assumptions

Witness relies on SHA-256 for content digests and RFC 9162 Merkle trees.
The log commits to each full receipt record using `receipt_leaf`, not just
to the submitted digest.

Receipts and checkpoints require a majority of distinct valid Ed25519
signatures. Each signature includes the signer's clock reading. Receipt,
checkpoint, and key-change signing messages use different prefixes to
prevent a signature being reused for another purpose.

Verification depends on a trusted public-key pin, independent signer keys,
and at least one honest counted signer with an accurate clock for the
ordinary existence bound. Signed key history must match the pin. After
a key compromise, re-pin independently; the compromised keys can also
sign key changes.

Signers must keep checkpoint state for the protection against conflicting
histories. An inclusion proof covers one record; a consistency proof links
two checkpoints. Neither proves that the gateway logged every receipt.

See [Protocol v2](../architecture/protocol-v2.md) for exact messages.
