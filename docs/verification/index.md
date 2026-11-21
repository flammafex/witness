# Verification

Verify locally using a public-key file you obtained independently of the
gateway. Check that the receipt covers the file or digest you expect. If
you also need evidence that the receipt was logged, require and verify
inclusion in an authenticated checkpoint.

A receipt's time bound depends on at least one counted signer being honest
and its clock being accurate. It does not establish who created a file,
that the submitter held the file, or that all receipts were logged.

- [Receipt signature verification](threshold-signature-verification.md)
- [Verify a proof bundle](verify-a-proof.md)
- [Offline verification](offline-verification.md)
- [Merkle proofs](merkle-proofs.md)
- [Failure cases and limits](failure-cases.md)

See [Protocol v2](../architecture/protocol-v2.md) for the verification rules
and [Key management](../operators/key-management.md) for key changes.
