# Light clients

A client can verify a receipt without downloading the log. It needs the
receipt and a trusted public-key file. If the evidence uses keys from
another epoch, it also needs a signed key history that matches that file.
Always compare the receipt's hash to the file or digest you intend to check.

To check that the receipt was logged, fetch `GET /v1/bundle/{hash}` or request
an inclusion proof at a published tree size using `GET /v1/log/proof`. The
verifier computes the leaf from the full receipt record, checks the Merkle
path, and authenticates the checkpoint.

Clients that track the log can keep the last verified checkpoint and check
that the next one extends it. An independent auditor does this continuously.
Neither a single proof nor an auditor can prove that the gateway included
every receipt. If you need inclusion for your receipt, require it
explicitly.

See [Merkle proofs](../verification/merkle-proofs.md) and
[Offline verification](../verification/offline-verification.md).
