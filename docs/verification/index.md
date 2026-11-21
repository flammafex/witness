# Verification

Witness clients submit a SHA-256 digest, not the source file. A confirmed
attestation is a statement co-signed by the configured signer set, containing
that digest, a Unix timestamp, the network ID, and a sequence number.

Verification is local where possible. The CLI uses `witness-core` to check
signatures and proof structure; a gateway's verification response is only an
opinion. A verification result does not establish who controls the content,
that the content is confidential, or that the timestamp is globally agreed.

## Start here

- [Verify a proof](verify-a-proof.md) — fetch and inspect a complete proof.
- [Offline verification](offline-verification.md) — verify without gateway
  access.
- [Merkle proofs](merkle-proofs.md) — batch and transparency-log inclusion.
- [Receipt signature verification](threshold-signature-verification.md) —
  check the signers' Ed25519 signatures against pinned keys and your file's hash.
- [Anchored-batch verification](anchored-batch-verification.md) — historical
  cross-anchor and external-anchor layers, removed in v0.9.
- [Failure cases](failure-cases.md) — rejected inputs and non-verdicts.

The HTTP surface is described separately in the [API reference](../api/index.md).

## Trust configuration

`GET /v1/network` returns a secret-free `NetworkVerificationConfig` containing
the network ID, signer IDs and public keys, required signer count, and
signature scheme. It is the input expected by local verification.

`GET /v1/config` is informational only: it reports the ID, threshold, scheme,
and signer count, but no signer public keys. It is not sufficient as a trust
anchor. Fetching `/v1/network` at verification time means trusting the
gateway's current key list on every run (the CLI requires `--trust-gateway`
for this). Save and review it once, then pass the saved file with
`--network-config`.

This general online convenience does not apply to the independent auditor:
`witness-auditor check` and `watch` require an independently supplied pinned
configuration and never use the audited gateway's `/v1/network` response.
