# Threshold-signature verification

For a standalone signed attestation, use:

```bash
witness --gateway http://localhost:8080 verify signed-attestation.json
witness --gateway http://localhost:8080 verify signed-attestation.json \
  --output json
```

The file may be a standalone `SignedAttestation` or a saved
`AttestationJobResponse` whose status is `confirmed`. Pending, retryable, and
failed job snapshots are rejected. To extract a signed object for inspection:

```bash
jq '.signed_attestation' job.json > signed-attestation.json
```

The command fetches `/v1/network` from the selected gateway and verifies
locally. It has no `--network-config` option; the fetched configuration is a
trust-on-first-use choice. Failed verification is reported as `INVALID` in
text or `{"valid": false}` in JSON, and exits non-zero in both modes. For an
explicitly pinned or fully offline proof workflow, use the separate
`verify-proof` command with `--bundle` and `--network-config`; its `--online`
mode is an explicit alternative that fetches trust configuration.

## Signature shapes

An Ed25519 network uses:

```json
{"signatures":[{"witness_id":"w1","signature":"<hex>"}]}
```

The shape must match `signature_scheme` in the verification configuration.
Signatures, public keys, and hashes are lowercase hex on the documented wire
format. The verifier rejects ambiguous signature objects, duplicate signers,
unknown witnesses, malformed keys or signatures, network-ID mismatches, and
fewer than the configured threshold of valid signatures. Legacy BLS
configurations and aggregate receipts are unsupported and rejected during
configuration or receipt decoding.

`VALID` means the configured public keys verify the signed attestation and the
threshold is met. It does not authenticate the configuration
source, prove content ownership, or establish a globally agreed timestamp. The gateway's
`POST /v1/verify` response is non-authoritative; local verification against a
reviewed configuration is preferred.
