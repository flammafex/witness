# Receipt signature verification

For a standalone signed receipt, verify against a public-key file you keep and
the file you expect it to cover:

```bash
witness verify signed-attestation.json \
  --network-config pinned-network.json \
  --data document.pdf

# or with a known digest, JSON output
witness verify signed-attestation.json \
  --network-config pinned-network.json \
  --hash <sha256-hex> --output json
```

The file may be a standalone `SignedAttestation` or a saved
`AttestationJobResponse` whose status is `confirmed`. Pending, retryable, and
failed job snapshots are rejected. To extract a signed object for inspection:

```bash
jq '.signed_attestation' job.json > signed-attestation.json
```

## Where the public keys come from

`witness verify` requires exactly one of:

- `--network-config <file>`: the signer public keys and minimum signature count
  from a file you obtained through a channel other than the gateway (for
  example, `GET /v1/network` saved once and reviewed, or `network.json` with
  the `auth_token` values removed). Operator `network.json` files are accepted.
- `--trust-gateway`: fetch `/v1/network` from the gateway on this run. This
  checks the signatures locally but trusts the gateway to report the right keys;
  a compromised gateway could present its own keys. The output marks this as
  `trust: gateway`.

## Binding the receipt to your file

Without `--hash` or `--data`, a valid result only says that *some* hash was
signed; the command prints that hash. With them, a receipt for any other hash is
rejected as `INVALID`.

Failed verification is reported as `INVALID` in text or `{"valid": false}` in
JSON, and exits non-zero in both modes. For proof bundles and log inclusion, use
`verify-proof` (see [Verify a proof](verify-a-proof.md)).

## Signature shapes

An Ed25519 network uses:

```json
{"signatures":[{"witness_id":"w1","signature":"<hex>"}]}
```

The shape must match `signature_scheme` in the verification configuration.
Signatures, public keys, and hashes are lowercase hex on the documented wire
format. The verifier rejects ambiguous signature objects, duplicate signers,
unknown signers, malformed keys or signatures, network-ID mismatches, and
fewer than the configured minimum number of valid signatures. Legacy BLS
configurations and aggregate receipts are unsupported and rejected during
configuration or receipt decoding.

`VALID` means the supplied public keys verify the signed record, the minimum
signature count is met, and (if requested) the hash matches. It does not
authenticate where the key file came from, prove content ownership, or
establish exact UTC time: signers accept a gateway-proposed timestamp within
their clock tolerance (default ±300 s). The gateway's `POST /v1/verify` response
is non-authoritative; local verification against a reviewed key file is
preferred.
