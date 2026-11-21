# Failure cases and limits

Verification has deliberately different outcomes for the required home layer
and optional durability layers.

## CLI failures

- `attest` and `status` reject malformed or non-32-byte hashes. Network HTTP
  errors and JSON decoding errors are returned as command errors.
- `status` fails for an unknown job. It does not treat an unknown hash as a
  successful empty response.
- `verify` in text mode prints `INVALID` and exits non-zero when local threshold
  verification fails. With `--output json`, it reports the same failure as
  `"valid": false` and still exits non-zero. `verify` accepts direct signed
  attestations and confirmed job snapshots; malformed or nonconfirmed snapshots
  are rejected.
- `verify-proof` prints an invalid result and exits non-zero for an invalid
  home configuration or home threshold signature. Bundle parsing and required
  input failures also terminate the command.
- `log --verify` returns an error when an STH, its signatures, or a consistency
  path fails. The gateway must have the requested published STH sizes.

## Optional-layer results

An invalid or absent batch inclusion proof does not make a valid home
threshold signature invalid; a valid inclusion can only produce the
`MerkleConsistent` level because it is structural self-consistency, not an
authenticated batching or published-log claim. Missing or invalid peer configs
make the corresponding cross-anchor unverified and can prevent `Federated`.
`Federated` requires the valid structural inclusion plus the configured number
of distinct, valid peer cross-anchors. External anchors do not affect
cryptographic verification in `verify_proof_bundle`; the result only reports
how many records are present.

The text `VALID` from `verify-proof` therefore means the required home layer
passed. Read `Batch`, `Cross-anchors`, `External anchors`, and `Level` before
claiming authenticated batching or a federated result.

## Non-verdicts

A relative timestamp such as `minutes ago` is local display formatting, not a
protocol check. A gateway-provided `/v1/config` is informational and lacks
public keys. A `/v1/network` config fetched at verification time
(`--trust-gateway`, `--online`) trusts the gateway's key list unless
independently reviewed or pinned. External-anchor presence is not
provider validation. Legacy BLS configurations and aggregate receipts are
unsupported and rejected. No Witness result proves content authenticity, ownership,
confidentiality, or globally agreed time.
