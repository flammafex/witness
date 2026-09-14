# Error handling

The gateway and CLI distinguish transport errors, missing resources, invalid
verification, and optional proof-layer results.

## HTTP behavior

- `POST /v1/attestations` returns `200` for a terminal job, `202` for
  pending/retryable work, `429` when rate limited, and `503` when active-job
  capacity is exhausted. A terminal expiry is reported in the job snapshot as
  `status: "failed"` with `last_error: "signing_deadline_exceeded"`. The
  failed snapshot is canonical for its hash, so retrying the same submission
  returns it rather than creating a replacement tuple.
- `GET /v1/attestations/{hash}` returns `404` when no job exists.
- `GET /v1/bundle/{hash}` returns `404` when the attestation is absent or has
  no confirmed signed attestation.
- `GET /v1/proof/{hash}` returns `404` when the attestation is not confirmed or
  not yet batched.
- `GET /v1/anchors/{hash}` returns `404` for an unknown attestation, but `200`
  with `[]` when it is known and not batched.
- The latest STH and historical STH routes return `404` when the requested
  checkpoint does not exist. Consistency requires `first >= 1`,
  `second >= first`, and both published STH sizes.
- `POST /v1/verify` returns `200` even when its response has `valid: false`.
  Its opinion is not an authoritative local verification result.

Malformed hashes, malformed JSON, or wrong-length hex values are rejected by
the relevant route. Hashes in API examples use lowercase hex without `0x`;
the CLI's decoder also accepts uppercase input and canonicalizes output.

## CLI behavior

`verify` in text mode prints `INVALID` and exits non-zero when local threshold
verification fails. With `--output json`, it reports the same verification
failure as `"valid": false` and also exits non-zero. It accepts a direct
`SignedAttestation` or a confirmed job snapshot, but rejects malformed and
nonconfirmed snapshots. `verify-proof` exits
non-zero for invalid home configuration, an invalid home threshold signature,
malformed input, or missing required offline configuration. Invalid optional
batch or cross-anchor layers are returned in a successful result with lower
verification status instead of being treated as home-signature failures.

For `anchors`, the CLI intentionally maps a gateway 404 to an empty display.
Do not interpret `[]` from that command as proof that the hash is known or that
no anchor provider has a record. For `status`, an unknown hash remains an
error.

## Verification limits

`Basic`/`VALID` establishes only that the supplied configuration verifies the
required signed digest. `MerkleConsistent` adds an internally self-consistent
Merkle inclusion, not an authenticated batching or published-log commitment.
`Federated` adds verified peer cross-anchors meeting policy on top of that
structural inclusion. External-anchor objects are reported as present, not
independently verified. None of these outcomes proves
content authenticity, ownership, confidentiality, globally agreed time, or
continued provider availability.
