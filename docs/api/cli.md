# CLI/API usage

The `witness` CLI is a gateway client. Put the global gateway option before
the subcommand, or set `WITNESS_GATEWAY`:

```bash
witness --gateway https://gateway.example attest --hash <64-hex-sha256>
```

The default gateway is `http://localhost:8080`.

## Actual commands

```bash
witness attest --file document.pdf
witness attest --hash <64-hex-sha256> --output json --save job.json
witness status <64-hex-sha256> --output json
witness verify signed-attestation.json --network-config pinned.json --data document.pdf
witness verify confirmed-job.json --trust-gateway --hash <64-hex-sha256>
witness config
witness anchors <64-hex-sha256> --output json
witness log sth --verify --network-config pinned.json
witness log consistency --first 10 --second 20 --verify --network-config pinned.json
witness verify-proof --hash <64-hex-sha256> --network-config pinned.json --require-log-inclusion
witness verify-proof --hash <64-hex-sha256> --online
```

`attest --file` hashes locally. `attest --hash` requires a 64-character hex
SHA-256 value. Submission returns a job snapshot and does not itself poll to
confirmation; use `status`. `verify` accepts either a standalone
`SignedAttestation` or a saved `AttestationJobResponse` whose status is
`confirmed`; malformed, pending, retryable, and failed snapshots are rejected.
Verification failures are rendered as `INVALID` (or JSON with `"valid": false`)
and exit non-zero in both output modes.

## Local and remote verification

`verify` requires `--network-config <file>` (pinned public keys) or
`--trust-gateway` (fetch `/v1/network` on this run, trusting the gateway's key
list). `--hash` or `--data` makes it reject a receipt for any other hash. The
same pin-or-trust rule applies to `log sth --verify` and
`log consistency --verify`.

`verify-proof` supports a saved bundle and `--network-config` for offline
verification, or explicit `--online` to fetch the home and missing peer
configs. With `--hash`, it checks that the fetched bundle contains the
requested hash. It exits non-zero if any proof layer present in the bundle
fails. `--require-log-inclusion` also fetches an inclusion proof under the
latest signed checkpoint, verifies the checkpoint signatures, and fails if the
hash is not yet logged. `--peer-config` is repeatable.

`status` and `attest` show the signature count the gateway reports; they do not
verify signatures.

`config` calls `/v1/config`, which has no witness public keys and is not a
verification trust anchor. `anchors` maps a gateway 404 to an empty display,
so its empty output can represent an unknown, unbatched, or not-yet-externally-
anchored attestation.

All commands use the HTTP routes described in [HTTP API](http-api.md); the CLI
does not contact witness signing nodes directly.
