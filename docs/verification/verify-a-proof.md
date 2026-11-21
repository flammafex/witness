# Verify a proof

A complete proof is a `ProofBundle`. It may contain the home threshold
signature, home batch inclusion, peer cross-anchors, and external-anchor
records. The CLI runs the same `witness-core::verify_proof_bundle` checks used
for local bundle verification.

## Fetch and verify

```bash
witness --gateway http://localhost:8080 verify-proof \
  --hash a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e \
  --online
```

`--online` fetches the home network's secret-free verification configuration
and fetches missing peer configurations referenced by the home federation
policy. This is an explicit online trust choice: the fetched home configuration
comes from the selected gateway and peer configurations come from their
gateways. Use `--output json` for the machine-readable result. For an
independent trust anchor, use the saved-bundle form with local configuration
files instead.

## Verify a saved bundle

```bash
witness verify-proof --bundle proof-bundle.json \
  --network-config network-verification.json \
  --peer-config peer-a.json \
  --peer-config peer-b.json
```

`--bundle` and `--hash` are mutually exclusive. The home configuration is
required for an offline run. Peer files are required for cross-anchor checks
that are to be performed locally; a missing peer is reported as unverified,
not assumed valid. When `--hash` is used, the CLI also compares the embedded
attestation hash in the fetched bundle with the requested hash before verifying
the bundle.

## Interpret the result

The command fails (`INVALID: <reason>`, or `"valid": false` with an `error`
field, and a non-zero exit) if the receipt signatures fail **or if any other
layer present in the bundle fails** — an invalid batch path or cross-anchor is
no longer reported as `VALID` with a warning.

A successful text result begins with `VALID` and reports the hash, network,
`Signatures: X valid of Y, Z required`, the batch path status, peer results,
and the number of historical external-anchor records (counted, not verified).
JSON reports `valid`, `verified_signatures`, `required_signatures`,
`batch_inclusion_verified`, `cross_anchors_verified`,
`external_anchors_present`, `log_inclusion_verified`, `tree_size`, and the
legacy `level` field.

"Batch path matches bundle root" means the Merkle path in the bundle leads to
the root that the bundle itself supplies. It is **not** proof that the hash was
published in the signed log.

## Require publication in the signed log

```bash
witness verify-proof --hash <hash> \
  --network-config pinned-network.json --require-log-inclusion
```

With `--require-log-inclusion`, the CLI fetches the gateway's latest signed
checkpoint, fetches an inclusion proof for the hash at that tree size, checks
that the proof refers to the same checkpoint, verifies the checkpoint's
signatures against your pinned keys, and checks the path. If the hash is not
yet in a checkpoint (the gateway batches every `WITNESS_BATCH_PERIOD_SECS`,
default 60), the command fails. This shows the hash is in the history the
gateway showed you; it does not show that other observers see the same history.
Use `witness-auditor` to watch the checkpoint chain over time.

This is evidence about signed digests and commitments. It does not prove the
source content, its ownership, a globally agreed time, or future availability.
