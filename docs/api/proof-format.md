# Proof format

`GET /v1/bundle/{hash}` returns:

| Field | Type | Meaning |
| --- | --- | --- |
| `signed_attestation` | `SignedAttestation` | Required signed receipt. |
| `log_inclusion` | `LogInclusionProof` | Omitted if the receipt is not covered by a published checkpoint. |

`SignedAttestation` contains `attestation` (the record's `hash`, `timestamp`,
`network_id`, `sequence`, `key_epoch`) and a flat `signatures` list. Each
signature has `witness_id`, `signed_at` (Unix seconds), and `signature`
(64 bytes encoded as hex).

`LogInclusionProof` contains `leaf_index` (zero-based), `tree_size`,
`audit_path` (hex digests), and `checkpoint` (a
[C2SP signed note](../architecture/checkpoints.md)). Verification recomputes
`receipt_leaf` from the record and checks the path at that index and size.

Trust keys and history separately from the bundle. A receipt from an epoch
retired after compromise must prove inclusion at the exact root and tree
size in the authenticated key transition; the embedded checkpoint signatures
are not trusted for that check. This evidence alone does not meet a policy
that requires independent witness signatures.

See [Protocol v2](../architecture/protocol-v2.md) and
[Verify a proof](../verification/verify-a-proof.md).
