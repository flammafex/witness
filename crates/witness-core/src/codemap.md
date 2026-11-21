# crates/witness-core/src/

| Module | Responsibility |
| --- | --- |
| `lib.rs` | Public module declarations and crate-root exports. |
| `types.rs` | Receipt records, signatures, operational and pinned configs, time policy, and HTTP DTOs. `Attestation::to_bytes` defines the canonical receipt record; verification configs never contain endpoints or credentials. |
| `message.rs` | Domain-separated receipt, checkpoint, and key-transition messages; `receipt_leaf` is the pre-Merkle-hashing leaf input. |
| `signature_scheme.rs` | Ed25519 is the only supported scheme. |
| `crypto.rs` | Ed25519 signing, strict signature verification, weak-key rejection, and shared quorum counting. |
| `merkle.rs` | Positional RFC 9162 tree hash, inclusion, and consistency paths. |
| `log.rs` | Canonical tree heads, signed checkpoints, and authenticated inclusion and consistency verification. |
| `keys.rs` | Departing config digest, canonical transition bodies, key-history pin verification, and epoch retirement. |
| `proof.rs` | Offline bundle verification, including the transition-anchored compromise case. |
| `serde_hex.rs` | Wire hex adapters. |
| `error.rs` | Structured verification failures. |
| `bin/gen_vectors.rs`, `bin/gen_ts_types.rs` | Deterministic protocol vectors and combined SDK JSON schema. |

Security-sensitive surfaces include canonical encoding and domain separation,
Ed25519, key-history validation, and Merkle/log/proof verification.
