# crates/witness-core/

## Responsibility

The shared trust root of the Witness workspace. Owns all domain types (`Attestation`, `SignedAttestation`, operational `NetworkConfig`, secret-free `NetworkVerificationConfig`, and request/response wire types), Ed25519 multi-signatures, the RFC 9162 batch Merkle tree with inclusion/consistency proof verification, Signed Tree Head (STH) log verification for auditors, wire-frozen federation/cross-anchor and external-anchor types retained for compatibility (their production flows were removed in v0.9), the hex serde adapters, and the canonical attestation byte serialization used as the signing message. It is a pure library: no private key custody, no HTTP, no process logic, no outbound network calls. Every security-relevant primitive the other crates depend on lives here, making this the highest-stakes crate in the repo.

## Design

- **Strict crate boundary**: signing *logic* is only exercised by `witness-node` and `witness-gateway`; core provides Ed25519 sign/verify primitives and complete verification of a `SignedAttestation` against a secret-free `NetworkVerificationConfig`.
- **Single signature scheme**, selected per-network via `SignatureScheme` (serde lowercase; `Ed25519` default and only accepted value). Each attestation carries one `WitnessSignature` per witness in a strict multisig container.
- **Canonical signing message**: `Attestation::to_bytes()` = `hash (32) || timestamp (8 LE) || network_id_len (4 LE) || network_id || sequence (8 LE)`. The length prefix prevents byte-collisions between networks with confusable names. All Ed25519 signing/verification operates on this exact byte string. **Security-sensitive (attestation serialization format).**
- **RFC 9162 (§2.1) Merkle tree**: domain-separated leaves `H(0x00 ‖ leaf)`, positional internal nodes `H(0x01 ‖ left ‖ right)` (no sorting), and largest-power-of-2 splits for unbalanced trees — the shape that makes consistency proofs possible. Verifiers are position-aware and reject index/size mismatches.
- **STH log layer reuses the attestation machinery**: a `TreeHead`'s domain-separated digest (`STH_DOMAIN` + length-prefixed fields) is wrapped in a synthetic `Attestation`, co-signed by the configured signing servers through the normal `/v1/sign` flow, and verified via `verify_signed_attestation`.
- **Wire format**: JSON with custom serde hex adapters — raw bytes in memory, lowercase hex strings on the wire (`array32`/`vec`); Merkle/consistency proofs use their own in-crate hex adapters.
- **Constant-time hygiene**: `constant_time_eq` uses `subtle::ConstantTimeEq` for auth-token/password comparisons.
- **Errors**: `thiserror` `WitnessError` + crate `Result<T>`; every verification path returns structured errors for rejected cases.
- **Test discipline**: every security-sensitive module carries inline accepted/rejected test vectors (wrong key, tampered root, duplicate signer, wrong index, tampered consistency path).

## Flow

- **Inbound (timestamping)**: client submits a SHA-256 hash (hex) → `TimestampRequest` → gateway builds an `Attestation` (hash, wall-clock timestamp, `network_id`, monotonic `sequence`) → witnesses return individual signatures (`SignResponse`) → `SignedAttestation` carries `AttestationSignatures` → `verify_signed_attestation` enforces the required signer count, unique signers, key decoding, and signature-type/scheme agreement.
- **Batching and compatibility layers**: attestation hashes become leaves in an RFC 9162 tree → `merkle_root` → `AttestationBatch`. The cross-anchor (`CrossAnchor`) and external-anchor (`ExternalAnchorProof`) types remain constructible and verifiable for wire compatibility, but no gateway flow produces new cross-anchors or anchor proofs in v0.9. `ProofBundle` layers whatever evidence exists (co-signatures, structural Merkle inclusion, and any historical cross-anchors/external anchors) for offline verification via `verify_proof_bundle` → `ProofBundleVerification` with a `VerificationLevel` (`None`/`Basic`/`MerkleConsistent`/`Federated`). `MerkleConsistent` is unauthenticated structural evidence only: bundles intentionally carry no STH or published/log commitment.
- **Audit flow**: `TreeHead` → `SignedTreeHead` → chains of `LogConsistencyProof`s verified by `verify_signed_tree_head` + `verify_log_consistency` prove the operator never rewrote history; `verify_inclusion_against_sth` proves a leaf sat at a given position in a committed tree.

## Integration

- **witness-node** (signing service): `sign_attestation`, `generate_keypair`, `encode/decode_public_key`, `constant_time_eq` (signing-token check), `SignRequest`/`SignResponse`, `SignatureScheme`.
- **witness-gateway** (main binary): `verify_signed_attestation`, per-witness key decode + `verify_signature`, batch types, legacy `CrossAnchor`/`ExternalAnchorProof` read models for `/v1/anchors` and proof bundles, `AttestationJobResponse`/`AttestationJobStatus`, and `constant_time_eq` for admin/metrics/WebSocket auth.
- **witness-cli** (HTTP client): offline `verify_proof_bundle` with `ProofVerificationConfig`, `NetworkVerificationConfig` parsing, `ProofBundle` display, read-only historical anchor-record display, and attestation-job request/response types.
- **witness-auditor** (RFC 9162 walker): `verify_signed_tree_head`, `verify_log_consistency`, `SignedTreeHead`, `TreeHead`, `LogConsistencyProof`, `NetworkVerificationConfig`.
- The dependency graph is one-way (core ← node/gateway/cli/auditor); consumers import only the public re-exports in `lib.rs`.

**Security-sensitive within this crate** (flag before modifying): `crypto.rs` (Ed25519 sign/verify), `signature_scheme.rs` (strict signature serialization), `types.rs::Attestation::to_bytes` (signing-message format), `merkle.rs` + `log.rs` (proof/STH verification), `serde_hex.rs` (wire format).
