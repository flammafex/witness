# crates/witness-core/src/

## Responsibility

The source directory implementing `witness-core`: every domain type, cryptographic primitive, and verification path the other crates compile against. Modules are ordered to mirror the layered trust chain — from the signed payload (`types`) and strict multisig container (`signature_scheme`) down to the Ed25519 primitives (`crypto`), then the batch layer (`merkle`, `log`) and the wire-frozen compatibility modules (`federation`, `external_anchors`), the wire adapters (`serde_hex`), and the error surface (`error`).

## Design

- **Module layering**: `types` (domain + wire) → `signature_scheme` (strict Ed25519 multisig container) → `crypto` (sign/verify primitives) → `merkle` (RFC 9162 batch tree) → `log` (STH/audit chains) → `federation` (wire-frozen batch/`ProofBundle` types and verifier) → `external_anchors` (wire-frozen provider/proof shapes) → `serde_hex` (wire hex) → `error` (`WitnessError`).
- **Public surface is funneled through `lib.rs` re-exports**; no module depends on another beyond the public API, keeping the module graph acyclic.
- **One signing-message format everywhere**: all crypto and verification paths sign/verify `Attestation::to_bytes()`, and the STH layer funnels its digest into that same path via `TreeHead::to_attestation()`.
- **Proof structures carry their own context** (`tree_size`, `leaf_index`, `root`) so verifiers are position-aware and cannot be tricked by truncated paths.
- **Security hygiene**: `subtle` ct_eq for token comparison, serde `skip_serializing` on bearer tokens (`WitnessInfo::auth_token`, federation tokens), inline accepted/rejected test vectors in every security-sensitive module.

## Flow

- **Entry**: hashes arrive as `TimestampRequest`/`CreateAttestationRequest`; the gateway constructs an `Attestation` (`types.rs`) and dispatches signing to witnesses. `SignRequest`/`SignResponse` are the core-side wire contract.
- **Signing**: node calls `crypto::sign_attestation` (Ed25519); signatures are collected into `AttestationSignatures` (`signature_scheme.rs`).
- **Verification**: `crypto::verify_signed_attestation` checks each Ed25519 signature with duplicate-signer rejection and enforces the configured required signer count.
- **Batching/auditing**: attestation hashes seed `merkle.rs` trees; roots become `AttestationBatch`es and STH `TreeHead`s (`log.rs`). The `federation.rs` cross-anchor and `external_anchors.rs` provider types remain available so legacy proof bundles can be re-verified offline, but no production flow creates new cross-anchors or anchor proofs in v0.9.
- **Exit**: proofs/attestations serialize to JSON via `serde_hex` adapters and leave the crate as `VerifyResponse`/`ProofBundleVerification`/`SignedTreeHead` payloads.

## Integration

- `types.rs` feeds every consumer's wire contract (node, gateway, cli, client); `crypto.rs` powers node signing and gateway/cli/SDK verification; `log.rs` powers the auditor's STH-chain walk and the gateway's STH endpoint; `federation.rs` provides compatibility types plus cli/SDK offline `verify_proof_bundle`; `external_anchors.rs` provides compatibility proof shapes for historical anchor reads and display; `error.rs` types are mapped to HTTP by the gateway's `AppError`.
- Nothing below this directory is consumed externally; the crate root (`lib.rs`) is the only boundary consumers see.

## Modules

### lib.rs
- **Responsibility:** module declarations + the entire public API re-exported at the crate root.
- **Key items:** re-exports for `types`, `crypto`, `error`, `merkle`, `log`, `federation`, `signature_scheme`, `external_anchors`.
- **Consumed by:** all four consumers import from `witness_core::` root only.

### types.rs
- **Responsibility:** the domain model — the signed payload, its signature envelope, network config, and request/response wire types. **Security-sensitive: `Attestation::to_bytes()` is the canonical signing message** (`hash ‖ ts ‖ len(network_id) ‖ network_id ‖ sequence`).
- **Key types/functions:** `Attestation` (`new`, `to_bytes`, `Display`), `WitnessSignature`, `SignedAttestation` (`new`, `add_signature`, `signature_count`), `WitnessInfo` (`auth_token` `skip_serializing`), `NetworkConfig::validate` (operational config) and `NetworkVerificationConfig::validate` (secret-free trust anchor) + `find_witness`, `TimestampRequest`/`TimestampResponse`, `CreateAttestationRequest`, `AttestationJobStatus` (`Pending`/`Retryable`/`Confirmed`/`Failed`), `AttestationJobResponse`, `MerkleProofResponse` (required `tree_size`), `VerifyRequest`/`VerifyResponse`, `SignRequest`/`SignResponse`.
- **Consumed by:** node (SignRequest/SignResponse), gateway (job + SignRequest), cli (job + SignResponse), and every module in this crate.

### crypto.rs
- **Responsibility:** Ed25519 sign/verify primitives and complete signed-attestation verification against a secret-free `NetworkVerificationConfig`. **Security-sensitive (signing + verification).**
- **Key functions:** `generate_keypair`, `sign_attestation`, `verify_signature`, `verify_signed_attestation` (rejects duplicate signers via `HashSet`; enforces threshold; returns verified count), `constant_time_eq` (`subtle` ct_eq), `hash_content` (SHA-256), `encode_public_key`/`decode_public_key` (hex ↔ Ed25519).
- **Consumed by:** node (signing), gateway (verification), cli (offline verification), `log.rs` (STH verification delegates here).

### merkle.rs
- **Responsibility:** RFC 9162 (§2.1) Merkle Tree Hash, inclusion proofs (PATH), and consistency proofs (PROOF) with position-aware verification. **Security-sensitive (proof verification).**
- **Key types/functions:** `MerkleProof` (leaf, siblings bottom-up, `leaf_index`, `tree_size`, `root`), `ConsistencyProof`, `empty_root`, `hash_leaf`, `merkle_tree_hash`, `inclusion_path`, `consistency_path`, `verify_inclusion` (walks with index/size alignment, rejects off-the-top paths), `verify_consistency` (prepends `first_hash` for power-of-2 first sizes; accepts empty proof for empty old tree), `MerkleTree` builder; `pub(crate) hex_bytes_vec` adapter.
- **Consumed by:** `log.rs` (verify_consistency/verify_inclusion), `federation.rs` (batch-inclusion check in `verify_proof_bundle`), gateway (batch tree roots/proofs).

### log.rs
- **Responsibility:** RFC 9162-style Signed Tree Head and consistency-chain verification — the audit path proving no history rewrite. **Security-sensitive (STH verification).**
- **Key types/functions:** `STH_DOMAIN` (bumping it is a hard fork of the scheme), `TreeHead` (`signing_digest` with length-prefixed `network_id`, `to_attestation`), `SignedTreeHead`, `verify_signed_tree_head` (network-id match + digest equality + threshold sig), `LogConsistencyProof`, `verify_log_consistency` (both STHs then RFC 9162 §2.1.4.2), `verify_inclusion_against_sth`.
- **Consumed by:** witness-auditor (STH/consistency walking), gateway (STH publish/verify), cli and the Rust/TS SDKs.

### signature_scheme.rs
- **Responsibility:** the Ed25519 network scheme and strict multisig container on the wire. **Security-sensitive (serialization).**
- **Key items:** `SignatureScheme` (serde lowercase; `Ed25519` default and only value), `AttestationSignatures` (strict `signatures` array; rejects aggregate-only, mixed, partial, and null legacy fields), `new_multisig`, `add_signature_multisig`, `signer_count`.
- **Consumed by:** `types.rs`, `crypto.rs`, gateway, node.

### federation.rs
- **Responsibility:** wire-frozen federation compatibility layer — batch types, `CrossAnchor` verification, and the layered offline `ProofBundle` verifier. No gateway flow produces new cross-anchors in v0.9; the types and verifier are retained so historical bundles still parse and verify. Verification logic is **security-sensitive**; data types are not.
- **Key types/functions:** `AttestationBatch`, `CrossAnchor`, `verify_cross_anchor` (hash↔merkle_root, network-id, peer-config, threshold sig), `FederationConfig`, `PeerNetworkInfo` (auth tokens `skip_serializing`), `CrossAnchorRequest`/`Response`, `FederatedAttestation`, `FederatedVerifyRequest`/`Response`, `VerificationLevel` (`None`/`Basic`/`MerkleConsistent`/`Federated{peer_count}`), `BatchInclusion`, `ProofBundle`, `ProofVerificationConfig`, `verify_proof_bundle` (per-layer results; internally consistent inclusion is structural evidence only, with no STH in the bundle; hard error only if the home threshold sig fails), `ProofBundleVerification`.
- **Consumed by:** gateway (batch types, historical cross-anchor reads, proof-bundle assembly), cli and the SDKs (`verify_proof_bundle`), `external_anchors.rs` (depends on `AttestationBatch`).

### external_anchors.rs
- **Responsibility:** wire-frozen external-anchor compatibility types — provider configuration and proof payload shapes. Types only; no outbound calls remain (the anchor providers and manager were removed from the gateway in v0.9).
- **Key types:** `AnchorProviderType` (`InternetArchive`/`Trillian`/`DnsTxt`/`Blockchain`), `AnchorProviderConfig` (flattened provider-specific `serde_json::Value`), `ExternalAnchorsConfig` (`anchor_period` default 3600, `minimum_required` default 1), `ExternalAnchorProof`, `AnchoredBatch`, `AnchorRequest`, `AnchorResponse`.
- **Consumed by:** gateway (config tolerance and historical anchor-proof reads), cli/SDK (historical proof display), `federation.rs` (`ExternalAnchorProof` in `ProofBundle`).

### serde_hex.rs
- **Responsibility:** custom serde adapters encoding raw bytes as lowercase hex on the wire. **Security-sensitive (wire serialization).**
- **Key items:** `array32` (hash/root `[u8; 32]` fields), `vec` (signature `Vec<u8>` fields), both enforcing exact-length decode where applicable.
- **Consumed by:** `types.rs`, `signature_scheme.rs`, `federation.rs`, `log.rs` (`TreeHead`).

### error.rs
- **Responsibility:** the crate-wide error enum and `Result` alias.
- **Key items:** `WitnessError` (`InvalidSignature`, `InsufficientSignatures{got,required}`, `InvalidPublicKey`, `InvalidHash`, `WitnessNotFound`, `DuplicateSigner`, `SerializationError`, `NetworkError`, `InvalidTimestamp`), `Result<T>`.
- **Consumed by:** every module in this crate; the gateway maps `WitnessError` → HTTP via `AppError`.
