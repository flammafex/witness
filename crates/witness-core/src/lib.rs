//! `witness-core` — shared types and cryptographic primitives for the Witness
//! threshold-signing timestamping network.
//!
//! # Signature scheme
//!
//! Networks use Ed25519 multi-signatures, selected per-network via
//! `SignatureScheme::Ed25519`. Each witness produces an independent signature
//! stored in `AttestationSignatures`; verification checks that at least
//! `threshold` individual signatures are valid.

pub mod crypto;
pub mod error;
pub mod external_anchors;
pub mod federation;
pub mod log;
pub mod merkle;
pub mod serde_hex;
pub mod signature_scheme;
pub mod types;

// types
pub use types::{
    Attestation, AttestationEvent, LogInclusionProofResponse, MerkleProofResponse, NetworkConfig,
    NetworkConfigPublic, NetworkVerificationConfig, NetworkVerificationWitness, SignRequest,
    SignResponse, SignedAttestation, TimestampRequest, TimestampResponse, VerificationWitnessInfo,
    VerifyRequest, VerifyResponse, WitnessInfo, WitnessSignature,
};

// crypto
#[cfg(feature = "keygen")]
pub use crypto::generate_keypair;
pub use crypto::{
    constant_time_eq, decode_public_key, encode_public_key, hash_content, sign_attestation,
    verify_signature, verify_signed_attestation,
};

// error
pub use error::{Result, WitnessError};

// merkle
pub use merkle::{MerkleProof, MerkleTree};

// log (RFC 9162 STH / consistency proofs)
pub use log::{
    verify_inclusion_against_sth, verify_log_consistency, verify_signed_tree_head,
    LogConsistencyProof, SignedTreeHead, TreeHead,
};

// federation
pub use federation::{
    verify_cross_anchor, verify_proof_bundle, AttestationBatch, BatchInclusion, CrossAnchor,
    CrossAnchorRequest, CrossAnchorResponse, FederatedAttestation, FederatedVerifyRequest,
    FederatedVerifyResponse, FederationConfig, FederationVerificationConfig, PeerNetworkInfo,
    PeerNetworkVerificationInfo, ProofBundle, ProofBundleVerification, ProofVerificationConfig,
    VerificationFederationConfig, VerificationLevel, VerificationPeerNetworkInfo,
};

// signature scheme
pub use signature_scheme::{AttestationSignatures, SignatureScheme};

// external anchors
pub use external_anchors::{
    AnchorProviderConfig, AnchorProviderType, AnchorRequest, AnchorResponse, AnchoredBatch,
    ExternalAnchorProof, ExternalAnchorsConfig,
};
