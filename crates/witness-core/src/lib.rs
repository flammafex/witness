//! Protocol v2 types, canonical messages, and verification primitives for Witness.

pub mod crypto;
pub mod error;
pub mod keys;
pub mod log;
pub mod merkle;
pub mod message;
pub mod proof;
pub mod serde_hex;
pub mod signature_scheme;
pub mod types;

#[cfg(feature = "keygen")]
pub use crypto::generate_keypair;
pub use crypto::{
    constant_time_eq, decode_public_key, encode_public_key, hash_content, sign_checkpoint,
    sign_key_transition, sign_receipt, verify_checkpoint_signature, verify_receipt_signature,
    verify_signed_attestation, ReceiptVerification,
};
pub use error::{Result, WitnessError};
pub use keys::{
    key_set_digest, verify_receipt_with_history, KeyHistory, KeySet, KeyTransition,
    KeyTransitionBody, LogCheckpointRef, Retirement, TransitionReason, VerifiedKeyHistory,
};
pub use log::{
    checkpoint_extends, checkpoints_conflict, verify_inclusion_path, verify_log_consistency,
    verify_log_consistency_with, verify_log_inclusion, verify_signed_tree_head,
    verify_signer_checkpoint, ConsistencyProof, LogConsistencyProof, LogInclusionProof,
    SignedTreeHead, SignerCheckpoint, TreeHead,
};
pub use merkle::{MerkleProof, MerkleTree};
pub use message::{
    checkpoint_message, key_transition_message, receipt_leaf, receipt_message, CHECKPOINT_DOMAIN,
    KEY_SET_DOMAIN, KEY_TRANSITION_DOMAIN, LEAF_DOMAIN, RECEIPT_DOMAIN,
};
pub use proof::{
    verify_proof_bundle, verify_proof_bundle_with_config, ProofBundle, ProofBundleVerification,
};
pub use signature_scheme::SignatureScheme;
pub use types::{
    Attestation, AttestationBatch, AttestationEvent, AttestationJobResponse, AttestationJobStatus,
    CheckpointSignRequest, CheckpointState, CreateAttestationRequest, NetworkConfig,
    NetworkConfigPublic, NetworkVerificationConfig, SignRequest, SignResponse, SignedAttestation,
    TimePolicy, VerificationWitnessInfo, VerifyRequest, VerifyResponse, WitnessInfo,
    WitnessSignature,
};
