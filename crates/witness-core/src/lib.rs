//! Protocol v2 types, canonical messages, and verification primitives for Witness.

pub mod checkpoint;
pub mod crypto;
pub mod error;
pub mod evidence;
pub mod keys;
pub mod log;
pub mod merkle;
pub mod message;
pub mod note;
pub mod proof;
pub mod serde_hex;
pub mod signature_scheme;
pub mod tlog_witness;
pub mod types;

pub use checkpoint::{
    checkpoint_extends, checkpoints_conflict, cosign, cosignature_message, cosigner_vkey,
    log_signature, log_vkey, signed_checkpoint_note, verify_checkpoint,
    verify_checkpoint_with_config, verify_cosignature, verify_log_signature,
    verify_witness_checkpoint, Checkpoint, VerifiedCheckpoint, VerifiedCosignature, WitnessPolicy,
};
#[cfg(feature = "keygen")]
pub use crypto::generate_keypair;
pub use crypto::{
    constant_time_eq, decode_public_key, encode_public_key, hash_content, sign_key_transition,
    sign_receipt, verify_receipt_signature, verify_signed_attestation, ReceiptVerification,
};
pub use error::{Result, WitnessError};
pub use evidence::{DocumentEvidence, EvidencePackage, ReceiptEvidence, EVIDENCE_PACKAGE_FORMAT};
pub use keys::{
    key_set_digest, verify_receipt_with_history, KeyHistory, KeySet, KeyTransition,
    KeyTransitionBody, LogCheckpointRef, Retirement, TransitionReason, VerifiedKeyHistory,
};
pub use log::{
    verify_inclusion_path, verify_log_consistency, verify_log_inclusion, ConsistencyProof,
    LogConsistencyProof, LogInclusionProof,
};
pub use merkle::{MerkleProof, MerkleTree};
pub use message::{
    key_transition_message, receipt_leaf, receipt_message, KEY_SET_DOMAIN, KEY_TRANSITION_DOMAIN,
    LEAF_DOMAIN, RECEIPT_DOMAIN,
};
pub use note::{
    key_id, validate_name, Note, NoteSignature, Vkey, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519,
};
pub use proof::{
    verify_proof_bundle, verify_proof_bundle_with_config, ProofBundle, ProofBundleVerification,
};
pub use signature_scheme::SignatureScheme;
pub use types::{
    Attestation, AttestationBatch, AttestationEvent, AttestationJobResponse, AttestationJobStatus,
    CheckpointResponse, CreateAttestationRequest, LogInfo, NetworkConfig, NetworkConfigPublic,
    NetworkVerificationConfig, SignRequest, SignResponse, SignedAttestation, TimePolicy,
    VerificationWitnessInfo, VerifyRequest, VerifyResponse, WitnessInfo, WitnessSignature,
};
