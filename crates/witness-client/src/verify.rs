//! Local verification delegates to `witness-core`.

use witness_core::{
    LogConsistencyProof, LogInclusionProof, NetworkVerificationConfig, ProofBundle,
    ProofBundleVerification, ReceiptVerification, SignedAttestation, SignedTreeHead,
    VerifiedKeyHistory,
};

use crate::error::{Error, Result};

/// Verify a receipt against a trusted config for its epoch.
pub fn verify(
    signed: &SignedAttestation,
    config: &NetworkVerificationConfig,
) -> Result<ReceiptVerification> {
    witness_core::verify_signed_attestation(signed, config).map_err(Error::Verification)
}

pub(crate) fn check_hash(signed: &SignedAttestation, expected: [u8; 32]) -> Result<()> {
    let actual = signed.attestation.hash;
    if actual != expected {
        return Err(Error::HashMismatch {
            expected: hex::encode(expected),
            actual: hex::encode(actual),
        });
    }
    Ok(())
}

/// Bind the expected hash before verifying the receipt.
pub fn verify_for_hash(
    signed: &SignedAttestation,
    expected_hash: [u8; 32],
    config: &NetworkVerificationConfig,
) -> Result<ReceiptVerification> {
    check_hash(signed, expected_hash)?;
    verify(signed, config)
}

/// Verify a receipt from a non-compromised epoch in a verified history.
pub fn verify_with_history(
    signed: &SignedAttestation,
    history: &VerifiedKeyHistory,
) -> Result<ReceiptVerification> {
    witness_core::verify_receipt_with_history(signed, history).map_err(Error::Verification)
}

/// Verify the receipt and any included proof against an authenticated history.
pub fn verify_proof_bundle(
    bundle: &ProofBundle,
    history: &VerifiedKeyHistory,
) -> Result<ProofBundleVerification> {
    witness_core::verify_proof_bundle(bundle, history).map_err(Error::Verification)
}

/// Verify a checkpoint with the trusted config for its epoch.
pub fn verify_sth(sth: &SignedTreeHead, config: &NetworkVerificationConfig) -> Result<usize> {
    witness_core::verify_signed_tree_head(sth, config).map_err(Error::Verification)
}

/// Verify consistency between checkpoints of the same epoch.
pub fn verify_consistency(
    proof: &LogConsistencyProof,
    config: &NetworkVerificationConfig,
) -> Result<()> {
    verify_consistency_with(proof, config, config)
}

/// Verify consistency, authenticating each checkpoint with its own trusted config.
pub fn verify_consistency_with(
    proof: &LogConsistencyProof,
    old_config: &NetworkVerificationConfig,
    new_config: &NetworkVerificationConfig,
) -> Result<()> {
    witness_core::verify_log_consistency_with(proof, old_config, new_config)
        .map_err(Error::Verification)
}

/// Verify inclusion of a receipt leaf under an authenticated checkpoint.
/// Compute the leaf with [`crate::receipt_leaf`], not the submitted content hash.
/// This does not verify the receipt signatures or establish checkpoint freshness.
pub fn verify_log_inclusion(
    proof: &LogInclusionProof,
    leaf: [u8; 32],
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    witness_core::verify_log_inclusion(proof, leaf, config).map_err(Error::Verification)
}
