//! Local verification delegates to `witness-core`.

use witness_core::{
    LogConsistencyProof, LogInclusionProof, NetworkVerificationConfig, ProofBundle,
    ProofBundleVerification, ReceiptVerification, SignedAttestation, VerifiedCheckpoint,
    VerifiedKeyHistory, WitnessPolicy,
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
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<ProofBundleVerification> {
    witness_core::verify_proof_bundle(bundle, history, now, policy).map_err(Error::Verification)
}

/// Authenticate a C2SP checkpoint and optional independent witness policy.
pub fn verify_checkpoint(
    note: &str,
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    witness_core::verify_checkpoint(note, history, now, policy).map_err(Error::Verification)
}

/// Authenticate both checkpoints and their consistency path.
pub fn verify_consistency(
    proof: &LogConsistencyProof,
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<(VerifiedCheckpoint, VerifiedCheckpoint)> {
    witness_core::verify_log_consistency(proof, history, now, policy).map_err(Error::Verification)
}

/// Verify inclusion of a receipt leaf under an authenticated checkpoint.
/// Compute the leaf with [`crate::receipt_leaf`], not the submitted content hash.
/// This does not verify the receipt signatures or establish checkpoint freshness.
pub fn verify_log_inclusion(
    proof: &LogInclusionProof,
    leaf: [u8; 32],
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    witness_core::verify_log_inclusion(proof, leaf, history, now, policy)
        .map_err(Error::Verification)
}
