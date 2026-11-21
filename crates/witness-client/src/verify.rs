//! Local verification — the default, trust-minimizing path.
//!
//! These are thin wrappers over `witness-core`; `witness-client` never
//! re-implements any cryptography. Verification functions only take configs as
//! parameters — using gateway-supplied keys is the caller's explicit trust
//! choice, never a silent default here.

use witness_core::{
    LogConsistencyProof, LogInclusionProofResponse, NetworkVerificationConfig, ProofBundle,
    ProofBundleVerification, ProofVerificationConfig, SignedAttestation, SignedTreeHead,
    WitnessError,
};

use crate::error::{Error, Result};

/// Verify a threshold-signed attestation against a network config.
///
/// Returns the number of valid signatures, or an error if the threshold isn't
/// met or any structural check fails.
pub fn verify(signed: &SignedAttestation, config: &NetworkVerificationConfig) -> Result<usize> {
    witness_core::verify_signed_attestation(signed, config).map_err(Error::Verification)
}

/// Verify that a receipt covers `expected_hash` and meets the signature threshold.
///
/// The hash is checked before any signature verification. Returns the number of
/// valid signatures.
pub fn verify_for_hash(
    signed: &SignedAttestation,
    expected_hash: [u8; 32],
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    let actual_hash = signed.attestation.hash;
    if actual_hash != expected_hash {
        return Err(Error::HashMismatch {
            expected: hex::encode(expected_hash),
            actual: hex::encode(actual_hash),
        });
    }
    verify(signed, config)
}

/// Verify a self-contained [`ProofBundle`] offline against the supplied
/// network configurations.
///
/// Returns an error if the trust configuration or home network's threshold
/// signature is invalid. Optional layers (batch inclusion, cross-anchors) are
/// reported per-layer in the result; callers must check their status.
pub fn verify_proof_bundle(
    bundle: &ProofBundle,
    config: &ProofVerificationConfig,
) -> Result<ProofBundleVerification> {
    witness_core::verify_proof_bundle(bundle, config).map_err(Error::Verification)
}

/// Verify a signed tree head against the issuing network's configuration.
///
/// Returns the number of valid signatures.
pub fn verify_sth(sth: &SignedTreeHead, config: &NetworkVerificationConfig) -> Result<usize> {
    witness_core::verify_signed_tree_head(sth, config).map_err(Error::Verification)
}

/// Verify that `proof.new_sth` is a consistent extension of `proof.old_sth`.
pub fn verify_consistency(
    proof: &LogConsistencyProof,
    config: &NetworkVerificationConfig,
) -> Result<()> {
    witness_core::verify_log_consistency(proof, config).map_err(Error::Verification)
}

/// Verify RFC 9162 inclusion of the expected `leaf` under an authenticated STH.
///
/// The STH's network ID and signatures must match `config`. The proof's
/// `tree_size` must match the STH and the path must lead to its committed root.
/// Returns the number of valid STH signatures. This does not establish that
/// the STH is fresh or consistent with a previously trusted head.
pub fn verify_log_inclusion(
    proof: &LogInclusionProofResponse,
    leaf: [u8; 32],
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    let count = verify_sth(&proof.sth, config)?;
    verify_log_inclusion_path(proof, leaf)?;
    Ok(count)
}

/// Check an RFC 9162 inclusion path against the root carried in the response.
///
/// The proof's `tree_size` must match the STH's `tree_size` (position-awareness,
/// §3.6). The audit path is then checked against the STH's committed root.
///
/// **Warning: this authenticates nothing.** It does not verify the STH's
/// signatures or network identity. Use [`verify_log_inclusion`] for authenticated
/// inclusion.
pub fn verify_log_inclusion_path(proof: &LogInclusionProofResponse, leaf: [u8; 32]) -> Result<()> {
    if proof.tree_size != proof.sth.tree_head.tree_size {
        return Err(Error::Verification(WitnessError::InvalidSignature));
    }
    let audit_path = proof
        .audit_path
        .iter()
        .map(|h| {
            let b =
                hex::decode(h).map_err(|_| Error::Verification(WitnessError::InvalidSignature))?;
            b.try_into()
                .map_err(|_| Error::Verification(WitnessError::InvalidSignature))
        })
        .collect::<Result<Vec<[u8; 32]>>>()?;
    let ok = witness_core::verify_inclusion_against_sth(
        &proof.sth,
        proof.leaf_index,
        &leaf,
        &audit_path,
    );
    if !ok {
        return Err(Error::Verification(WitnessError::InvalidSignature));
    }
    Ok(())
}
