//! Offline verification of a receipt and its optional log inclusion evidence.

use serde::{Deserialize, Serialize};

use crate::{
    receipt_leaf, verify_inclusion_path, verify_log_inclusion, verify_signed_attestation,
    KeyHistory, LogInclusionProof, NetworkVerificationConfig, ReceiptVerification, Result,
    SignedAttestation, TransitionReason, VerifiedKeyHistory, WitnessError, WitnessPolicy,
};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProofBundle {
    pub signed_attestation: SignedAttestation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_inclusion: Option<LogInclusionProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProofBundleVerification {
    pub receipt: ReceiptVerification,
    pub log_tree_size: Option<u64>,
    pub log_leaf_index: Option<u64>,
    /// Threshold-th newest signer cosignature time from a verified checkpoint.
    pub checkpoint_fresh_as_of: Option<u64>,
    /// Latest counted signer time for a non-compromised epoch, or the
    /// authenticated transition's effective time for an anchored receipt.
    pub existed_no_later_than: u64,
    /// Whether inclusion was authenticated by a compromise transition rather
    /// than a signed checkpoint. In that case, do not trust the receipt's
    /// signer clock readings as evidence of time.
    pub anchored_by_key_transition: bool,
}

/// Verify a receipt and every included proof. For a compromise-retired epoch,
/// inclusion must instead be anchored by the authenticated transition root.
/// In that case signer clock readings alone are not a trustworthy time bound.
/// An explicit witness policy requires an authenticated checkpoint note.
pub fn verify_proof_bundle(
    bundle: &ProofBundle,
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<ProofBundleVerification> {
    let signed = &bundle.signed_attestation;
    let epoch = signed.attestation.key_epoch;
    let config = history
        .config_for_epoch(epoch)
        .ok_or(WitnessError::UnknownKeyEpoch(epoch))?;
    let leaf = receipt_leaf(&signed.attestation);
    let inclusion = bundle.log_inclusion.as_ref();

    let (transition_time, checkpoint_fresh_as_of) = if let Some(retirement) = history
        .retirement(epoch)
        .filter(|retirement| retirement.reason == TransitionReason::Compromise)
    {
        // The embedded checkpoint note is not authenticated. Use only the
        // tree size and root committed by the verified transition.
        let anchored =
            retirement
                .final_checkpoint
                .zip(inclusion)
                .is_some_and(|(checkpoint, proof)| {
                    proof.tree_size == checkpoint.tree_size
                        && verify_inclusion_path(
                            leaf,
                            proof.leaf_index,
                            proof.tree_size,
                            &proof.audit_path,
                            &checkpoint.root_hash,
                        )
                });
        if !anchored {
            return Err(WitnessError::EpochCompromised { epoch });
        }
        // The anchor root is authenticated by the key transition, not by
        // witness cosignatures. An explicit witness policy cannot be met on
        // this path, so refuse rather than silently skip it.
        if policy.is_some() {
            return Err(WitnessError::InvalidWitnessPolicy(
                "a receipt from a compromise-retired key epoch is anchored by the key \
                 transition; witness cosignatures cannot be checked on this path"
                    .into(),
            ));
        }
        (Some(retirement.effective_at), None)
    } else {
        if policy.is_some() && inclusion.is_none() {
            return Err(WitnessError::InvalidWitnessPolicy(
                "witness policy requires log inclusion evidence".into(),
            ));
        }
        let verified = inclusion
            .map(|proof| verify_log_inclusion(proof, leaf, history, now, policy))
            .transpose()?;
        (None, verified.map(|checkpoint| checkpoint.fresh_as_of))
    };

    let receipt = verify_signed_attestation(signed, config)?;
    Ok(ProofBundleVerification {
        receipt,
        log_tree_size: inclusion.map(|proof| proof.tree_size),
        log_leaf_index: inclusion.map(|proof| proof.leaf_index),
        checkpoint_fresh_as_of,
        existed_no_later_than: transition_time.unwrap_or(receipt.signed_at_latest),
        anchored_by_key_transition: transition_time.is_some(),
    })
}

/// Verify a proof bundle when only a single trusted epoch is known.
pub fn verify_proof_bundle_with_config(
    bundle: &ProofBundle,
    config: &NetworkVerificationConfig,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<ProofBundleVerification> {
    let history = KeyHistory::single(config.clone()).verify(config)?;
    verify_proof_bundle(bundle, &history, now, policy)
}
