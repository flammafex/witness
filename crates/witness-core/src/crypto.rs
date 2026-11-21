use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
#[cfg(feature = "keygen")]
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::message::{checkpoint_message, key_transition_message, receipt_message};
use crate::{
    Attestation, KeyTransitionBody, NetworkVerificationConfig, Result, SignedAttestation, TreeHead,
    WitnessError, WitnessSignature,
};

/// Generate a new Ed25519 keypair.
#[cfg(feature = "keygen")]
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn sign_receipt(attestation: &Attestation, signed_at: u64, key: &SigningKey) -> Vec<u8> {
    key.sign(&receipt_message(attestation, signed_at))
        .to_bytes()
        .to_vec()
}

pub fn sign_checkpoint(tree_head: &TreeHead, signed_at: u64, key: &SigningKey) -> Vec<u8> {
    key.sign(&checkpoint_message(tree_head, signed_at))
        .to_bytes()
        .to_vec()
}

pub fn sign_key_transition(
    body: &KeyTransitionBody,
    signed_at: u64,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    Ok(key
        .sign(&key_transition_message(body, signed_at)?)
        .to_bytes()
        .to_vec())
}

pub fn verify_receipt_signature(
    attestation: &Attestation,
    signature: &WitnessSignature,
    key: &VerifyingKey,
) -> Result<()> {
    verify_message(
        &receipt_message(attestation, signature.signed_at),
        signature,
        key,
    )
}

pub fn verify_checkpoint_signature(
    tree_head: &TreeHead,
    signature: &WitnessSignature,
    key: &VerifyingKey,
) -> Result<()> {
    verify_message(
        &checkpoint_message(tree_head, signature.signed_at),
        signature,
        key,
    )
}

pub(crate) fn verify_message(
    message: &[u8],
    signature: &WitnessSignature,
    key: &VerifyingKey,
) -> Result<()> {
    let sig =
        Signature::from_slice(&signature.signature).map_err(|_| WitnessError::InvalidSignature)?;
    key.verify_strict(message, &sig)
        .map_err(|_| WitnessError::InvalidSignature)
}

/// Signature counts and time bounds over only the counted signatures.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReceiptVerification {
    pub verified_signatures: usize,
    pub required_signatures: usize,
    pub signed_at_earliest: u64,
    pub signed_at_latest: u64,
}

/// Verify a receipt against its network and epoch, counting only signatures
/// whose signed time is within the configured skew of the receipt timestamp.
pub fn verify_signed_attestation(
    signed: &SignedAttestation,
    config: &NetworkVerificationConfig,
) -> Result<ReceiptVerification> {
    config.validate()?;
    let receipt = &signed.attestation;
    verify_identity(&receipt.network_id, receipt.key_epoch, config)?;
    verify_quorum(
        &signed.signatures,
        config,
        Some(receipt.timestamp),
        |signature, key| verify_receipt_signature(receipt, signature, key),
    )
}

pub(crate) fn verify_identity(
    network_id: &str,
    key_epoch: u64,
    config: &NetworkVerificationConfig,
) -> Result<()> {
    if network_id != config.id {
        return Err(WitnessError::NetworkIdMismatch {
            expected: config.id.clone(),
            actual: network_id.into(),
        });
    }
    if key_epoch != config.key_epoch {
        return Err(WitnessError::KeyEpochMismatch {
            expected: config.key_epoch,
            actual: key_epoch,
        });
    }
    Ok(())
}

/// All entries are checked for duplicate/unknown signers, even if their
/// signature is out of policy or the threshold has already been reached.
/// `config` must have been validated by the caller.
pub(crate) fn verify_quorum(
    signatures: &[WitnessSignature],
    config: &NetworkVerificationConfig,
    timestamp: Option<u64>,
    verify: impl Fn(&WitnessSignature, &VerifyingKey) -> Result<()>,
) -> Result<ReceiptVerification> {
    let mut unique_signers = HashSet::new();
    let mut verified_signatures = 0;
    let mut signed_at_earliest = u64::MAX;
    let mut signed_at_latest = 0;

    for sig in signatures {
        if !unique_signers.insert(sig.witness_id.as_str()) {
            return Err(WitnessError::DuplicateSigner(sig.witness_id.clone()));
        }
        let witness = config
            .find_witness(&sig.witness_id)
            .ok_or_else(|| WitnessError::WitnessNotFound(sig.witness_id.clone()))?;
        if timestamp.is_some_and(|ts| sig.signed_at.abs_diff(ts) > config.time_policy.max_skew_secs)
        {
            continue;
        }
        let key = decode_public_key(&witness.pubkey)?;
        if verify(sig, &key).is_ok() {
            verified_signatures += 1;
            signed_at_earliest = signed_at_earliest.min(sig.signed_at);
            signed_at_latest = signed_at_latest.max(sig.signed_at);
        }
    }

    if verified_signatures < config.threshold {
        return Err(WitnessError::InsufficientSignatures {
            got: verified_signatures,
            required: config.threshold,
        });
    }
    Ok(ReceiptVerification {
        verified_signatures,
        required_signatures: config.threshold,
        signed_at_earliest,
        signed_at_latest,
    })
}

/// Constant-time string comparison for auth tokens and passwords.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn hash_content(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn encode_public_key(key: &VerifyingKey) -> String {
    hex::encode(key.as_bytes())
}

/// Decode a hex Ed25519 public key, rejecting weak keys.
pub fn decode_public_key(hex_str: &str) -> Result<VerifyingKey> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hex_str, &mut bytes)
        .map_err(|e| WitnessError::InvalidPublicKey(e.to_string()))?;

    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|e| WitnessError::InvalidPublicKey(e.to_string()))?;
    if key.is_weak() {
        return Err(WitnessError::InvalidPublicKey(
            "Weak Ed25519 public key".to_string(),
        ));
    }
    Ok(key)
}
