//! RFC 9162 signed checkpoints and log consistency and inclusion proofs.

use serde::{Deserialize, Serialize};

use crate::crypto::{verify_identity, verify_quorum};
use crate::merkle::{verify_consistency, verify_inclusion};
use crate::{NetworkVerificationConfig, Result, WitnessError, WitnessSignature};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TreeHead {
    pub network_id: String,
    pub key_epoch: u64,
    pub tree_size: u64,
    /// Gateway-assigned Unix timestamp in seconds.
    pub timestamp: u64,
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub root_hash: [u8; 32],
}

impl TreeHead {
    /// Encode `str(network_id) || key_epoch || tree_size || timestamp || root_hash`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(60 + self.network_id.len());
        crate::message::write_str(&mut bytes, &self.network_id);
        bytes.extend_from_slice(&self.key_epoch.to_le_bytes());
        bytes.extend_from_slice(&self.tree_size.to_le_bytes());
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        bytes.extend_from_slice(&self.root_hash);
        bytes
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignedTreeHead {
    pub tree_head: TreeHead,
    pub signatures: Vec<WitnessSignature>,
}

impl SignedTreeHead {
    pub fn root_hash(&self) -> &[u8; 32] {
        &self.tree_head.root_hash
    }

    pub fn tree_size(&self) -> u64 {
        self.tree_head.tree_size
    }
}

/// Verify a checkpoint and return the number of counted signatures.
pub fn verify_signed_tree_head(
    sth: &SignedTreeHead,
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    config.validate()?;
    let head = &sth.tree_head;
    verify_identity(&head.network_id, head.key_epoch, config)?;
    let verified = verify_quorum(
        &sth.signatures,
        config,
        Some(head.timestamp),
        |signature, key| crate::verify_checkpoint_signature(head, signature, key),
    )?;
    Ok(verified.verified_signatures)
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogConsistencyProof {
    pub old_sth: SignedTreeHead,
    pub new_sth: SignedTreeHead,
    #[serde(with = "crate::merkle::hex_bytes_vec")]
    #[schemars(with = "Vec<String>")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub hashes: Vec<[u8; 32]>,
}

pub fn verify_log_consistency(
    proof: &LogConsistencyProof,
    config: &NetworkVerificationConfig,
) -> Result<()> {
    verify_log_consistency_with(proof, config, config)
}

/// Verify both checkpoints with their respective trusted configs and verify
/// that the new checkpoint extends the same log.
pub fn verify_log_consistency_with(
    proof: &LogConsistencyProof,
    old_cfg: &NetworkVerificationConfig,
    new_cfg: &NetworkVerificationConfig,
) -> Result<()> {
    verify_signed_tree_head(&proof.old_sth, old_cfg)?;
    verify_signed_tree_head(&proof.new_sth, new_cfg)?;
    if old_cfg.id != new_cfg.id {
        return Err(WitnessError::NetworkIdMismatch {
            expected: old_cfg.id.clone(),
            actual: new_cfg.id.clone(),
        });
    }
    if !verify_consistency(
        proof.old_sth.tree_size(),
        proof.new_sth.tree_size(),
        proof.old_sth.root_hash(),
        proof.new_sth.root_hash(),
        &proof.hashes,
    ) {
        return Err(WitnessError::InvalidProof(
            "invalid log consistency path".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    #[serde(with = "crate::merkle::hex_bytes_vec")]
    #[schemars(with = "Vec<String>")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub audit_path: Vec<[u8; 32]>,
    pub sth: SignedTreeHead,
}

/// Verify the checkpoint and inclusion of a pre-Merkle-hashing leaf.
pub fn verify_log_inclusion(
    proof: &LogInclusionProof,
    leaf: [u8; 32],
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    let verified = verify_signed_tree_head(&proof.sth, config)?;
    if proof.tree_size != proof.sth.tree_size() {
        return Err(WitnessError::InvalidProof(
            "inclusion tree size does not match the checkpoint".into(),
        ));
    }
    if !verify_inclusion_path(
        leaf,
        proof.leaf_index,
        proof.tree_size,
        &proof.audit_path,
        proof.sth.root_hash(),
    ) {
        return Err(WitnessError::InvalidProof(
            "invalid log inclusion path".into(),
        ));
    }
    Ok(verified)
}

pub fn verify_inclusion_path(
    leaf: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    audit_path: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    verify_inclusion(&leaf, leaf_index, tree_size, audit_path, root)
}
