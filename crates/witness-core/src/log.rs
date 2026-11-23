//! RFC 9162 log consistency and inclusion proofs.

use serde::{Deserialize, Serialize};

use crate::merkle::verify_inclusion;
use crate::{
    checkpoint_extends, verify_checkpoint, Result, VerifiedCheckpoint, VerifiedKeyHistory,
    WitnessError, WitnessPolicy,
};

/// A bare RFC 9162 consistency proof between two log sizes, with no signed
/// checkpoints attached (`GET /v1/log/consistency-proof`). Verify it with
/// [`checkpoint_extends`] against independently authenticated roots.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConsistencyProof {
    pub first: u64,
    pub second: u64,
    #[serde(with = "crate::merkle::hex_bytes_vec")]
    #[schemars(with = "Vec<String>")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub hashes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogConsistencyProof {
    pub old_checkpoint: String,
    pub new_checkpoint: String,
    #[serde(with = "crate::merkle::hex_bytes_vec")]
    #[schemars(with = "Vec<String>")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub hashes: Vec<[u8; 32]>,
}

/// Authenticate both checkpoints and verify that the new one extends the old.
pub fn verify_log_consistency(
    proof: &LogConsistencyProof,
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<(VerifiedCheckpoint, VerifiedCheckpoint)> {
    let old = verify_checkpoint(&proof.old_checkpoint, history, now, policy)?;
    let new = verify_checkpoint(&proof.new_checkpoint, history, now, policy)?;
    if !checkpoint_extends(&old.checkpoint, &new.checkpoint, &proof.hashes) {
        return Err(WitnessError::InvalidProof(
            "invalid log consistency path".into(),
        ));
    }
    Ok((old, new))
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
    pub checkpoint: String,
}

/// Authenticate the checkpoint and verify inclusion of a pre-Merkle-hashing leaf.
pub fn verify_log_inclusion(
    proof: &LogInclusionProof,
    leaf: [u8; 32],
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    let verified = verify_checkpoint(&proof.checkpoint, history, now, policy)?;
    if proof.tree_size != verified.checkpoint.tree_size {
        return Err(WitnessError::InvalidProof(
            "inclusion tree size does not match the checkpoint".into(),
        ));
    }
    if !verify_inclusion_path(
        leaf,
        proof.leaf_index,
        proof.tree_size,
        &proof.audit_path,
        &verified.checkpoint.root_hash,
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
