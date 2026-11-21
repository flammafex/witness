//! Canonical, domain-separated protocol v2 messages and log leaf inputs.

use sha2::{Digest, Sha256};

use crate::{Attestation, KeyTransitionBody, Result, TreeHead};

pub const RECEIPT_DOMAIN: &[u8] = b"witness/v2/receipt\0";
pub const CHECKPOINT_DOMAIN: &[u8] = b"witness/v2/checkpoint\0";
pub const KEY_TRANSITION_DOMAIN: &[u8] = b"witness/v2/key-transition\0";
pub const KEY_SET_DOMAIN: &[u8] = b"witness/v2/key-set\0";
pub const LEAF_DOMAIN: &[u8] = b"witness/v2/leaf\0";

pub fn receipt_message(attestation: &Attestation, signed_at: u64) -> Vec<u8> {
    signed_message(RECEIPT_DOMAIN, signed_at, &attestation.to_bytes())
}

pub fn checkpoint_message(tree_head: &TreeHead, signed_at: u64) -> Vec<u8> {
    signed_message(CHECKPOINT_DOMAIN, signed_at, &tree_head.to_bytes())
}

/// Returns an error if the body contains an invalid public key.
pub fn key_transition_message(body: &KeyTransitionBody, signed_at: u64) -> Result<Vec<u8>> {
    Ok(signed_message(
        KEY_TRANSITION_DOMAIN,
        signed_at,
        &body.to_bytes()?,
    ))
}

/// RFC 9162 leaf input (before Merkle hashing with the `0x00` leaf prefix).
pub fn receipt_leaf(attestation: &Attestation) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LEAF_DOMAIN);
    h.update(attestation.to_bytes());
    h.finalize().into()
}

pub(crate) fn signed_message(domain: &[u8], signed_at: u64, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + 8 + body.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&signed_at.to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

pub(crate) fn write_str(bytes: &mut Vec<u8>, value: &str) {
    let len = u32::try_from(value.len()).expect("protocol string exceeds u32 length");
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(value.as_bytes());
}
