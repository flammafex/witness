pub mod anchors;
pub mod get;
pub mod log;
pub mod timestamp;
pub mod verify;
pub mod verify_proof;

mod verification_config;

pub use verification_config::VerificationTrust;

fn decode_hash(hash_hex: &str) -> anyhow::Result<[u8; 32]> {
    use anyhow::Context;

    let bytes =
        hex::decode(hash_hex).context("Invalid hash format: must be hex encoded SHA-256")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid hash length: must be 64 hex characters (32 bytes)"))
}
