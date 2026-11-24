pub mod evidence;
pub mod get;
pub mod keys;
pub mod log;
pub mod timestamp;
pub mod verify;
pub mod verify_proof;

mod verification_config;

pub use verification_config::{HistorySource, VerificationTrust};

fn checkpoint_age_secs(timestamp: u64) -> anyhow::Result<u64> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(now.as_secs().saturating_sub(timestamp))
}

fn check_checkpoint_age(age: u64, max: Option<u64>) -> anyhow::Result<()> {
    if let Some(max) = max {
        anyhow::ensure!(
            age <= max,
            "Stale checkpoint: checkpoint is {age}s old (maximum {max}s)"
        );
    }
    Ok(())
}

fn print_time_bound(timestamp: u64, anchored: bool) {
    let time = i64::try_from(timestamp)
        .ok()
        .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
        .filter(|date| (0..=9999).contains(&chrono::Datelike::year(date)))
        .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| format!("{timestamp} Unix seconds (outside RFC3339 range)"));
    let basis = if anchored {
        "authenticated key transition; old signer clocks are not trusted"
    } else {
        "latest signer clock, if at least one counted signer is honest"
    };
    println!("Existed no later than: {time} ({basis})");
}

fn decode_hash(hash_hex: &str) -> anyhow::Result<[u8; 32]> {
    use anyhow::Context;

    let bytes =
        hex::decode(hash_hex).context("Invalid hash format: must be hex encoded SHA-256")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid hash length: must be 64 hex characters (32 bytes)"))
}
