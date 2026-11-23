//! Fetch C2SP checkpoints and authenticate log consistency locally.
use anyhow::{Context, Result};
use clap::Args;
use witness_client::{verify_checkpoint, verify_consistency, WitnessClient, WitnessPolicy};

use super::{
    check_checkpoint_age, checkpoint_age_secs, verification_config::ResolvedHistory, HistorySource,
    VerificationTrust,
};

pub(super) fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub(super) fn load_policy(path: Option<&str>) -> Result<Option<WitnessPolicy>> {
    path.map(|path| {
        let policy: WitnessPolicy = serde_json::from_str(
            &std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read witness policy: {path}"))?,
        )
        .context("Failed to parse witness policy")?;
        policy.validate()?;
        Ok(policy)
    })
    .transpose()
}

#[derive(Args)]
pub struct LogVerification {
    /// Verify locally against authenticated key history
    #[arg(long, requires = "verification_trust")]
    verify: bool,
    #[command(flatten)]
    trust: VerificationTrust,
    #[command(flatten)]
    history: HistorySource,
    /// Require independent C2SP witness cosignatures
    #[arg(long, requires = "verify")]
    witness_policy: Option<String>,
}

impl LogVerification {
    async fn history(&self, gateway: &str, output: &str) -> Result<Option<ResolvedHistory>> {
        if !self.verify {
            return Ok(None);
        }
        let pin = self.trust.load(gateway, output).await?;
        // Epochs are discovered by signature verification, never from untrusted note metadata.
        Ok(Some(
            self.history
                .resolve(gateway, &pin, &[pin.key_epoch], output)
                .await?,
        ))
    }
}

pub async fn checkpoint(
    gateway: &str,
    output: &str,
    verification: &LogVerification,
    max_checkpoint_age: Option<u64>,
) -> Result<()> {
    let note = WitnessClient::new(gateway)?.checkpoint().await?;
    let history = verification.history(gateway, output).await?;
    let policy = load_policy(verification.witness_policy.as_deref())?;
    let verified = history
        .as_ref()
        .map(|h| {
            verify_checkpoint(&note, &h.history, now()?, policy.as_ref())
                .map_err(anyhow::Error::from)
        })
        .transpose()?;
    let age = verified
        .as_ref()
        .map(|v| checkpoint_age_secs(v.fresh_as_of))
        .transpose()?;
    let freshness = age
        .map(|age| check_checkpoint_age(age, max_checkpoint_age))
        .transpose();
    if output == "json" {
        let mut report = serde_json::json!({"checkpoint": note, "verified": verified, "checkpoint_age_secs": age});
        if let Some(history) = history {
            report["key_history"] = history.status().into();
        }
        if let Err(error) = &freshness {
            report["error"] = error.to_string().into();
        }
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{note}");
        if let Some(age) = age {
            println!("Checkpoint age: {age}s");
        }
    }
    freshness.map(|_| ())
}

pub async fn consistency(
    gateway: &str,
    first: u64,
    second: u64,
    output: &str,
    verification: &LogVerification,
) -> Result<()> {
    let proof = WitnessClient::new(gateway)?
        .consistency(first, second)
        .await?;
    let history = verification.history(gateway, output).await?;
    let policy = load_policy(verification.witness_policy.as_deref())?;
    if let Some(history) = &history {
        let (old, new) = verify_consistency(&proof, &history.history, now()?, policy.as_ref())
            .context("Consistency proof verification failed")?;
        anyhow::ensure!(
            (old.checkpoint.tree_size, new.checkpoint.tree_size) == (first, second),
            "Consistency proof does not cover requested tree sizes"
        );
    }
    if output == "json" {
        let mut report = serde_json::to_value(&proof)?;
        if let Some(history) = history {
            report["key_history"] = history.status().into();
        }
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Old checkpoint:\n{}New checkpoint:\n{}Proof hashes: {}",
            proof.old_checkpoint,
            proof.new_checkpoint,
            proof.hashes.len()
        );
    }
    Ok(())
}
