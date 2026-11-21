//! `witness log` subcommands: fetch STHs and verify RFC 9162 consistency
//! proofs against a pinned network config or explicitly trusted gateway config.

use anyhow::{Context, Result};
use clap::Args;
use witness_client::{verify_consistency_with, verify_sth, WitnessClient};

use super::{
    check_checkpoint_age, checkpoint_age_secs,
    verification_config::{checkpoint_config, ResolvedHistory},
    HistorySource, VerificationTrust,
};

#[derive(Args)]
pub struct LogVerification {
    /// Verify locally against the selected network config
    #[arg(long, requires = "verification_trust")]
    verify: bool,

    #[command(flatten)]
    trust: VerificationTrust,

    #[command(flatten)]
    history: HistorySource,
}

impl LogVerification {
    async fn history(
        &self,
        gateway: &str,
        output: &str,
        epochs: &[u64],
    ) -> Result<Option<ResolvedHistory>> {
        if self.verify {
            let pin = self.trust.load(gateway, output).await?;
            Ok(Some(
                self.history.resolve(gateway, &pin, epochs, output).await?,
            ))
        } else {
            Ok(None)
        }
    }
}

fn print_json(mut report: serde_json::Value, history: Option<&ResolvedHistory>) -> Result<()> {
    if let Some(history) = history {
        report["key_history"] = history.status().into();
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Fetch and display the gateway's latest STH.  When `--verify` is set, also
/// check the threshold signatures against the selected network config.
pub async fn sth(
    gateway: &str,
    output: &str,
    verification: &LogVerification,
    max_checkpoint_age: Option<u64>,
) -> Result<()> {
    let client = WitnessClient::new(gateway)?;
    let sth = client.sth().await?;

    let epoch = sth.tree_head.key_epoch;
    let history = verification.history(gateway, output, &[epoch]).await?;
    let age = checkpoint_age_secs(sth.tree_head.timestamp)?;
    let freshness = check_checkpoint_age(age, max_checkpoint_age);
    if let Some(history) = &history {
        let config = checkpoint_config(&history.history, epoch)?;
        let count = verify_sth(&sth, config).context("STH signature verification failed")?;
        if freshness.is_ok() {
            eprintln!(
                "STH verified: {} of {} signatures valid (threshold: {})",
                count,
                config.witnesses.len(),
                config.threshold
            );
        }
    }

    match output {
        "json" => {
            let mut report = serde_json::to_value(&sth)?;
            report["checkpoint_age_secs"] = age.into();
            if let Err(error) = &freshness {
                report["error"] = error.to_string().into();
            }
            print_json(report, history.as_ref())?;
        }
        _ => {
            println!("Tree size:    {}", sth.tree_head.tree_size);
            println!("Timestamp:    {}", sth.tree_head.timestamp);
            println!("Checkpoint age: {age}s");
            println!("Network:      {}", sth.tree_head.network_id);
            println!("Key epoch:    {epoch}");
            println!("Root hash:    {}", hex::encode(sth.tree_head.root_hash));
        }
    }
    freshness
}

/// Fetch a consistency proof between two STHs and verify the RFC 9162 chain.
pub async fn consistency(
    gateway: &str,
    first: u64,
    second: u64,
    output: &str,
    verification: &LogVerification,
) -> Result<()> {
    let client = WitnessClient::new(gateway)?;
    let proof = client.consistency(first, second).await?;

    let (old_epoch, new_epoch) = (
        proof.old_sth.tree_head.key_epoch,
        proof.new_sth.tree_head.key_epoch,
    );
    let history = verification
        .history(gateway, output, &[old_epoch, new_epoch])
        .await?;
    if let Some(history) = &history {
        let actual = (proof.old_sth.tree_size(), proof.new_sth.tree_size());
        anyhow::ensure!(
            actual == (first, second),
            "Consistency proof covers tree sizes {} and {}, not requested sizes {first} and {second}",
            actual.0,
            actual.1
        );
        verify_consistency_with(
            &proof,
            checkpoint_config(&history.history, old_epoch)?,
            checkpoint_config(&history.history, new_epoch)?,
        )
        .context("Consistency proof verification failed")?;
        eprintln!(
            "Consistency proof verified: tree[{}] is a prefix of tree[{}]",
            first, second
        );
    }

    match output {
        "json" => print_json(serde_json::to_value(&proof)?, history.as_ref())?,
        _ => {
            println!("Old tree size: {}", proof.old_sth.tree_head.tree_size);
            println!("New tree size: {}", proof.new_sth.tree_head.tree_size);
            println!(
                "Old root:      {}",
                hex::encode(proof.old_sth.tree_head.root_hash)
            );
            println!(
                "New root:      {}",
                hex::encode(proof.new_sth.tree_head.root_hash)
            );
            println!("Proof hashes:  {}", proof.hashes.len());
            for (i, h) in proof.hashes.iter().enumerate() {
                println!("  [{}] {}", i, hex::encode(h));
            }
        }
    }
    Ok(())
}
