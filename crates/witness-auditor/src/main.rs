use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::Path;
use std::time::Duration;
use tracing::{error, info};
use tracing_subscriber::{filter::LevelFilter, EnvFilter};
use witness_auditor::{audit, storage};
use witness_core::{NetworkVerificationConfig, WitnessPolicy};

use audit::{Auditor, MonitorWitness, SignerEndpoint, TickResult, DEFAULT_MAX_CHECKPOINT_AGE_SECS};
use storage::Storage;

#[derive(Parser)]
#[command(name = "witness-auditor")]
#[command(about = "Audit witness gateway checkpoints for consistency, freshness, and split views", long_about = None)]
#[command(version)]
struct Cli {
    /// Gateway URL to audit
    #[arg(short, long, env = "WITNESS_GATEWAY")]
    gateway: String,

    /// SQLite database path for auditor state
    #[arg(
        short,
        long,
        default_value = "witness-auditor.db",
        env = "WITNESS_AUDITOR_DB"
    )]
    database: String,

    /// Pinned network verification config for check/watch
    #[arg(long, env = "WITNESS_NETWORK_CONFIG", global = true)]
    network_config: Option<String>,

    /// Also check a signer's public base URL in check/watch (repeatable)
    #[arg(long, value_name = "ID=URL", global = true)]
    signer: Vec<SignerEndpoint>,

    /// Independently pinned C2SP witness and monitoring base URL (repeatable)
    #[arg(long, value_name = "VKEY=URL", global = true)]
    monitor_witness: Vec<MonitorWitness>,

    /// JSON client witness policy
    #[arg(long, value_name = "FILE", global = true)]
    witness_policy: Option<String>,

    /// Maximum gateway checkpoint age in check/watch (0 disables the check)
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_MAX_CHECKPOINT_AGE_SECS, global = true)]
    max_checkpoint_age: u64,

    #[command(subcommand)]
    command: Commands,
}

fn load_pinned_config(path: &Path) -> Result<NetworkVerificationConfig> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open network config: {}", path.display()))?;
    let config: NetworkVerificationConfig = serde_json::from_reader(file)
        .with_context(|| format!("Failed to parse network config: {}", path.display()))?;
    config
        .validate()
        .with_context(|| format!("Invalid network config: {}", path.display()))?;
    Ok(config)
}

fn load_required_pinned_config(path: Option<&str>) -> Result<NetworkVerificationConfig> {
    let path = path
        .ok_or_else(|| anyhow::anyhow!("--network-config PATH is required for check and watch"))?;
    load_pinned_config(Path::new(path))
}

#[derive(Subcommand)]
enum Commands {
    /// Run a single audit check and exit
    Check,

    /// Poll the gateway continuously
    Watch {
        /// Poll interval in seconds
        #[arg(short, long, default_value = "60")]
        interval: u64,
    },

    /// Show the latest recorded checkpoint and recent failures
    Status,

    /// Show recent recorded checkpoints
    History {
        /// Number of entries to show
        #[arg(short, long, default_value = "10")]
        limit: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::WARN.into())
                .from_env_lossy(),
        )
        .init();
    let cli = Cli::parse();

    let pinned_config = if matches!(&cli.command, Commands::Check | Commands::Watch { .. }) {
        Some(load_required_pinned_config(cli.network_config.as_deref())?)
    } else {
        None
    };

    let storage = Storage::new(&cli.database)
        .await
        .with_context(|| format!("Failed to open database: {}", cli.database))?;
    storage.migrate().await?;
    let policy: Option<WitnessPolicy> = cli
        .witness_policy
        .as_deref()
        .map(|path| -> Result<_> {
            let policy: WitnessPolicy = serde_json::from_reader(std::fs::File::open(path)?)?;
            policy.validate()?;
            Ok(policy)
        })
        .transpose()?;

    match cli.command {
        Commands::Check => {
            let auditor = Auditor::new(
                &cli.gateway,
                storage,
                pinned_config.expect("pinned config required for check"),
            )
            .with_signers(cli.signer)
            .with_monitor_witnesses(cli.monitor_witness)
            .with_witness_policy(policy)
            .with_max_checkpoint_age(cli.max_checkpoint_age);
            match auditor.tick().await? {
                TickResult::NoChange => {
                    println!("No change — latest checkpoint matches stored state.");
                }
                TickResult::NewCheckpoint(sth) => {
                    println!(
                        "New checkpoint accepted: tree_size={}, fresh_as_of={}",
                        sth.checkpoint.tree_size, sth.fresh_as_of
                    );
                }
                TickResult::Failed => {
                    eprintln!("Audit failed — see logs or run `status` for details.");
                    std::process::exit(1);
                }
            }
        }
        Commands::Watch { interval } => {
            let auditor = Auditor::new(
                &cli.gateway,
                storage,
                pinned_config.expect("pinned config required for watch"),
            )
            .with_signers(cli.signer)
            .with_monitor_witnesses(cli.monitor_witness)
            .with_witness_policy(policy)
            .with_max_checkpoint_age(cli.max_checkpoint_age);
            let duration = Duration::from_secs(interval);
            info!(
                "Starting watch loop for {} (interval: {}s)",
                cli.gateway, interval
            );
            loop {
                match auditor.tick().await {
                    Ok(TickResult::NoChange) => {}
                    Ok(TickResult::NewCheckpoint(sth)) => {
                        info!(
                            "New checkpoint: tree_size={}, fresh_as_of={}",
                            sth.checkpoint.tree_size, sth.fresh_as_of
                        );
                    }
                    Ok(TickResult::Failed) => {
                        error!("Audit tick failed");
                    }
                    Err(e) => {
                        error!("Audit tick error: {}", e);
                    }
                }
                tokio::time::sleep(duration).await;
            }
        }
        Commands::Status => {
            if let Some(sth) = storage.latest_checkpoint(&cli.gateway).await? {
                println!("Latest recorded checkpoint for {}", cli.gateway);
                println!("  Tree size:  {}", sth.checkpoint.tree_size);
                println!("  Fresh as of: {}", sth.fresh_as_of);
                println!("  Root hash:  {}", hex::encode(sth.checkpoint.root_hash));
            } else {
                println!("No recorded checkpoint for {}", cli.gateway);
            }

            let failures = storage.recent_failures(5).await?;
            if failures.is_empty() {
                println!("No recent failures.");
            } else {
                println!("Recent failures:");
                for f in failures {
                    println!(
                        "  [{}] {} at tree_size={:?}: {}",
                        f.detected_at, f.failure_type, f.tree_size, f.detail
                    );
                }
            }
        }
        Commands::History { limit } => {
            let sths = storage.recent_checkpoints(limit).await?;
            if sths.is_empty() {
                println!("No recorded checkpoints.");
            } else {
                println!("Recent checkpoints for {}", cli.gateway);
                for (url, sth, audited_at) in sths {
                    println!(
                        "  [{}] {} size={} ts={} root={}",
                        audited_at,
                        url,
                        sth.checkpoint.tree_size,
                        sth.fresh_as_of,
                        hex::encode(sth.checkpoint.root_hash)
                    );
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitoring_options_are_repeatable_and_global() {
        let key = witness_core::cosigner_vkey(
            "monitor",
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key(),
        );
        for args in [
            vec![
                "--signer",
                "one=https://one",
                "--signer",
                "two=https://two",
                "check",
            ],
            vec![
                "check",
                "--signer",
                "one=https://one",
                "--signer",
                "two=https://two",
            ],
        ] {
            let monitor = format!("{key}=https://monitor/path=a");
            let mut full = vec!["witness-auditor", "--gateway", "https://gateway"];
            full.extend(args);
            full.extend([
                "--monitor-witness",
                &monitor,
                "--monitor-witness",
                &monitor,
                "--witness-policy",
                "policy.json",
            ]);
            let cli = Cli::try_parse_from(full).unwrap();
            assert_eq!(cli.signer.len(), 2);
            assert_eq!(cli.monitor_witness.len(), 2);
            assert_eq!(cli.witness_policy.as_deref(), Some("policy.json"));
        }
    }

    #[test]
    fn missing_pinned_config_is_rejected_before_auditor_construction() {
        let error = load_required_pinned_config(None).unwrap_err().to_string();
        assert!(error.contains("--network-config PATH is required"));
    }

    #[test]
    fn invalid_pinned_config_is_rejected_before_auditor_construction() {
        let path = std::env::temp_dir().join(format!(
            "witness-auditor-invalid-config-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        std::fs::write(
            &path,
            r#"{"id":"","key_epoch":1,"log":{"origin":"","public_key":""},"witnesses":[],"threshold":0}"#,
        )
        .unwrap();

        let error = load_required_pinned_config(path.to_str())
            .unwrap_err()
            .to_string();
        assert!(error.contains("Invalid network config"));

        std::fs::remove_file(path).unwrap();
    }
}
