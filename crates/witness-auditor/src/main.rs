use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::Path;
use std::time::Duration;
use tracing::{error, info};
use tracing_subscriber::{filter::LevelFilter, EnvFilter};
use witness_auditor::{audit, storage};
use witness_core::NetworkVerificationConfig;

use audit::{Auditor, SignerEndpoint, TickResult, DEFAULT_MAX_CHECKPOINT_AGE_SECS};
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

    /// Show the latest recorded STH and recent failures
    Status,

    /// Show recent recorded STHs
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

    match cli.command {
        Commands::Check => {
            let auditor = Auditor::new(
                &cli.gateway,
                storage,
                pinned_config.expect("pinned config required for check"),
            )
            .with_signers(cli.signer)
            .with_max_checkpoint_age(cli.max_checkpoint_age);
            match auditor.tick().await? {
                TickResult::NoChange => {
                    println!("No change — latest STH matches stored state.");
                }
                TickResult::NewSth(sth) => {
                    println!(
                        "New STH accepted: tree_size={}, timestamp={}",
                        sth.tree_head.tree_size, sth.tree_head.timestamp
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
            .with_max_checkpoint_age(cli.max_checkpoint_age);
            let duration = Duration::from_secs(interval);
            info!(
                "Starting watch loop for {} (interval: {}s)",
                cli.gateway, interval
            );
            loop {
                match auditor.tick().await {
                    Ok(TickResult::NoChange) => {}
                    Ok(TickResult::NewSth(sth)) => {
                        info!(
                            "New STH: tree_size={}, timestamp={}",
                            sth.tree_head.tree_size, sth.tree_head.timestamp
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
            if let Some(sth) = storage.latest_sth(&cli.gateway).await? {
                println!("Latest recorded STH for {}", cli.gateway);
                println!("  Tree size:  {}", sth.tree_head.tree_size);
                println!("  Timestamp:  {}", sth.tree_head.timestamp);
                println!("  Root hash:  {}", hex::encode(sth.tree_head.root_hash));
            } else {
                println!("No recorded STH for {}", cli.gateway);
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
            let sths = storage.recent_sths(limit).await?;
            if sths.is_empty() {
                println!("No recorded STHs.");
            } else {
                println!("Recent STHs for {}", cli.gateway);
                for (url, sth, audited_at) in sths {
                    println!(
                        "  [{}] {} size={} ts={} root={}",
                        audited_at,
                        url,
                        sth.tree_head.tree_size,
                        sth.tree_head.timestamp,
                        hex::encode(sth.tree_head.root_hash)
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
            r#"{"id":"","key_epoch":1,"witnesses":[],"threshold":0}"#,
        )
        .unwrap();

        let error = load_required_pinned_config(path.to_str())
            .unwrap_err()
            .to_string();
        assert!(error.contains("Invalid network config"));

        std::fs::remove_file(path).unwrap();
    }
}
