//! `witness-custodian`: import, preserve, and renew Witness evidence records.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use der::{Decode, Encode};
use serde::de::DeserializeOwned;
use witness_custodian::{
    Custodian, ImportOutcome, OperatorFetch, PassSummary, RenewOptions, RenewalOutcome,
    RenewalStatus, DEFAULT_MARGIN_DAYS,
};
use witness_evidence::{Digest, EvidenceSources, TrustPolicy};
use x509_cert::Certificate;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Custodian-owned SQLite database.
    #[arg(long, env = "WITNESS_CUSTODIAN_DATABASE")]
    database: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify and import a package under independent TSA and Witness trust.
    Import {
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
        /// Independently trusted TSA root certificates.
        #[arg(
            long,
            env = "WITNESS_CUSTODIAN_TSA_TRUST",
            required = true,
            num_args = 1..,
            value_delimiter = ',',
            value_name = "PEM"
        )]
        tsa_trust: Vec<PathBuf>,
        /// Independently pinned Witness network config.
        #[arg(
            long,
            env = "WITNESS_CUSTODIAN_NETWORK_CONFIG",
            value_name = "PIN.json"
        )]
        network_config: PathBuf,
        /// Independently supplied key history to use instead of the package's.
        #[arg(long, value_name = "FILE")]
        key_history: Option<PathBuf>,
    },
    /// List each record's tip times, expiry, due time, and state
    /// (ok, due, overdue, expired). Times are Unix seconds.
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long, env = "WITNESS_CUSTODIAN_MARGIN_DAYS", default_value_t = DEFAULT_MARGIN_DAYS)]
        margin_days: u64,
    },
    /// Renew due records once. Exits non-zero if a renewal failed or a record
    /// is overdue or expired.
    Renew {
        #[command(flatten)]
        renewal: RenewalArgs,
        /// Consider every stored record instead of only those due.
        #[arg(long)]
        all: bool,
    },
    /// Keep renewing due records, one pass per interval, until stopped.
    Watch {
        #[command(flatten)]
        renewal: RenewalArgs,
        /// Seconds between renewal passes.
        #[arg(
            long,
            env = "WITNESS_CUSTODIAN_INTERVAL_SECS",
            default_value_t = 3600,
            value_parser = clap::value_parser!(u64).range(60..)
        )]
        interval_secs: u64,
    },
    /// Export both records and the original receipt files for offline verification.
    Export {
        /// The document SHA-256 in hex.
        #[arg(long, value_parser = parse_hash)]
        hash: Digest,
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
}

#[derive(Args)]
struct RenewalArgs {
    #[arg(long, env = "WITNESS_CUSTODIAN_TSA_URL", value_name = "URL")]
    tsa_url: String,
    /// Trusted roots for both existing records and the renewal TSA.
    #[arg(
        long,
        env = "WITNESS_CUSTODIAN_TSA_TRUST",
        required = true,
        num_args = 1..,
        value_delimiter = ',',
        value_name = "PEM"
    )]
    tsa_trust: Vec<PathBuf>,
    /// Untrusted intermediates for building the renewal TSA's path.
    #[arg(
        long,
        env = "WITNESS_CUSTODIAN_TSA_INTERMEDIATES",
        value_delimiter = ',',
        value_name = "PEM"
    )]
    tsa_intermediates: Vec<PathBuf>,
    /// Operator-configured URLs for complete CRLs.
    #[arg(
        long,
        env = "WITNESS_CUSTODIAN_TSA_CRL_URLS",
        required = true,
        num_args = 1..,
        value_delimiter = ',',
        value_name = "URL"
    )]
    tsa_crl_url: Vec<String>,
    #[arg(long, env = "WITNESS_CUSTODIAN_MARGIN_DAYS", default_value_t = DEFAULT_MARGIN_DAYS)]
    margin_days: u64,
}

/// Configuration loaded once from `RenewalArgs`.
struct Renewal {
    tsa_url: String,
    policy: TrustPolicy,
    sources: EvidenceSources,
    fetch: OperatorFetch,
    margin_days: u64,
}

impl Renewal {
    fn load(args: RenewalArgs) -> Result<Self> {
        let intermediates = read_intermediates(&args.tsa_intermediates)?;
        let policy = TrustPolicy::from_pem_or_der(&read_all(&args.tsa_trust)?)
            .context("load TSA trust anchors")?
            .with_intermediates(intermediates.clone());
        let sources = EvidenceSources {
            intermediates,
            crl_urls: args.tsa_crl_url,
        };
        let fetch = OperatorFetch::new(&args.tsa_url, &sources.crl_urls)?;
        Ok(Self {
            tsa_url: args.tsa_url,
            policy,
            sources,
            fetch,
            margin_days: args.margin_days,
        })
    }

    fn options(&self, all: bool) -> RenewOptions<'_> {
        RenewOptions {
            tsa_url: &self.tsa_url,
            policy: &self.policy,
            sources: &self.sources,
            margin_days: self.margin_days,
            all,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let custodian = Custodian::open(&cli.database).await?;
    match cli.command {
        Command::Import {
            package,
            tsa_trust,
            network_config,
            key_history,
        } => {
            let policy = TrustPolicy::from_pem_or_der(&read_all(&tsa_trust)?)
                .context("load TSA trust anchors")?;
            let outcome = custodian
                .import(
                    read_json(&package)?,
                    &policy,
                    &read_json(&network_config)?,
                    key_history.as_deref().map(read_json).transpose()?,
                    now()?,
                )
                .await?;
            println!(
                "{}",
                match outcome {
                    ImportOutcome::Imported => "Imported evidence package.",
                    ImportOutcome::AlreadyPresent => "Evidence package already present.",
                    ImportOutcome::Extended => "Imported verified extensions to existing records.",
                    ImportOutcome::KeptExisting =>
                        "Kept existing records; import is not an extension.",
                }
            );
        }
        Command::Status { json, margin_days } => {
            let statuses = custodian.status_at(now()?, margin_days).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&statuses)?);
            } else {
                println!("SHA-256  DOCUMENT GEN TIME  RECEIPT GEN TIME  EXPIRES  DUE  STATE");
                for status in statuses {
                    println!(
                        "{}  {}  {}  {}  {}  {}",
                        status.hash,
                        status.tip_gen_time,
                        status.receipt_tip_gen_time,
                        status.expires_at,
                        status.due_at,
                        serde_json::to_value(status.state)?
                            .as_str()
                            .unwrap_or_default()
                    );
                }
            }
        }
        Command::Renew { renewal, all } => {
            let renewal = Renewal::load(renewal)?;
            let (outcomes, summary) = custodian
                .renewal_pass(&renewal.options(all), &renewal.fetch, now)
                .await?;
            if outcomes.is_empty() {
                println!("No records due for renewal.");
            }
            for outcome in &outcomes {
                println!("{}", describe(outcome));
            }
            println!("{}", summarize(&summary));
            ensure!(
                !summary.needs_attention(),
                "renewal needs attention: {} failed, {} overdue, {} expired",
                summary.failed,
                summary.overdue,
                summary.expired
            );
        }
        Command::Watch {
            renewal,
            interval_secs,
        } => watch(&custodian, Renewal::load(renewal)?, interval_secs).await?,
        Command::Export { hash, out } => {
            custodian.export(hash, &out).await?;
        }
    }
    Ok(())
}

/// Run renewal passes until SIGINT or SIGTERM. A failed renewal is logged and
/// retried on the next pass; only database errors stop the loop.
async fn watch(custodian: &Custodian, renewal: Renewal, interval_secs: u64) -> Result<()> {
    let options = renewal.options(false);
    let interval = Duration::from_secs(interval_secs);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    tracing::info!(interval_secs, "Starting renewal watch");
    loop {
        let (outcomes, summary) = custodian
            .renewal_pass(&options, &renewal.fetch, now)
            .await
            .context("renewal pass")?;
        for outcome in &outcomes {
            match outcome.status {
                RenewalStatus::Renewed { .. } => tracing::info!("{}", describe(outcome)),
                RenewalStatus::Pending { .. } => tracing::warn!("{}", describe(outcome)),
                RenewalStatus::Conflict | RenewalStatus::Failed { .. } => {
                    tracing::error!("{}", describe(outcome))
                }
            }
        }
        if summary.needs_attention() {
            tracing::error!("{}", summarize(&summary));
        } else {
            tracing::info!("{}", summarize(&summary));
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = &mut shutdown => {
                tracing::info!("Stopping renewal watch");
                return Ok(());
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn describe(outcome: &RenewalOutcome) -> String {
    let tip = hex::encode(outcome.previous_tip);
    match &outcome.status {
        RenewalStatus::Renewed { records } => format!("{tip}: renewed {records} record(s)"),
        RenewalStatus::Pending { reason } => format!("{tip}: pending: {reason}"),
        RenewalStatus::Conflict => {
            format!("{tip}: records changed concurrently; no updates committed; retry")
        }
        RenewalStatus::Failed { reason } => format!("{tip}: renewal refused: {reason}"),
    }
}

fn summarize(summary: &PassSummary) -> String {
    format!(
        "Renewal pass: {} renewed, {} pending, {} failed; records due {}, overdue {}, expired {}; next due {}",
        summary.renewed,
        summary.pending,
        summary.failed,
        summary.due,
        summary.overdue,
        summary.expired,
        summary
            .next_due_at
            .map_or_else(|| "none".to_owned(), |at| at.to_string())
    )
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn parse_hash(value: &str) -> Result<Digest, String> {
    let mut hash = [0; 32];
    hex::decode_to_slice(value, &mut hash)
        .map_err(|_| "expected a 64-character hexadecimal SHA-256 hash".to_owned())?;
    Ok(hash)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn read_all(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    paths.iter().map(|path| read(path)).collect()
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&read(path)?).with_context(|| format!("parse {}", path.display()))
}

fn read_intermediates(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    for path in paths {
        let bytes = read(path)?;
        let parsed = if bytes.trim_ascii_start().starts_with(b"-----BEGIN ") {
            Certificate::load_pem_chain(bytes.trim_ascii())
        } else {
            Certificate::from_der(&bytes).map(|cert| vec![cert])
        }
        .with_context(|| format!("parse intermediate certificate(s) from {}", path.display()))?;
        if parsed.is_empty() {
            bail!("no intermediate certificates in {}", path.display());
        }
        for cert in parsed {
            certs.push(cert.to_der()?);
        }
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The only test in this binary that touches the environment.
    #[test]
    fn watch_reads_every_setting_from_the_environment() {
        for (name, value) in [
            ("WITNESS_CUSTODIAN_DATABASE", "/data/custodian.db"),
            ("WITNESS_CUSTODIAN_TSA_URL", "https://tsa.example/"),
            ("WITNESS_CUSTODIAN_TSA_TRUST", "/config/a.pem,/config/b.pem"),
            ("WITNESS_CUSTODIAN_TSA_INTERMEDIATES", "/config/i.pem"),
            (
                "WITNESS_CUSTODIAN_TSA_CRL_URLS",
                "https://tsa.example/a.crl,https://tsa.example/b.crl",
            ),
            ("WITNESS_CUSTODIAN_MARGIN_DAYS", "30"),
            ("WITNESS_CUSTODIAN_INTERVAL_SECS", "600"),
        ] {
            std::env::set_var(name, value);
        }
        let cli = Cli::try_parse_from(["witness-custodian", "watch"]).unwrap();
        assert_eq!(cli.database, PathBuf::from("/data/custodian.db"));
        let Command::Watch {
            renewal,
            interval_secs,
        } = cli.command
        else {
            panic!("expected watch");
        };
        assert_eq!(interval_secs, 600);
        assert_eq!(renewal.tsa_url, "https://tsa.example/");
        assert_eq!(
            renewal.tsa_trust,
            [
                PathBuf::from("/config/a.pem"),
                PathBuf::from("/config/b.pem")
            ]
        );
        assert_eq!(renewal.tsa_intermediates, [PathBuf::from("/config/i.pem")]);
        assert_eq!(
            renewal.tsa_crl_url,
            ["https://tsa.example/a.crl", "https://tsa.example/b.crl"]
        );
        assert_eq!(renewal.margin_days, 30);

        // Intervals under a minute are refused.
        std::env::set_var("WITNESS_CUSTODIAN_INTERVAL_SECS", "59");
        assert!(Cli::try_parse_from(["witness-custodian", "watch"]).is_err());
    }
}
