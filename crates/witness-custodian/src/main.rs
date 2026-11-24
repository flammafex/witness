//! `witness-custodian`: import, preserve, and renew Witness evidence records.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use der::{Decode, Encode};
use serde::de::DeserializeOwned;
use witness_custodian::{
    Custodian, ImportOutcome, OperatorFetch, RenewOptions, RenewalStatus, DEFAULT_MARGIN_DAYS,
};
use witness_evidence::{Digest, EvidenceSources, TrustPolicy};
use x509_cert::Certificate;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Custodian-owned SQLite database.
    #[arg(long)]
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
        #[arg(long, required = true, num_args = 1.., value_name = "PEM")]
        tsa_trust: Vec<PathBuf>,
        /// Independently pinned Witness network config.
        #[arg(long, value_name = "PIN.json")]
        network_config: PathBuf,
        /// Independently supplied key history to use instead of the package's.
        #[arg(long, value_name = "FILE")]
        key_history: Option<PathBuf>,
    },
    /// List current tip times, expirations and deadlines (Unix seconds, 90-day margin).
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Renew due records under the configured TSA and CRL sources.
    Renew {
        #[arg(long, value_name = "URL")]
        tsa_url: String,
        /// Trusted roots for both existing records and the renewal TSA.
        #[arg(long, required = true, num_args = 1.., value_name = "PEM")]
        tsa_trust: Vec<PathBuf>,
        /// Untrusted intermediates for building the renewal TSA's path.
        #[arg(long, value_name = "PEM")]
        tsa_intermediates: Vec<PathBuf>,
        /// Operator-configured URLs for complete CRLs.
        #[arg(long, required = true, num_args = 1.., value_name = "URL")]
        tsa_crl_url: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MARGIN_DAYS)]
        margin_days: u64,
        /// Consider every stored record instead of only those due.
        #[arg(long)]
        all: bool,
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

#[tokio::main]
async fn main() -> Result<()> {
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
        Command::Status { json } => {
            let statuses = custodian.status().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&statuses)?);
            } else {
                println!(
                    "SHA-256  DOCUMENT GEN TIME  RECEIPT GEN TIME  EXPIRES  DUE (Unix seconds)"
                );
                for status in statuses {
                    println!(
                        "{}  {}  {}  {}  {}",
                        status.hash,
                        status.tip_gen_time,
                        status.receipt_tip_gen_time,
                        status.expires_at,
                        status.due_at
                    );
                }
            }
        }
        Command::Renew {
            tsa_url,
            tsa_trust,
            tsa_intermediates,
            tsa_crl_url,
            margin_days,
            all,
        } => {
            let intermediates = read_intermediates(&tsa_intermediates)?;
            let policy = TrustPolicy::from_pem_or_der(&read_all(&tsa_trust)?)
                .context("load TSA trust anchors")?
                .with_intermediates(intermediates.clone());
            let sources = EvidenceSources {
                intermediates,
                crl_urls: tsa_crl_url,
            };
            let fetch = OperatorFetch::new(&tsa_url, &sources.crl_urls)?;
            let options = RenewOptions {
                tsa_url: &tsa_url,
                policy: &policy,
                sources: &sources,
                margin_days,
                all,
            };
            let outcomes = custodian.renew(&options, &fetch, now).await?;
            if outcomes.is_empty() {
                println!("No records due for renewal.");
            }
            let mut failures = 0usize;
            for outcome in outcomes {
                let tip = hex::encode(outcome.previous_tip);
                match outcome.status {
                    RenewalStatus::Renewed { records } => {
                        println!("{tip}: renewed {records} record(s)")
                    }
                    RenewalStatus::Pending { reason } => println!("{tip}: pending: {reason}"),
                    RenewalStatus::Conflict => {
                        eprintln!(
                            "{tip}: records changed concurrently; no updates committed; retry"
                        );
                        failures += 1;
                    }
                    RenewalStatus::Failed { reason } => {
                        eprintln!("{tip}: renewal refused: {reason}");
                        failures += 1;
                    }
                }
            }
            ensure!(failures == 0, "{failures} renewal group(s) did not commit");
        }
        Command::Export { hash, out } => {
            custodian.export(hash, &out).await?;
        }
    }
    Ok(())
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
