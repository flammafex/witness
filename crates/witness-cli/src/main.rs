mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};

use commands::{
    evidence, get, keys, log, timestamp, verify, verify_proof, HistorySource, VerificationTrust,
};

#[derive(Parser)]
#[command(name = "witness")]
#[command(about = "Witness timestamping CLI", long_about = None)]
#[command(version)]
struct Cli {
    /// Gateway URL
    #[arg(
        short,
        long,
        default_value = "http://localhost:8080",
        env = "WITNESS_GATEWAY"
    )]
    gateway: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Submit a file or hash for a timestamp receipt (returns the existing job for a known hash)
    Attest {
        /// File path to attest (will compute SHA-256)
        #[arg(short, long, conflicts_with = "hash")]
        file: Option<String>,

        /// Hash to attest (hex encoded SHA-256)
        #[arg(long, conflicts_with = "file")]
        hash: Option<String>,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,

        /// Save attestation job snapshot to file
        #[arg(short, long)]
        save: Option<String>,
    },

    /// Get attestation job status by hash
    Status {
        /// Hash to look up (hex encoded SHA-256)
        hash: String,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },

    /// Export portable timestamp evidence for a confirmed receipt
    Evidence {
        #[command(subcommand)]
        command: evidence::EvidenceCommands,
    },

    /// Verify a signed attestation
    #[command(group(clap::ArgGroup::new("receipt_trust")
        .required(true)
        .args(["network_config", "trust_gateway"])))]
    Verify {
        /// Path to attestation JSON file
        file: String,

        #[command(flatten)]
        trust: VerificationTrust,

        #[command(flatten)]
        history: HistorySource,

        /// Expected receipt hash (hex encoded SHA-256)
        #[arg(long, conflicts_with = "data")]
        hash: Option<String>,

        /// Verify that the receipt covers the SHA-256 of this data file
        #[arg(long, conflicts_with = "hash")]
        data: Option<String>,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },

    /// Show gateway configuration
    Config {},

    /// Inspect and authenticate key epochs
    Keys {
        #[command(subcommand)]
        command: keys::KeysCommands,
    },

    /// Fetch and check signed log checkpoints and consistency proofs
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },

    /// Verify a signed receipt and any log inclusion proof in its bundle
    #[command(group(clap::ArgGroup::new("bundle_trust")
        .required(true)
        .args(["network_config", "trust_gateway"])))]
    #[command(group(clap::ArgGroup::new("bundle_source")
        .required(true)
        .args(["bundle", "hash"])))]
    VerifyProof {
        /// Path to a proof bundle JSON file (mutually exclusive with --hash)
        #[arg(long, conflicts_with = "hash")]
        bundle: Option<String>,

        /// Hash to fetch a proof bundle for from the gateway
        #[arg(long, conflicts_with = "bundle")]
        hash: Option<String>,

        #[command(flatten)]
        trust: VerificationTrust,

        #[command(flatten)]
        history: HistorySource,

        #[command(flatten)]
        inclusion: verify_proof::InclusionPolicy,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },
}

#[derive(Subcommand)]
enum LogCommands {
    /// Fetch the gateway's latest C2SP checkpoint
    Checkpoint {
        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,

        #[command(flatten)]
        verification: log::LogVerification,

        /// Reject a verified checkpoint older than this many seconds
        #[arg(long, value_name = "SECS", requires = "verify")]
        max_checkpoint_age: Option<u64>,
    },

    /// Fetch and (optionally) verify an RFC 9162 consistency proof
    Consistency {
        /// Smaller tree size (must match a published checkpoint)
        #[arg(long)]
        first: u64,

        /// Larger tree size (must match a published checkpoint)
        #[arg(long)]
        second: u64,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,

        #[command(flatten)]
        verification: log::LogVerification,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Attest {
            file,
            hash,
            output,
            save,
        } => {
            timestamp::run(&cli.gateway, file, hash, &output, save).await?;
        }
        Commands::Status { hash, output } => {
            get::run(&cli.gateway, &hash, &output).await?;
        }
        Commands::Evidence { command } => {
            evidence::run(&cli.gateway, command).await?;
        }
        Commands::Verify {
            file,
            trust,
            history,
            hash,
            data,
            output,
        } => {
            verify::run(
                &cli.gateway,
                &file,
                &trust,
                &history,
                hash.as_deref(),
                data.as_deref(),
                &output,
            )
            .await?;
        }
        Commands::Config {} => {
            let client = witness_client::WitnessClient::new(&cli.gateway)?;
            let config = client.public_config().await?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        Commands::Keys { command } => {
            keys::run(&cli.gateway, command).await?;
        }
        Commands::Log { command } => match command {
            LogCommands::Checkpoint {
                output,
                verification,
                max_checkpoint_age,
            } => {
                log::checkpoint(&cli.gateway, &output, &verification, max_checkpoint_age).await?;
            }
            LogCommands::Consistency {
                first,
                second,
                output,
                verification,
            } => {
                log::consistency(&cli.gateway, first, second, &output, &verification).await?;
            }
        },
        Commands::VerifyProof {
            bundle,
            hash,
            trust,
            history,
            inclusion,
            output,
        } => {
            verify_proof::run(
                &cli.gateway,
                bundle,
                hash,
                &trust,
                &history,
                &inclusion,
                &output,
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_exposes_attest_and_status_but_not_legacy_commands() {
        assert!(Cli::try_parse_from(["witness", "attest", "--hash", &"01".repeat(32)]).is_ok());
        assert!(Cli::try_parse_from(["witness", "status", &"01".repeat(32)]).is_ok());
        assert!(Cli::try_parse_from(["witness", "timestamp", "--hash", &"01".repeat(32)]).is_err());
        assert!(Cli::try_parse_from(["witness", "get", &"01".repeat(32)]).is_err());
        assert!(Cli::try_parse_from(["witness", "anchors", &"01".repeat(32)]).is_err());
    }

    #[test]
    fn legacy_freebird_option_is_unknown() {
        let result = Cli::try_parse_from([
            "witness",
            "attest",
            "--hash",
            &"01".repeat(32),
            "--freebird-token",
            "token.json",
        ]);
        let error = match result {
            Ok(_) => panic!("legacy option should be rejected"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("unexpected argument '--freebird-token'"));
    }

    #[test]
    fn verify_requires_exactly_one_trust_source_and_at_most_one_expected_digest() {
        let base = ["witness", "verify", "receipt.json"];
        let parse =
            |args: &[&str]| Cli::try_parse_from(base.into_iter().chain(args.iter().copied()));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--network-config", "pin.json"]).is_ok());
        assert!(parse(&["--trust-gateway"]).is_ok());
        assert!(parse(&["--network-config", "pin.json", "--trust-gateway"]).is_err());
        assert!(parse(&["--trust-gateway", "--hash", "00", "--data", "file"]).is_err());
    }

    #[test]
    fn log_verification_requires_an_explicit_trust_source() {
        for command in [
            vec!["witness", "log", "checkpoint"],
            vec![
                "witness",
                "log",
                "consistency",
                "--first",
                "1",
                "--second",
                "2",
            ],
        ] {
            let parse = |args: &[&str]| {
                Cli::try_parse_from(command.iter().copied().chain(args.iter().copied()))
            };
            assert!(parse(&[]).is_ok());
            assert!(parse(&["--verify"]).is_err());
            assert!(parse(&["--verify", "--network-config", "pin.json"]).is_ok());
            assert!(parse(&["--verify", "--trust-gateway"]).is_ok());
            assert!(parse(&["--witness-policy", "policy.json"]).is_err());
            assert!(parse(&[
                "--verify",
                "--trust-gateway",
                "--witness-policy",
                "policy.json"
            ])
            .is_ok());
            assert!(parse(&[
                "--verify",
                "--network-config",
                "pin.json",
                "--trust-gateway"
            ])
            .is_err());
        }
        assert!(Cli::try_parse_from(["witness", "log", "sth"]).is_err());
        assert!(Cli::try_parse_from(["witness", "keys", "vkeys"]).is_err());
        assert!(
            Cli::try_parse_from(["witness", "keys", "vkeys", "--network-config", "pin.json"])
                .is_ok()
        );
    }
}
