mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};

use commands::{anchors, get, log, timestamp, verify, verify_proof};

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
    /// Create or retrieve the canonical attestation job for a file or hash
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

    /// Verify a signed attestation
    Verify {
        /// Path to attestation JSON file
        file: String,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },

    /// Show gateway configuration
    Config {},

    /// Show external anchor proofs for an attestation
    Anchors {
        /// Hash to look up (hex encoded SHA-256)
        hash: String,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },

    /// RFC 9162 Certificate Transparency v2 log operations
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },

    /// Verify a full proof bundle (threshold sig + batch + cross-anchors + external anchors)
    VerifyProof {
        /// Path to a proof bundle JSON file (mutually exclusive with --hash)
        #[arg(long, conflicts_with = "hash")]
        bundle: Option<String>,

        /// Hash to fetch a proof bundle for from the gateway
        #[arg(long, conflicts_with = "bundle")]
        hash: Option<String>,

        /// Path to the home network's verification config JSON (offline verification;
        /// existing operator network.json files are accepted)
        #[arg(long)]
        network_config: Option<String>,

        /// Path(s) to peer verification config JSON files for cross-anchor verification
        /// (repeatable; can be combined with --online to fall back to fetching)
        #[arg(long = "peer-config")]
        peer_config: Vec<String>,

        /// Fetch the home network config and any missing peer configs from gateways
        #[arg(long)]
        online: bool,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,
    },
}

#[derive(Subcommand)]
enum LogCommands {
    /// Fetch the gateway's latest Signed Tree Head
    Sth {
        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,

        /// Verify threshold signatures against the gateway's network config
        #[arg(long)]
        verify: bool,
    },

    /// Fetch and (optionally) verify an RFC 9162 consistency proof
    Consistency {
        /// Smaller tree size (must match a published STH)
        #[arg(long)]
        first: u64,

        /// Larger tree size (must match a published STH)
        #[arg(long)]
        second: u64,

        /// Output format: json or text
        #[arg(short, long, default_value = "text")]
        output: String,

        /// Verify the proof chain offline against the gateway's network config
        #[arg(long)]
        verify: bool,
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
        Commands::Verify { file, output } => {
            verify::run(&cli.gateway, &file, &output).await?;
        }
        Commands::Config {} => {
            let client = witness_client::WitnessClient::new(&cli.gateway)?;
            let config = client.public_config().await?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        Commands::Anchors { hash, output } => {
            anchors::run(&cli.gateway, &hash, &output).await?;
        }
        Commands::Log { command } => match command {
            LogCommands::Sth { output, verify } => {
                log::sth(&cli.gateway, &output, verify).await?;
            }
            LogCommands::Consistency {
                first,
                second,
                output,
                verify,
            } => {
                log::consistency(&cli.gateway, first, second, &output, verify).await?;
            }
        },
        Commands::VerifyProof {
            bundle,
            hash,
            network_config,
            peer_config,
            online,
            output,
        } => {
            verify_proof::run(
                &cli.gateway,
                bundle,
                hash,
                network_config,
                peer_config,
                online,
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
}
