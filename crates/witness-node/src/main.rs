mod checkpoint;
mod clock;
mod config;
mod server;
#[cfg(test)]
mod test_support;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use witness_core::{KeyTransitionBody, WitnessSignature};

use clock::Clock;
use config::WitnessNodeConfig;
use server::WitnessServer;

#[derive(Parser, Debug)]
#[command(name = "witness-node")]
#[command(about = "Witness node for signing attestations", long_about = None)]
struct Args {
    /// Path to witness configuration file
    #[arg(short, long, global = true, default_value = "witness.json")]
    config: PathBuf,

    /// HTTP port to listen on
    #[arg(short, long)]
    port: Option<u16>,

    /// Host/interface to bind to (default from config, usually 127.0.0.1)
    #[arg(long)]
    host: Option<String>,

    /// Generate a new keypair and exit
    #[arg(long)]
    generate_key: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign a key transition body and print the signature as JSON
    SignKeyTransition {
        /// Path to the JSON key transition body
        #[arg(long)]
        body: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "witness_node=info,tower_http=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();

    // Handle key generation
    if args.generate_key {
        let (signing_key, verifying_key) = witness_core::generate_keypair();

        println!("Generated new Ed25519 keypair:");
        println!(
            "Public key:  {}",
            witness_core::encode_public_key(&verifying_key)
        );
        println!("Private key: {}", hex::encode(signing_key.to_bytes()));
        println!("\nStore the private key securely in your witness configuration.");
        println!("Share the public key with the network coordinator.");
        println!("\nIn your witness config, set:");
        println!("  \"signature_scheme\": \"ed25519\"");
        return Ok(());
    }

    // Load configuration
    let config = WitnessNodeConfig::load(&args.config)?;
    if let Some(Command::SignKeyTransition { body }) = args.command {
        return write_key_transition_signature(&config, &body, std::io::stdout().lock());
    }
    let port = args.port.unwrap_or(config.port);
    let host = args.host.unwrap_or_else(|| config.host.clone());
    let server = WitnessServer::new(config)?;

    server.run(&host, port).await?;

    Ok(())
}

fn write_key_transition_signature(
    config: &WitnessNodeConfig,
    path: &Path,
    mut output: impl Write,
) -> Result<()> {
    let clock = Clock::new(config.require_clock_sync, config.clock_recovery_secs);
    let input = std::fs::read(path)
        .with_context(|| format!("Failed to read key transition body {}", path.display()))?;
    let body: KeyTransitionBody =
        serde_json::from_slice(&input).context("Invalid key transition body JSON")?;
    let signing_key = config.ed25519_signing_key()?;
    let signed_at = clock.signing_time().context("Clock is unhealthy")?;
    let signature = WitnessSignature {
        witness_id: config.id.clone(),
        signed_at,
        signature: witness_core::sign_key_transition(&body, signed_at, &signing_key)?,
    };
    serde_json::to_writer(&mut output, &signature)?;
    writeln!(output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{write_private, TestDir};
    use ed25519_dalek::Signature;
    use witness_core::{KeySet, TransitionReason, VerificationWitnessInfo};

    #[test]
    fn bls_option_is_unknown() {
        let error = Args::try_parse_from(["witness-node", "--bls"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn valid_cli_controls_are_accepted() {
        let args = Args::try_parse_from([
            "witness-node",
            "--config",
            "node.json",
            "--port",
            "4000",
            "--host",
            "127.0.0.1",
            "--generate-key",
        ])
        .unwrap();

        assert_eq!(args.config, PathBuf::from("node.json"));
        assert_eq!(args.port, Some(4000));
        assert_eq!(args.host.as_deref(), Some("127.0.0.1"));
        assert!(args.generate_key);
    }

    #[test]
    fn key_transition_command_writes_verifiable_signature_json() {
        let args = Args::try_parse_from([
            "witness-node",
            "sign-key-transition",
            "--body",
            "body.json",
            "--config",
            "node.json",
        ])
        .unwrap();
        assert_eq!(args.config, PathBuf::from("node.json"));
        assert!(
            matches!(args.command, Some(Command::SignKeyTransition { body }) if body == Path::new("body.json"))
        );

        let dir = TestDir::new();
        let config_path = dir.path().join("node.json");
        let log_key = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .as_bytes(),
        );
        let json = serde_json::json!({
            "id": "witness-1",
            "private_key": hex::encode([7; 32]),
            "network_id": "test-net",
            "key_epoch": 1,
            "checkpoint_state_path": "checkpoint.json",
            "log_origin": "test.example/log",
            "log_public_key": log_key,
            "signing_auth_token": "test-token",
        });
        write_private(&config_path, &serde_json::to_vec(&json).unwrap());
        let config = WitnessNodeConfig::load(&config_path).unwrap();
        let body = KeyTransitionBody {
            network_id: config.network_id.clone(),
            from_epoch: 1,
            from_key_set_digest: [2; 32],
            to: KeySet {
                key_epoch: 2,
                witnesses: vec![VerificationWitnessInfo {
                    id: config.id.clone(),
                    pubkey: config.public_key(),
                }],
                threshold: 1,
                log_public_key: log_key,
            },
            effective_at: 1,
            reason: TransitionReason::Routine,
            final_checkpoint: None,
        };
        let body_path = dir.path().join("body.json");
        write_private(&body_path, &serde_json::to_vec(&body).unwrap());

        let mut output = Vec::new();
        write_key_transition_signature(&config, &body_path, &mut output).unwrap();
        let signed: WitnessSignature = serde_json::from_slice(&output).unwrap();
        assert_eq!(signed.witness_id, config.id);
        let key = config.ed25519_verifying_key().unwrap();
        let sig = Signature::from_slice(&signed.signature).unwrap();
        let message = witness_core::key_transition_message(&body, signed.signed_at).unwrap();
        key.verify_strict(&message, &sig).unwrap();
        let invalid_message =
            witness_core::key_transition_message(&body, signed.signed_at + 1).unwrap();
        assert!(key.verify_strict(&invalid_message, &sig).is_err());
    }
}
