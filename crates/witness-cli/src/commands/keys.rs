use anyhow::Result;
use clap::Subcommand;

use super::verification_config::{load_network_config, HistorySource};

#[derive(Subcommand)]
pub enum KeysCommands {
    /// Print the log and signer C2SP verifier keys
    Vkeys {
        #[arg(long)]
        network_config: String,
    },
    /// Verify the key history against an independent pin
    Verify {
        #[arg(long)]
        network_config: String,

        #[command(flatten)]
        history: HistorySource,
    },
    /// Print the canonical key-set digest for a verification config
    Digest {
        #[arg(long)]
        network_config: String,
    },
}

pub async fn run(gateway: &str, command: KeysCommands) -> Result<()> {
    match command {
        KeysCommands::Vkeys { network_config } => {
            let config = load_network_config(&network_config)?;
            config.validate()?;
            println!(
                "{}",
                witness_core::log_vkey(
                    &config.log.origin,
                    &witness_core::decode_public_key(&config.log.public_key)?
                )
            );
            for signer in &config.witnesses {
                println!(
                    "{}",
                    witness_core::cosigner_vkey(
                        &signer.id,
                        &witness_core::decode_public_key(&signer.pubkey)?
                    )
                );
            }
        }
        KeysCommands::Verify {
            network_config,
            history,
        } => {
            let pin = load_network_config(&network_config)?;
            let raw = history.load(gateway).await?;
            let verified = raw.verify(&pin)?;
            let epochs = std::iter::once(raw.genesis.key_epoch)
                .chain(raw.transitions.iter().map(|t| t.body.to.key_epoch))
                .map(|epoch| epoch.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!("Verified epochs: {epochs}");
            println!("Current epoch: {}", verified.current().key_epoch);
        }
        KeysCommands::Digest { network_config } => {
            let config = load_network_config(&network_config)?;
            config.validate()?;
            println!("{}", hex::encode(witness_core::key_set_digest(&config)?));
        }
    }
    Ok(())
}
