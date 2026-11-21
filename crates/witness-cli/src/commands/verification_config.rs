use anyhow::{Context, Result};
use clap::Args;
use std::fs;
use witness_client::{NetworkVerificationConfig, WitnessClient};

#[derive(Args)]
#[group(id = "verification_trust", multiple = false)]
pub struct VerificationTrust {
    /// Path to the pinned verification config JSON (operator network.json also accepted)
    #[arg(long)]
    network_config: Option<String>,

    /// Trust the verification keys and threshold supplied by the gateway
    #[arg(long)]
    trust_gateway: bool,
}

impl VerificationTrust {
    pub fn label(&self) -> &str {
        if self.trust_gateway {
            "gateway"
        } else {
            "pinned"
        }
    }

    pub async fn load(
        &self,
        gateway: &str,
        output_format: &str,
    ) -> Result<NetworkVerificationConfig> {
        match (&self.network_config, self.trust_gateway) {
            (Some(path), false) => load_network_config(path),
            (None, true) => {
                if output_format == "text" {
                    eprintln!(
                        "Warning: trusting verification keys and threshold supplied by the gateway \
                         (--trust-gateway), not an independently pinned config."
                    );
                }
                Ok(WitnessClient::new(gateway)?.network().await?)
            }
            _ => anyhow::bail!("Provide exactly one of --network-config <path> or --trust-gateway"),
        }
    }
}

pub(super) fn load_network_config(path: &str) -> Result<NetworkVerificationConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read network config: {}", path))?;
    // The verification DTO ignores operational fields in operator network.json.
    serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse network config: {}", path))
}
