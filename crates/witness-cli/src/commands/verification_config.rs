use anyhow::{Context, Result};
use clap::Args;
use std::fs;
use witness_client::{
    Error, KeyHistory, NetworkVerificationConfig, VerifiedKeyHistory, WitnessClient,
};
use witness_core::{TransitionReason, WitnessError};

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

#[derive(Args)]
pub struct HistorySource {
    /// Key history JSON file (omit to check the gateway for key history)
    #[arg(long = "key-history")]
    path: Option<String>,
}

pub(super) struct ResolvedHistory {
    pub history: VerifiedKeyHistory,
    checked: bool,
}

impl ResolvedHistory {
    pub fn status(&self) -> &'static str {
        if self.checked {
            "verified"
        } else {
            "unchecked"
        }
    }
}

impl HistorySource {
    pub(super) async fn resolve(
        &self,
        gateway: &str,
        pin: &NetworkVerificationConfig,
        epochs: &[u64],
        output: &str,
    ) -> Result<ResolvedHistory> {
        let raw = if self.path.is_some() {
            self.load(gateway).await?
        } else {
            match fetch_history(gateway).await {
                Ok(raw) => raw,
                Err(Error::Transport(_) | Error::NotFound(_))
                    if epochs.iter().all(|&epoch| epoch == pin.key_epoch) =>
                {
                    let history = KeyHistory::single(pin.clone()).verify(pin)?;
                    if output == "text" {
                        eprintln!(
                            "Warning: key history unchecked (/v1/key-history unavailable); \
                             using pinned keys without checking for compromise retirement."
                        );
                    }
                    return Ok(ResolvedHistory {
                        history,
                        checked: false,
                    });
                }
                Err(error) => return Err(error).context("Failed to fetch /v1/key-history"),
            }
        };
        Ok(ResolvedHistory {
            history: raw.verify(pin).context("Key history verification failed")?,
            checked: true,
        })
    }

    pub async fn load(&self, gateway: &str) -> Result<KeyHistory> {
        if let Some(path) = &self.path {
            let content = fs::read_to_string(path)
                .with_context(|| format!("Failed to read key history: {path}"))?;
            serde_json::from_str(&content)
                .with_context(|| format!("Failed to parse key history: {path}"))
        } else {
            fetch_history(gateway)
                .await
                .context("Failed to fetch /v1/key-history")
        }
    }
}

async fn fetch_history(gateway: &str) -> witness_client::Result<KeyHistory> {
    WitnessClient::new(gateway)?.key_history().await
}

pub fn checkpoint_config(
    history: &VerifiedKeyHistory,
    epoch: u64,
) -> Result<&NetworkVerificationConfig> {
    if history
        .retirement(epoch)
        .is_some_and(|r| r.reason == TransitionReason::Compromise)
    {
        return Err(WitnessError::EpochCompromised { epoch }.into());
    }
    Ok(history
        .config_for_epoch(epoch)
        .ok_or(WitnessError::UnknownKeyEpoch(epoch))?)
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
