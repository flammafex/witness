use crate::{
    client::GatewayClient,
    storage::{unix_now, FailureType, Storage},
};
use anyhow::Result;
use reqwest::Url;
use std::str::FromStr;
use witness_core::{
    checkpoint_extends, checkpoints_conflict, cosigner_vkey, decode_public_key, note::Vkey,
    verify_checkpoint, verify_log_consistency, verify_witness_checkpoint,
    NetworkVerificationConfig, VerifiedCheckpoint, VerifiedKeyHistory, WitnessPolicy,
};

pub const DEFAULT_MAX_CHECKPOINT_AGE_SECS: u64 = 3600;

#[derive(Debug, Clone)]
pub struct SignerEndpoint {
    id: String,
    base_url: Url,
}

fn endpoint(value: &str) -> Result<(String, Url)> {
    let (id, url) = value
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("expected ID=URL"))?;
    anyhow::ensure!(!id.is_empty(), "empty identity");
    let url = Url::parse(url)?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "expected HTTP(S) base URL without credentials, query or fragment"
    );
    Ok((id.into(), url))
}

impl FromStr for SignerEndpoint {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        let (id, base_url) = endpoint(value)?;
        Ok(Self { id, base_url })
    }
}

#[derive(Debug, Clone)]
pub struct MonitorWitness {
    vkey: Vkey,
    base_url: Url,
}

impl FromStr for MonitorWitness {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        // Vkeys contain base64 padding; URLs can also contain '=' in paths.
        let separator = value
            .find("=http")
            .ok_or_else(|| anyhow::anyhow!("expected VKEY=URL"))?;
        let (key, rest) = value.split_at(separator);
        let url = &rest[1..];
        let (_, base_url) = endpoint(&format!("witness={url}"))?;
        Ok(Self {
            vkey: Vkey::parse(key)?,
            base_url,
        })
    }
}

pub enum TickResult {
    NoChange,
    NewCheckpoint(VerifiedCheckpoint),
    Failed,
}

pub struct Auditor {
    gateway_url: String,
    client: GatewayClient,
    storage: Storage,
    pinned_config: NetworkVerificationConfig,
    signers: Vec<SignerEndpoint>,
    monitors: Vec<MonitorWitness>,
    policy: Option<WitnessPolicy>,
    max_checkpoint_age_secs: u64,
}

impl Auditor {
    pub fn new(
        gateway_url: &str,
        storage: Storage,
        pinned_config: NetworkVerificationConfig,
    ) -> Self {
        Self {
            gateway_url: gateway_url.into(),
            client: GatewayClient::new(gateway_url),
            storage,
            pinned_config,
            signers: vec![],
            monitors: vec![],
            policy: None,
            max_checkpoint_age_secs: DEFAULT_MAX_CHECKPOINT_AGE_SECS,
        }
    }
    pub fn with_signers(mut self, signers: Vec<SignerEndpoint>) -> Self {
        self.signers = signers;
        self
    }
    pub fn with_monitor_witnesses(mut self, monitors: Vec<MonitorWitness>) -> Self {
        self.monitors = monitors;
        self
    }
    pub fn with_witness_policy(mut self, policy: Option<WitnessPolicy>) -> Self {
        self.policy = policy;
        self
    }
    pub fn with_max_checkpoint_age(mut self, seconds: u64) -> Self {
        self.max_checkpoint_age_secs = seconds;
        self
    }
    async fn fail(
        &self,
        kind: FailureType,
        size: Option<u64>,
        detail: String,
    ) -> Result<TickResult> {
        self.storage
            .record_failure(&self.gateway_url, kind, size, &detail)
            .await?;
        Ok(TickResult::Failed)
    }
    pub async fn tick(&self) -> Result<TickResult> {
        let note = match self.client.get_latest_checkpoint().await {
            Ok(note) => note,
            Err(e) => return self.fail(FailureType::Fetch, None, format!("{e:#}")).await,
        };
        let raw = match self.client.key_history().await {
            Ok(history) => history,
            Err(e) => return self.fail(FailureType::Fetch, None, format!("{e:#}")).await,
        };
        let history = match raw.verify(&self.pinned_config) {
            Ok(history) => history,
            Err(e) => {
                return self
                    .fail(FailureType::CheckpointSignature, None, e.to_string())
                    .await
            }
        };
        let now = unix_now();
        let latest = match verify_checkpoint(&note, &history, now, self.policy.as_ref()) {
            Ok(latest) => latest,
            Err(e) => {
                return self
                    .fail(FailureType::CheckpointSignature, None, e.to_string())
                    .await
            }
        };
        let size = Some(latest.checkpoint.tree_size);
        if self.max_checkpoint_age_secs != 0
            && now.saturating_sub(latest.fresh_as_of) > self.max_checkpoint_age_secs
        {
            return self.fail(FailureType::StaleCheckpoint, size, note).await;
        }
        if !self.check_monitors(&latest, &note, &history, now).await? {
            return Ok(TickResult::Failed);
        }
        if let Some(stored) = self
            .storage
            .latest_stored_checkpoint(&self.gateway_url)
            .await?
        {
            let prev = stored.verified;
            if latest.checkpoint.tree_size < prev.checkpoint.tree_size {
                return self.fail(FailureType::TreeSizeRegression, size,
                    serde_json::json!({"previous_checkpoint":stored.note,"gateway_checkpoint":note}).to_string()).await;
            }
            if checkpoints_conflict(&prev.checkpoint, &latest.checkpoint) {
                return self.fail(FailureType::RootMismatch, size,
                    serde_json::json!({"previous_checkpoint":stored.note,"gateway_checkpoint":note}).to_string()).await;
            }
            if latest.checkpoint.tree_size == prev.checkpoint.tree_size {
                if latest.fresh_as_of <= prev.fresh_as_of {
                    return Ok(TickResult::NoChange);
                }
            } else {
                let proof = match self
                    .client
                    .get_consistency_proof(prev.checkpoint.tree_size, latest.checkpoint.tree_size)
                    .await
                {
                    Ok(proof) => proof,
                    Err(e) => return self.fail(FailureType::Fetch, size, format!("{e:#}")).await,
                };
                match verify_log_consistency(&proof, &history, now, self.policy.as_ref()) {
                    Ok((old, new))
                        if old.checkpoint == prev.checkpoint
                            && new.checkpoint == latest.checkpoint => {}
                    result => {
                        return self
                            .fail(
                                FailureType::Consistency,
                                size,
                                serde_json::json!({"error":format!("{result:?}"),
                                    "previous_checkpoint":stored.note,"gateway_checkpoint":note,
                                    "proof":proof})
                                .to_string(),
                            )
                            .await
                    }
                }
            }
        }
        self.storage
            .record_checkpoint(&self.gateway_url, &latest, &note)
            .await?;
        Ok(TickResult::NewCheckpoint(latest))
    }

    async fn check_monitors(
        &self,
        latest: &VerifiedCheckpoint,
        gateway_note: &str,
        history: &VerifiedKeyHistory,
        now: u64,
    ) -> Result<bool> {
        let mut targets: Vec<(String, Url, Option<Vkey>)> = self
            .monitors
            .iter()
            .map(|m| {
                (
                    m.vkey.name.clone(),
                    m.base_url.clone(),
                    Some(m.vkey.clone()),
                )
            })
            .collect();
        for signer in &self.signers {
            anyhow::ensure!(
                history
                    .configs_newest_first()
                    .any(|config| !history.is_compromised(config.key_epoch)
                        && config.witnesses.iter().any(|w| w.id == signer.id)),
                "unknown signer {}",
                signer.id
            );
            targets.push((signer.id.clone(), signer.base_url.clone(), None));
        }
        let mut consistent = true;
        let mut observed: Vec<(witness_core::Checkpoint, String)> = vec![];
        for (name, url, external_key) in targets {
            let note = match self
                .client
                .witness_checkpoint(url.as_str(), &latest.checkpoint.origin)
                .await
            {
                Ok(Some(note)) => note,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(%name, %e, "Could not fetch witness checkpoint");
                    continue;
                }
            };
            let authenticated = history
                .configs_newest_first()
                .filter(|c| !history.is_compromised(c.key_epoch))
                .find_map(|config| {
                    // Configured signer keys are bound to this exact epoch's
                    // log key, never combined with another epoch's signer key.
                    let key = match &external_key {
                        Some(key) => key.clone(),
                        None => {
                            let witness = config.witnesses.iter().find(|w| w.id == name)?;
                            cosigner_vkey(&witness.id, &decode_public_key(&witness.pubkey).ok()?)
                        }
                    };
                    verify_witness_checkpoint(&note, config, &key)
                        .ok()
                        .filter(|(_, timestamp)| {
                            *timestamp <= now.saturating_add(config.time_policy.max_skew_secs)
                        })
                });
            let Some((head, _)) = authenticated else {
                self.fail(
                    FailureType::SplitView,
                    Some(latest.checkpoint.tree_size),
                    serde_json::json!({"message":format!("Witness {name} failed authentication"),
                        "gateway_checkpoint":gateway_note,"witness_checkpoint":note})
                    .to_string(),
                )
                .await?;
                consistent = false;
                continue;
            };
            let peer_notes: Vec<&str> = observed
                .iter()
                .filter(|(other, _)| checkpoints_conflict(&head, other))
                .map(|(_, note)| note.as_str())
                .collect();
            let mut conflict =
                checkpoints_conflict(&head, &latest.checkpoint) || !peer_notes.is_empty();
            let mut proof_evidence = None;
            if head.tree_size != latest.checkpoint.tree_size {
                let (old, new) = if head.tree_size < latest.checkpoint.tree_size {
                    (&head, &latest.checkpoint)
                } else {
                    (&latest.checkpoint, &head)
                };
                match self
                    .client
                    .consistency_proof(old.tree_size, new.tree_size)
                    .await
                {
                    Ok(proof) => {
                        conflict |= proof.first != old.tree_size
                            || proof.second != new.tree_size
                            || !checkpoint_extends(old, new, &proof.hashes);
                        proof_evidence = Some(proof);
                    }
                    Err(e) => {
                        self.fail(
                            FailureType::UnverifiableSignerCheckpoint,
                            Some(head.tree_size),
                            serde_json::json!({"error":format!("{e:#}"),
                                "gateway_checkpoint":gateway_note,"witness_checkpoint":note})
                            .to_string(),
                        )
                        .await?;
                    }
                }
            }
            if conflict {
                self.fail(
                    FailureType::SplitView,
                    Some(head.tree_size),
                    serde_json::json!({"message":format!("Witness {name} conflicts with observed chain"),
                        "gateway_checkpoint":gateway_note,"witness_checkpoint":note,
                        "conflicting_witness_checkpoints":peer_notes,"proof":proof_evidence}).to_string(),
                )
                .await?;
                consistent = false;
            }
            observed.push((head, note));
        }
        Ok(consistent)
    }
}
