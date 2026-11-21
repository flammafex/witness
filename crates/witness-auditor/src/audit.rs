use anyhow::Result;
use reqwest::Url;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::str::FromStr;
use tracing::{info, warn};
use witness_core::{
    checkpoint_extends, checkpoints_conflict, verify_log_consistency_with, verify_signed_tree_head,
    verify_signer_checkpoint, NetworkVerificationConfig, SignedTreeHead, SignerCheckpoint,
    TransitionReason, TreeHead, VerifiedKeyHistory, WitnessError,
};

use crate::client::GatewayClient;
use crate::storage::{unix_now, FailureType, Storage};

pub const DEFAULT_MAX_CHECKPOINT_AGE_SECS: u64 = 3600;

/// An independently configured signer ID and public HTTP(S) base URL.
#[derive(Debug, Clone)]
pub struct SignerEndpoint {
    id: String,
    base_url: Url,
}

impl FromStr for SignerEndpoint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (id, url) = value
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("expected ID=URL"))?;
        anyhow::ensure!(!id.is_empty(), "signer ID must not be empty");
        let base_url = Url::parse(url)?;
        anyhow::ensure!(
            matches!(base_url.scheme(), "http" | "https")
                && base_url.has_host()
                && base_url.username().is_empty()
                && base_url.password().is_none()
                && base_url.query().is_none()
                && base_url.fragment().is_none(),
            "signer URL must be a public HTTP(S) base URL without credentials, query or fragment"
        );
        Ok(Self {
            id: id.into(),
            base_url,
        })
    }
}

/// One audit tick result.
pub enum TickResult {
    /// Nothing new — the latest STH matches what we already have.
    NoChange,
    /// A new (or changed) STH was found and verified.
    NewSth(SignedTreeHead),
    /// The tick failed; a failure has been recorded.
    Failed,
}

/// Core auditor logic: poll a gateway, verify STH signatures and consistency
/// proofs, and persist the chain.
pub struct Auditor {
    gateway_url: String,
    client: GatewayClient,
    storage: Storage,
    pinned_config: NetworkVerificationConfig,
    signers: Vec<SignerEndpoint>,
    max_checkpoint_age_secs: u64,
}

impl Auditor {
    pub fn new(
        gateway_url: &str,
        storage: Storage,
        pinned_config: NetworkVerificationConfig,
    ) -> Self {
        let client = GatewayClient::new(gateway_url);
        Self {
            gateway_url: gateway_url.to_string(),
            client,
            storage,
            pinned_config,
            signers: Vec::new(),
            max_checkpoint_age_secs: DEFAULT_MAX_CHECKPOINT_AGE_SECS,
        }
    }

    pub fn with_signers(mut self, signers: Vec<SignerEndpoint>) -> Self {
        self.signers = signers;
        self
    }

    /// Set the checkpoint freshness limit in seconds; zero disables the check.
    pub fn with_max_checkpoint_age(mut self, seconds: u64) -> Self {
        self.max_checkpoint_age_secs = seconds;
        self
    }

    /// Perform a single audit cycle.
    pub async fn tick(&self) -> Result<TickResult> {
        let latest = match self.client.get_latest_sth().await {
            Ok(sth) => sth,
            Err(e) => {
                let detail = format!("Failed to fetch latest STH: {}", e);
                warn!("{}", detail);
                self.storage
                    .record_failure(&self.gateway_url, FailureType::Fetch, None, &detail)
                    .await?;
                return Ok(TickResult::Failed);
            }
        };

        let raw_history = match self.client.key_history().await {
            Ok(history) => history,
            Err(e) => {
                return self
                    .fail(&latest, FailureType::Fetch, format!("{e:#}"))
                    .await
            }
        };
        let history = match raw_history.verify(&self.pinned_config) {
            Ok(history) => history,
            Err(e) => {
                return self
                    .fail(
                        &latest,
                        FailureType::SthSignature,
                        format!("Key history verification failed: {e}"),
                    )
                    .await;
            }
        };
        if let Err(e) = checkpoint_config(&history, latest.tree_head.key_epoch)
            .and_then(|cfg| verify_signed_tree_head(&latest, cfg))
        {
            let detail = format!("STH signature verification failed: {}", e);
            warn!("{}", detail);
            self.storage
                .record_failure(
                    &self.gateway_url,
                    FailureType::SthSignature,
                    Some(latest.tree_head.tree_size),
                    &detail,
                )
                .await?;
            return Ok(TickResult::Failed);
        }

        let now = unix_now();
        let age = now.saturating_sub(latest.tree_head.timestamp);
        let stale = self.is_stale(age);
        if stale {
            self.record_checkpoint_anomaly(
                &latest,
                FailureType::StaleCheckpoint,
                format!(
                    "Gateway checkpoint is {age}s old (maximum {}s)",
                    self.max_checkpoint_age_secs
                ),
                json!({
                    "gateway_sth": latest, "checkpoint_age_secs": age,
                    "max_checkpoint_age_secs": self.max_checkpoint_age_secs
                }),
            )
            .await?;
        }

        let signers_consistent = self.check_signers(&latest, &history, now).await?;
        if stale || !signers_consistent {
            return Ok(TickResult::Failed);
        }

        if let Some(prev) = self.storage.latest_sth(&self.gateway_url).await? {
            self.audit_with_previous(&prev, &latest, &history).await
        } else {
            self.accept_first_sth(&latest).await
        }
    }

    fn is_stale(&self, age: u64) -> bool {
        self.max_checkpoint_age_secs != 0 && age > self.max_checkpoint_age_secs
    }

    /// A missing signer or gateway proof is not evidence of a split view.
    /// Compare every authenticated signer, even when an earlier check failed.
    async fn check_signers(
        &self,
        latest: &SignedTreeHead,
        history: &VerifiedKeyHistory,
        now: u64,
    ) -> Result<bool> {
        let mut consistent = true;
        let mut checkpoints: Vec<SignerCheckpoint> = Vec::new();

        for signer in &self.signers {
            let checkpoint = match self
                .client
                .signer_checkpoint(signer.base_url.as_str())
                .await
            {
                Ok(Some(checkpoint)) => checkpoint,
                Ok(None) => {
                    warn!(signer_id = %signer.id, "Signer has no published checkpoint");
                    continue;
                }
                Err(error) if error.is_decode() => {
                    self.record_checkpoint_anomaly(
                        latest,
                        FailureType::SplitView,
                        format!(
                            "Signer {} returned a malformed checkpoint: {error}",
                            signer.id
                        ),
                        json!({"signer_id": signer.id, "gateway_sth": latest,
                            "signer_checkpoint": null, "proof": null}),
                    )
                    .await?;
                    consistent = false;
                    continue;
                }
                Err(error) => {
                    warn!(signer_id = %signer.id, %error, "Could not fetch signer checkpoint");
                    continue;
                }
            };
            let evidence = || {
                json!({
                    "signer_id": signer.id, "gateway_sth": latest,
                    "signer_checkpoint": checkpoint, "proof": null
                })
            };
            let auth = (|| -> Result<()> {
                let config = checkpoint_config(history, checkpoint.tree_head.key_epoch)?;
                anyhow::ensure!(
                    checkpoint.signature.witness_id == signer.id,
                    "expected witness ID {}, got {}",
                    signer.id,
                    checkpoint.signature.witness_id
                );
                Ok(verify_signer_checkpoint(&checkpoint, config)?)
            })();
            if let Err(error) = auth {
                self.record_checkpoint_anomaly(
                    latest,
                    FailureType::SplitView,
                    format!(
                        "Signer {} checkpoint verification failed: {error}",
                        signer.id
                    ),
                    evidence(),
                )
                .await?;
                consistent = false;
                continue;
            }

            let age = now.saturating_sub(checkpoint.tree_head.timestamp);
            if self.is_stale(age) {
                warn!(
                    signer_id = %signer.id, age_secs = age,
                    max_age_secs = self.max_checkpoint_age_secs, "Signer checkpoint is stale"
                );
            }

            let gateway_head = &latest.tree_head;
            let signer_head = &checkpoint.tree_head;
            match signer_head.tree_size.cmp(&gateway_head.tree_size) {
                Ordering::Equal => {
                    if checkpoints_conflict(signer_head, gateway_head) {
                        self.record_checkpoint_anomaly(
                            latest,
                            FailureType::SplitView,
                            format!(
                                "Signer {} and gateway disagree at size {}",
                                signer.id,
                                latest.tree_size()
                            ),
                            evidence(),
                        )
                        .await?;
                        consistent = false;
                    }
                }
                order => {
                    let (older, newer) = if order == Ordering::Less {
                        (signer_head, gateway_head)
                    } else {
                        (gateway_head, signer_head)
                    };
                    let (first, second) = (older.tree_size, newer.tree_size);
                    match self.client.consistency_proof(first, second).await {
                        Ok(proof) => {
                            if (proof.first, proof.second) != (first, second)
                                || !checkpoint_extends(older, newer, &proof.hashes)
                            {
                                let mut evidence = evidence();
                                evidence["proof"] = serde_json::to_value(proof)?;
                                self.record_checkpoint_anomaly(
                                    latest,
                                    FailureType::SplitView,
                                    format!("Signer {} and gateway failed consistency at sizes {first}→{second}", signer.id),
                                    evidence,
                                )
                                .await?;
                                consistent = false;
                            }
                        }
                        Err(error) => {
                            self.record_checkpoint_anomaly(
                                latest,
                                FailureType::UnverifiableSignerCheckpoint,
                                format!("Could not fetch proof {first}→{second} for signer {}: {error:#}", signer.id),
                                evidence(),
                            )
                            .await?;
                        }
                    }
                }
            }
            checkpoints.push(checkpoint);
        }

        for (index, checkpoint) in checkpoints.iter().enumerate() {
            for other in &checkpoints[..index] {
                if checkpoints_conflict(&checkpoint.tree_head, &other.tree_head) {
                    self.record_checkpoint_anomaly(
                        latest,
                        FailureType::SplitView,
                        format!(
                            "Signers {} and {} disagree at size {}",
                            checkpoint.signature.witness_id,
                            other.signature.witness_id,
                            checkpoint.tree_head.tree_size
                        ),
                        json!({"signer_checkpoint": checkpoint,
                            "other_signer_checkpoint": other, "proof": null}),
                    )
                    .await?;
                    consistent = false;
                }
            }
        }
        Ok(consistent)
    }

    async fn record_checkpoint_anomaly(
        &self,
        latest: &SignedTreeHead,
        kind: FailureType,
        message: String,
        evidence: Value,
    ) -> Result<()> {
        warn!(anomaly = kind.as_str(), "{message}");
        let detail = json!({"message": message, "evidence": evidence}).to_string();
        self.storage
            .record_failure(&self.gateway_url, kind, Some(latest.tree_size()), &detail)
            .await
    }

    async fn fail(
        &self,
        latest: &SignedTreeHead,
        kind: FailureType,
        detail: String,
    ) -> Result<TickResult> {
        warn!("{}", detail);
        self.storage
            .record_failure(&self.gateway_url, kind, Some(latest.tree_size()), &detail)
            .await?;
        Ok(TickResult::Failed)
    }

    async fn audit_with_previous(
        &self,
        prev: &SignedTreeHead,
        latest: &SignedTreeHead,
        history: &VerifiedKeyHistory,
    ) -> Result<TickResult> {
        // 1. Tree size regression check
        if latest.tree_head.tree_size < prev.tree_head.tree_size {
            let detail = format!(
                "Tree size regression: {} → {}",
                prev.tree_head.tree_size, latest.tree_head.tree_size
            );
            warn!("{}", detail);
            self.storage
                .record_failure(
                    &self.gateway_url,
                    FailureType::TreeSizeRegression,
                    Some(latest.tree_head.tree_size),
                    &detail,
                )
                .await?;
            return Ok(TickResult::Failed);
        }

        // 2. Same size — root hash must not change
        if latest.tree_head.tree_size == prev.tree_head.tree_size {
            if latest.tree_head.root_hash != prev.tree_head.root_hash {
                let detail = format!(
                    "Root mismatch at tree size {}: expected {} got {}",
                    latest.tree_head.tree_size,
                    hex::encode(prev.tree_head.root_hash),
                    hex::encode(latest.tree_head.root_hash)
                );
                warn!("{}", detail);
                self.storage
                    .record_failure(
                        &self.gateway_url,
                        FailureType::RootMismatch,
                        Some(latest.tree_head.tree_size),
                        &detail,
                    )
                    .await?;
                return Ok(TickResult::Failed);
            }
            // The gateway can re-sign an unchanged tree to refresh its timestamp.
            if latest.tree_head.timestamp > prev.tree_head.timestamp {
                self.storage.record_sth(&self.gateway_url, latest).await?;
                return Ok(TickResult::NewSth(latest.clone()));
            }
            return Ok(TickResult::NoChange);
        }

        // 3. Fetch and verify consistency proof
        let proof = match self
            .client
            .get_consistency_proof(prev.tree_head.tree_size, latest.tree_head.tree_size)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                let detail = format!(
                    "Failed to fetch consistency proof {}→{}: {}",
                    prev.tree_head.tree_size, latest.tree_head.tree_size, e
                );
                warn!("{}", detail);
                self.storage
                    .record_failure(
                        &self.gateway_url,
                        FailureType::Fetch,
                        Some(latest.tree_head.tree_size),
                        &detail,
                    )
                    .await?;
                return Ok(TickResult::Failed);
            }
        };

        if !same_log_position(&proof.old_sth.tree_head, &prev.tree_head)
            || !same_log_position(&proof.new_sth.tree_head, &latest.tree_head)
        {
            let detail = format!(
                "Consistency proof heads do not match observed chain: expected {}→{}, got {}→{}",
                prev.tree_head.tree_size,
                latest.tree_head.tree_size,
                proof.old_sth.tree_head.tree_size,
                proof.new_sth.tree_head.tree_size
            );
            warn!("{}", detail);
            self.storage
                .record_failure(
                    &self.gateway_url,
                    FailureType::Consistency,
                    Some(latest.tree_head.tree_size),
                    &detail,
                )
                .await?;
            return Ok(TickResult::Failed);
        }

        let verified = (|| {
            checkpoint_config(history, prev.tree_head.key_epoch)?;
            let old = checkpoint_config(history, proof.old_sth.tree_head.key_epoch)?;
            let new = checkpoint_config(history, proof.new_sth.tree_head.key_epoch)?;
            verify_log_consistency_with(&proof, old, new)
        })();
        if let Err(e) = verified {
            let detail = format!(
                "Consistency proof {}→{} failed: {}",
                prev.tree_head.tree_size, latest.tree_head.tree_size, e
            );
            warn!("{}", detail);
            self.storage
                .record_failure(
                    &self.gateway_url,
                    FailureType::Consistency,
                    Some(latest.tree_head.tree_size),
                    &detail,
                )
                .await?;
            return Ok(TickResult::Failed);
        }

        info!(
            "Verified consistency {} → {} for {}",
            prev.tree_head.tree_size, latest.tree_head.tree_size, self.gateway_url
        );

        // 5. Persist
        self.storage.record_sth(&self.gateway_url, latest).await?;
        info!(
            "Recorded STH at tree size {} for {}",
            latest.tree_head.tree_size, self.gateway_url
        );

        Ok(TickResult::NewSth(latest.clone()))
    }

    async fn accept_first_sth(&self, latest: &SignedTreeHead) -> Result<TickResult> {
        self.storage.record_sth(&self.gateway_url, latest).await?;
        info!(
            "Recorded first STH at tree size {} for {}",
            latest.tree_head.tree_size, self.gateway_url
        );

        Ok(TickResult::NewSth(latest.clone()))
    }
}

fn same_log_position(a: &TreeHead, b: &TreeHead) -> bool {
    a.network_id == b.network_id && a.tree_size == b.tree_size && a.root_hash == b.root_hash
}

fn checkpoint_config(
    history: &VerifiedKeyHistory,
    epoch: u64,
) -> witness_core::Result<&NetworkVerificationConfig> {
    if history
        .retirement(epoch)
        .is_some_and(|r| r.reason == TransitionReason::Compromise)
    {
        return Err(WitnessError::EpochCompromised { epoch });
    }
    history
        .config_for_epoch(epoch)
        .ok_or(WitnessError::UnknownKeyEpoch(epoch))
}
