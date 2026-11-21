use anyhow::Result;
use tracing::{info, warn};
use witness_core::{
    verify_log_consistency_with, verify_signed_tree_head, NetworkVerificationConfig,
    SignedTreeHead, TransitionReason, VerifiedKeyHistory, WitnessError,
};

use crate::client::GatewayClient;
use crate::storage::{FailureType, Storage};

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
        }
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
        if let Err(e) = checkpoint_config(&history, &latest)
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

        let previous = self.storage.latest_sth(&self.gateway_url).await?;

        let result = if let Some(prev) = previous {
            self.audit_with_previous(&prev, &latest, &history).await?
        } else {
            self.accept_first_sth(&latest).await?
        };

        Ok(result)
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
            // Identical STH — no change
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

        if proof.old_sth.tree_head != prev.tree_head || proof.new_sth.tree_head != latest.tree_head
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

        let verified = checkpoint_config(history, prev).and_then(|old| {
            let new = checkpoint_config(history, latest)?;
            verify_log_consistency_with(&proof, old, new)
        });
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

fn checkpoint_config<'a>(
    history: &'a VerifiedKeyHistory,
    sth: &SignedTreeHead,
) -> witness_core::Result<&'a NetworkVerificationConfig> {
    let epoch = sth.tree_head.key_epoch;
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
