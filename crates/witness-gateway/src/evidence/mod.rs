//! Periodic issuing of RFC 4998 evidence records for confirmed receipts.

mod fetch;

use std::{sync::Arc, time::Duration};

use anyhow::{ensure, Result};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use witness_evidence::{token, validation, EvidenceError, EvidenceSources, Fetch, TrustPolicy};

use crate::{
    epoch::epoch_secs,
    storage::{evidence::ReservedBatch, Storage},
};

pub use fetch::HttpFetch;

const MAX_TSA_SKEW_SECS: u64 = 300;

pub struct EvidenceBatcher {
    storage: Arc<Storage>,
    tsa_url: String,
    policy: TrustPolicy,
    sources: EvidenceSources,
    fetch: Arc<dyn Fetch>,
    max_receipts: i64,
}

impl EvidenceBatcher {
    pub fn new(
        storage: Arc<Storage>,
        tsa_url: String,
        policy: TrustPolicy,
        sources: EvidenceSources,
        fetch: Arc<dyn Fetch>,
        max_receipts: i64,
    ) -> Result<Self> {
        ensure!(max_receipts > 0, "--evidence-max-receipts must be positive");
        Ok(Self {
            storage,
            tsa_url,
            policy,
            sources,
            fetch,
            max_receipts,
        })
    }

    pub async fn run(self, period: Duration, cancel: CancellationToken) {
        if period.is_zero() {
            return;
        }
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = interval.tick() => {}
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                result = self.tick() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "Evidence batch tick failed");
                    }
                }
            }
        }
    }

    /// Advance each unfinished batch once, then issue at most one new batch.
    pub async fn tick(&self) -> Result<()> {
        for batch in self.storage.reserved_evidence_batches().await? {
            self.timestamp(&batch).await?;
        }
        for id in self.storage.timestamped_evidence_batch_ids().await? {
            self.complete(id).await?;
        }
        if let Some(batch) = self
            .storage
            .reserve_evidence_batch(&self.tsa_url, self.max_receipts, epoch_secs())
            .await?
        {
            if self.timestamp(&batch).await? {
                self.complete(batch.id).await?;
            }
        }
        Ok(())
    }

    async fn request_token(&self, batch: &ReservedBatch) -> Result<(Vec<u8>, u64)> {
        ensure!(
            batch.tsa_url == self.tsa_url,
            "reserved batch's TSA URL differs from the configured TSA URL"
        );
        let response = self
            .fetch
            .post_timestamp_query(&self.tsa_url, &batch.request_der)
            .await?;
        let token = token::token_from_response(&response, &batch.root, batch.nonce)?;
        let now = epoch_secs();
        let verified = token::verify(
            &token,
            &batch.root,
            &self.policy,
            token::VerifyOptions {
                valid_at: now,
                require_revocation: false,
                live_at: None,
            },
        )?;
        ensure!(
            verified.gen_time.abs_diff(now) <= MAX_TSA_SKEW_SECS,
            "TSA token genTime differs from the gateway clock by more than {MAX_TSA_SKEW_SECS}s"
        );
        Ok((token, verified.gen_time))
    }

    async fn timestamp(&self, batch: &ReservedBatch) -> Result<bool> {
        match self.request_token(batch).await {
            Ok((token, gen_time)) => {
                self.storage
                    .timestamp_evidence_batch(batch.id, &token, gen_time, epoch_secs())
                    .await
            }
            Err(error) => {
                tracing::warn!(batch_id = batch.id, %error, "Evidence timestamp attempt failed");
                self.storage
                    .note_evidence_error(batch.id, "reserved", &error.to_string(), epoch_secs())
                    .await?;
                Ok(false)
            }
        }
    }

    async fn complete(&self, id: i64) -> Result<()> {
        let Some(token) = self.storage.timestamped_evidence_token(id).await? else {
            return Ok(());
        };
        match validation::complete(
            &token,
            &self.policy,
            &self.sources,
            self.fetch.as_ref(),
            epoch_secs(),
        )
        .await
        {
            Ok(frozen) => {
                self.storage
                    .complete_evidence_batch(id, &frozen, epoch_secs())
                    .await
            }
            Err(error) => {
                if matches!(&error, EvidenceError::Pending(_)) {
                    tracing::debug!(batch_id = id, %error, "Evidence CRLs not yet available");
                } else {
                    tracing::warn!(batch_id = id, %error, "Evidence completion attempt failed");
                }
                self.storage
                    .note_evidence_error(id, "timestamped", &error.to_string(), epoch_secs())
                    .await
            }
        }
    }
}
