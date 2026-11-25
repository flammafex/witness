//! Periodic issuing of RFC 4998 evidence records for confirmed receipts.

mod fetch;

use std::{sync::Arc, time::Duration};

use anyhow::{ensure, Result};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use witness_evidence::{token, validation, EvidenceError, EvidenceSources, Fetch, TrustPolicy};

use crate::{
    epoch::epoch_secs,
    metrics,
    storage::{evidence::ReservedBatch, Storage},
};

pub use fetch::HttpFetch;

const MAX_TSA_SKEW_SECS: u64 = 300;
/// Longest wait between token requests while the authority keeps failing.
const MAX_TOKEN_RETRY_SECS: u64 = 6 * 3600;
/// Longest wait between CRL checks, so a CRL published once a day is
/// picked up within an hour.
const MAX_CRL_RETRY_SECS: u64 = 3600;

pub struct EvidenceBatcher {
    storage: Arc<Storage>,
    tsa_url: String,
    policy: TrustPolicy,
    sources: EvidenceSources,
    fetch: Arc<dyn Fetch>,
    max_receipts: i64,
    /// First retry delay after a failure; doubles with each further
    /// failure. Zero retries on every tick.
    retry_base: Duration,
}

/// Seconds to wait after `attempts` consecutive failures.
fn retry_delay(base: Duration, attempts: u32, cap: u64) -> u64 {
    if attempts == 0 {
        return 0;
    }
    let factor = 1u64.checked_shl(attempts - 1).unwrap_or(u64::MAX);
    base.as_secs().saturating_mul(factor).min(cap)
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
            retry_base: Duration::ZERO,
        })
    }

    /// Set the first retry delay after a failure (`run` uses the period).
    pub fn with_retry_base(mut self, base: Duration) -> Self {
        self.retry_base = base;
        self
    }

    pub async fn run(self, period: Duration, cancel: CancellationToken) {
        if period.is_zero() {
            return;
        }
        let this = self.with_retry_base(period);
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = interval.tick() => {}
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                result = this.tick() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "Evidence batch tick failed");
                    }
                }
            }
        }
    }

    pub async fn tick(&self) -> Result<()> {
        self.tick_at(epoch_secs()).await
    }

    /// Advance each unfinished batch that is due for another attempt, then
    /// issue at most one new batch, and publish metrics. A new batch is not
    /// reserved while an earlier one is still waiting for a token, so an
    /// outage does not multiply requests to the authority.
    pub async fn tick_at(&self, now: u64) -> Result<()> {
        let mut waiting_for_token = false;
        for batch in self.storage.reserved_evidence_batches().await? {
            let delay = retry_delay(self.retry_base, batch.attempts, MAX_TOKEN_RETRY_SECS);
            let due = now >= batch.updated_at.saturating_add(delay);
            if !due || !self.timestamp(&batch).await? {
                waiting_for_token = true;
            }
        }
        let crl_cap = self
            .retry_base
            .as_secs()
            .saturating_mul(6)
            .clamp(1, MAX_CRL_RETRY_SECS);
        for batch in self.storage.timestamped_evidence_batches().await? {
            let delay = retry_delay(self.retry_base, batch.attempts, crl_cap);
            if now >= batch.updated_at.saturating_add(delay) {
                self.complete(batch.id).await?;
            }
        }
        if !waiting_for_token {
            if let Some(batch) = self
                .storage
                .reserve_evidence_batch(&self.tsa_url, self.max_receipts, now)
                .await?
            {
                if self.timestamp(&batch).await? {
                    self.complete(batch.id).await?;
                }
            }
        }
        self.publish_metrics(now).await
    }

    async fn publish_metrics(&self, now: u64) -> Result<()> {
        let stats = self.storage.evidence_stats().await?;
        metrics::set_evidence_state(
            stats.reserved,
            stats.timestamped,
            stats.complete,
            stats
                .oldest_unfinished_created_at
                .map_or(0, |created| now.saturating_sub(created)),
            stats.receipts_waiting,
            stats.last_complete_at,
        );
        Ok(())
    }

    /// Request a token for a reserved batch from the currently configured
    /// authority. The stored request does not depend on the authority, so a
    /// batch reserved before a configuration change is not stranded.
    async fn request_token(&self, batch: &ReservedBatch) -> Result<(Vec<u8>, u64)> {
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
                    .timestamp_evidence_batch(
                        batch.id,
                        &self.tsa_url,
                        &token,
                        gen_time,
                        epoch_secs(),
                    )
                    .await
            }
            Err(error) => {
                metrics::record_evidence_failure("timestamp");
                let attempts = batch.attempts.saturating_add(1);
                tracing::warn!(
                    batch_id = batch.id,
                    attempts,
                    retry_in_secs = retry_delay(self.retry_base, attempts, MAX_TOKEN_RETRY_SECS),
                    %error,
                    "Evidence timestamp attempt failed"
                );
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
                    metrics::record_evidence_failure("pending");
                    tracing::info!(batch_id = id, %error, "Evidence CRLs not yet available");
                } else {
                    metrics::record_evidence_failure("complete");
                    tracing::warn!(batch_id = id, %error, "Evidence completion attempt failed");
                }
                self.storage
                    .note_evidence_error(id, "timestamped", &error.to_string(), epoch_secs())
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_doubles_from_the_base_up_to_the_cap() {
        let base = Duration::from_secs(600);
        assert_eq!(retry_delay(base, 0, MAX_TOKEN_RETRY_SECS), 0);
        assert_eq!(retry_delay(base, 1, MAX_TOKEN_RETRY_SECS), 600);
        assert_eq!(retry_delay(base, 2, MAX_TOKEN_RETRY_SECS), 1200);
        assert_eq!(retry_delay(base, 6, MAX_TOKEN_RETRY_SECS), 19_200);
        assert_eq!(
            retry_delay(base, 7, MAX_TOKEN_RETRY_SECS),
            MAX_TOKEN_RETRY_SECS
        );
        assert_eq!(
            retry_delay(base, 200, MAX_TOKEN_RETRY_SECS),
            MAX_TOKEN_RETRY_SECS
        );
        assert_eq!(retry_delay(Duration::ZERO, 5, MAX_TOKEN_RETRY_SECS), 0);
    }
}
