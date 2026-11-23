//! HTTP client for polling a witness gateway and its signers.

use anyhow::{Context, Result};
use reqwest::{Client, StatusCode};
use std::time::Duration;
use witness_core::{ConsistencyProof, KeyHistory, LogConsistencyProof};

pub struct GatewayClient {
    client: Client,
    gateway_url: String,
}

impl GatewayClient {
    /// Fetch history for local verification against the auditor's pin.
    pub async fn key_history(&self) -> Result<KeyHistory> {
        self.client
            .get(format!("{}/v1/key-history", self.gateway_url))
            .send()
            .await
            .context("Failed to fetch /v1/key-history")?
            .error_for_status()?
            .json()
            .await
            .context("Failed to parse key history response")
    }

    pub fn new(gateway_url: &str) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("Failed to create HTTP client");
        let gateway_url = gateway_url.trim_end_matches('/').to_string();
        Self {
            client,
            gateway_url,
        }
    }

    /// Fetch the latest C2SP signed checkpoint note as text.
    pub async fn get_latest_checkpoint(&self) -> Result<String> {
        let url = format!("{}/checkpoint", self.gateway_url);
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("Failed to connect to gateway: {}", self.gateway_url))?;

        if !response.status().is_success() {
            let status = response.status();
            let error_text = response.text().await.unwrap_or_default();
            anyhow::bail!("Gateway returned error {}: {}", status, error_text);
        }

        response
            .text()
            .await
            .context("Failed to read checkpoint note")
    }

    /// Fetch a consistency proof between two tree sizes.
    pub async fn get_consistency_proof(
        &self,
        first: u64,
        second: u64,
    ) -> Result<LogConsistencyProof> {
        let url = format!(
            "{}/v1/log/consistency?first={}&second={}",
            self.gateway_url, first, second
        );
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("Failed to connect to gateway: {}", self.gateway_url))?;

        if !response.status().is_success() {
            let status = response.status();
            let error_text = response.text().await.unwrap_or_default();
            anyhow::bail!("Gateway returned error {}: {}", status, error_text);
        }

        response
            .json()
            .await
            .context("Failed to parse consistency proof response")
    }

    /// Fetch a bare proof between sizes, even when one has no published STH.
    pub async fn consistency_proof(&self, first: u64, second: u64) -> Result<ConsistencyProof> {
        self.client
            .get(format!("{}/v1/log/consistency-proof", self.gateway_url))
            .query(&[("first", first), ("second", second)])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .context("Failed to parse bare consistency proof response")
    }

    /// Fetch a directly published checkpoint. No checkpoint yet is normal.
    pub async fn witness_checkpoint(
        &self,
        signer_base_url: &str,
        origin: &str,
    ) -> reqwest::Result<Option<String>> {
        let response = self
            .client
            .get(format!(
                "{}/{}/checkpoint",
                signer_base_url.trim_end_matches('/'),
                witness_core::tlog_witness::origin_hash(origin)
            ))
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response.error_for_status()?.text().await.map(Some)
    }
}
