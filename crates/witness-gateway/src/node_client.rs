use anyhow::{Context, Result};
use reqwest::{Client, StatusCode};
use std::time::Duration;
use witness_core::{Attestation, SignRequest, SignResponse, WitnessInfo};

use crate::traits::CheckpointError;

/// Cosignature responses are a few hundred bytes; cap what a witness can make
/// the gateway buffer.
const MAX_WITNESS_RESPONSE_BYTES: usize = 64 * 1024;

async fn read_limited(mut response: reqwest::Response, max: usize) -> Result<String> {
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() + chunk.len() > max {
            anyhow::bail!("response exceeds {max} bytes");
        }
        data.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(data)?)
}

pub struct NodeClient {
    client: Client,
}

impl NodeClient {
    pub fn new() -> Self {
        Self {
            client: crate::http_client::build_client(true),
        }
    }

    pub async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> Result<SignResponse> {
        let auth_token = witness
            .auth_token
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Missing auth token for witness: {}", witness.id))?;

        let url = format!("{}/v1/sign", witness.endpoint);

        let request = SignRequest {
            attestation: attestation.clone(),
        };

        let response = self
            .client
            .post(&url)
            .bearer_auth(auth_token)
            .json(&request)
            .send()
            .await
            .with_context(|| format!("Failed to connect to witness: {}", witness.id))?;

        if !response.status().is_success() {
            let status = response.status();
            let error_text = response.text().await.unwrap_or_default();
            anyhow::bail!(
                "Witness {} returned error {}: {}",
                witness.id,
                status,
                error_text
            );
        }

        let sign_response: SignResponse = response
            .json()
            .await
            .with_context(|| format!("Failed to parse response from witness: {}", witness.id))?;

        Ok(sign_response)
    }

    /// C2SP `tlog-witness` `add-checkpoint`. Bodies are read with a size cap;
    /// the client's timeout bounds the whole exchange.
    pub async fn add_checkpoint(
        &self,
        submission_prefix: &str,
        body: &str,
    ) -> Result<String, CheckpointError> {
        let url = format!("{}/add-checkpoint", submission_prefix.trim_end_matches('/'));
        let response = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(body.to_owned())
            .send()
            .await
            .with_context(|| format!("Failed to connect to witness at {url}"))?;

        let status = response.status();
        let text = read_limited(response, MAX_WITNESS_RESPONSE_BYTES)
            .await
            .with_context(|| format!("Failed to read witness response from {url}"))?;
        match status {
            StatusCode::OK => Ok(text),
            StatusCode::CONFLICT => {
                let size = witness_core::tlog_witness::parse_conflict_size(&text)
                    .map_err(|e| anyhow::anyhow!("Invalid 409 body from {url}: {e}"))?;
                Err(CheckpointError::Conflict(size))
            }
            StatusCode::BAD_REQUEST
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::UNPROCESSABLE_ENTITY => Err(CheckpointError::Refused(status.as_u16())),
            status => Err(anyhow::anyhow!("Witness at {url} returned {status}").into()),
        }
    }

    pub async fn health_check(&self, witness: &WitnessInfo) -> bool {
        let url = format!("{}/health", witness.endpoint);

        self.client
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

impl Default for NodeClient {
    fn default() -> Self {
        Self::new()
    }
}
