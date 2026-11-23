#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use witness_core::{Attestation, SignResponse, WitnessInfo};

/// Outcome of a C2SP `tlog-witness` `add-checkpoint` call that did not return
/// cosignatures.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    /// `409 Conflict`: the witness's latest cosigned size differs from `old`.
    #[error("witness has a different latest checkpoint size ({0})")]
    Conflict(u64),
    /// `400`, `403`, `404`, or `422`: the witness refused this checkpoint.
    #[error("witness refused the checkpoint (HTTP {0})")]
    Refused(u16),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Abstraction over signer and witness calls, primarily for testing.
// async_trait injects a message-less #[must_use]; the boxed future is already must_use.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait WitnessClientTrait: Send + Sync {
    async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> Result<SignResponse>;

    /// POST `body` to `<submission_prefix>/add-checkpoint` and return the
    /// response body (cosignature lines) on success.
    async fn add_checkpoint(
        &self,
        submission_prefix: &str,
        body: &str,
    ) -> Result<String, CheckpointError>;
}

#[async_trait]
impl WitnessClientTrait for crate::node_client::NodeClient {
    async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> Result<SignResponse> {
        crate::node_client::NodeClient::request_signature(self, witness, attestation).await
    }

    async fn add_checkpoint(
        &self,
        submission_prefix: &str,
        body: &str,
    ) -> Result<String, CheckpointError> {
        crate::node_client::NodeClient::add_checkpoint(self, submission_prefix, body).await
    }
}
