#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use witness_core::{
    Attestation, CheckpointSignRequest, CheckpointState, SignResponse, WitnessInfo,
};

#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("witness checkpoint state differs from the requested prefix")]
    StateMismatch(CheckpointState),
    #[error("witness refused a fork, rollback, or invalid consistency proof")]
    Refused,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Abstraction over witness signature collection, primarily for testing.
// async_trait injects a message-less #[must_use]; the boxed future is already must_use.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait WitnessClientTrait: Send + Sync {
    async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> Result<SignResponse>;

    async fn request_checkpoint_signature(
        &self,
        witness: &WitnessInfo,
        request: &CheckpointSignRequest,
    ) -> Result<SignResponse, CheckpointError>;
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

    async fn request_checkpoint_signature(
        &self,
        witness: &WitnessInfo,
        request: &CheckpointSignRequest,
    ) -> Result<SignResponse, CheckpointError> {
        self.request_checkpoint_signature(witness, request).await
    }
}
