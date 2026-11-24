//! OpenAPI document for the client-facing gateway surface.
//!
//! This module is compiled only when the `openapi` feature is enabled. It
//! aggregates the `#[utoipa::path]` annotations on the client-facing handlers
//! into a single [`ApiDoc`], which the `gen_openapi` binary serializes to
//! `docs/openapi.yaml`.
//!
//! Operator-facing routes (`/metrics`, `/admin/*`)
//! are intentionally excluded — they are auth-gated peer/ops surfaces, not
//! part of the client SDK surface (spec §7.2–7.3).

use utoipa::OpenApi;

use witness_core::types::{AttestationJobResponse, AttestationJobStatus, CreateAttestationRequest};
use witness_core::{
    Attestation, CheckpointResponse, ConsistencyProof, DocumentEvidence, EvidencePackage,
    KeyHistory, KeySet, KeyTransition, KeyTransitionBody, LogCheckpointRef, LogConsistencyProof,
    LogInclusionProof, LogInfo, NetworkConfigPublic, NetworkVerificationConfig, ProofBundle,
    ReceiptEvidence, SignatureScheme, SignedAttestation, TimePolicy, TransitionReason,
    VerificationWitnessInfo, VerifyRequest, VerifyResponse, WitnessSignature,
};

use super::routes::HealthResponse;

/// The client-facing Witness Gateway OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Witness Gateway API",
        description = "Client-facing HTTP API for the Witness timestamp receipt service.\n\n\
            Hashes and receipt signatures in JSON are lowercase hex strings (no `0x` prefix). \
            Receipt signatures each bind an individual signer's `signed_at` time; log \
            checkpoints are C2SP signed notes (see docs/architecture/checkpoints.md). \
            See docs/architecture/protocol-v2.md for normative encoding rules.\n\n\
            Operator-facing routes (`/metrics`, `/admin/*`) are \
            intentionally not documented here. The WebSocket event stream is documented in \
            docs/asyncapi.yaml.",
        version = env!("CARGO_PKG_VERSION")
    ),
    paths(
        super::routes::health_handler,
        super::routes::config_handler,
        super::routes::network_config_handler,
        super::routes::key_history_handler,
        super::routes::create_attestation_handler,
        super::routes::get_attestation_handler,
        super::routes::verify_handler,
        super::routes::get_proof_bundle_handler,
        super::routes::get_evidence_handler,
        super::routes::get_checkpoint_text_handler,
        super::tiles::get_tile_handler,
        super::routes::get_latest_checkpoint_handler,
        super::routes::get_checkpoint_at_size_handler,
        super::routes::get_consistency_handler,
        super::routes::get_consistency_proof_handler,
        super::routes::get_log_proof_handler,
        super::ws::ws_events_handler,
    ),
    components(
        schemas(
            HealthResponse,
            NetworkConfigPublic,
            NetworkVerificationConfig,
            VerificationWitnessInfo,
            SignatureScheme,
            TimePolicy,
            KeyHistory,
            KeyTransition,
            KeyTransitionBody,
            KeySet,
            LogCheckpointRef,
            TransitionReason,
            CreateAttestationRequest,
            AttestationJobResponse,
            AttestationJobStatus,
            Attestation,
            SignedAttestation,
            WitnessSignature,
            VerifyRequest,
            VerifyResponse,
            ProofBundle,
            EvidencePackage,
            DocumentEvidence,
            ReceiptEvidence,
            CheckpointResponse,
            LogInfo,
            LogConsistencyProof,
            ConsistencyProof,
            LogInclusionProof,
        )
    ),
    tags(
        (name = "health", description = "Liveness"),
        (name = "config", description = "Network configuration"),
        (name = "attestations", description = "Attestation lifecycle"),
        (name = "verify", description = "Gateway verification opinion"),
        (name = "proofs", description = "Merkle / proof bundle retrieval"),
        (name = "evidence", description = "Evidence package export"),
        (name = "log", description = "C2SP checkpoints and RFC 9162 proofs"),
        (name = "events", description = "WebSocket event stream (see docs/asyncapi.yaml)")
    )
)]
pub struct ApiDoc;

/// Serialize the OpenAPI document to YAML.
pub fn to_yaml() -> Result<String, Box<dyn std::error::Error>> {
    Ok(ApiDoc::openapi().to_yaml()?)
}

#[cfg(all(test, feature = "openapi"))]
mod tests {
    use super::*;

    /// Drift gate: regenerating `docs/openapi.yaml` must produce zero diff.
    ///
    /// Run with `cargo test -p witness-gateway --features openapi`. If this
    /// fails, regenerate with:
    ///   cargo run -p witness-gateway --bin gen_openapi --features openapi
    #[test]
    fn openapi_drift() {
        let generated = to_yaml().expect("failed to serialize OpenAPI to YAML");

        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
        let repo_root = std::path::PathBuf::from(&manifest_dir)
            .join("..")
            .join("..")
            .canonicalize()
            .expect("failed to resolve repo root");
        let checked_in_path = repo_root.join("docs").join("openapi.yaml");

        let checked_in = std::fs::read_to_string(&checked_in_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", checked_in_path.display()));

        assert_eq!(
            generated, checked_in,
            "docs/openapi.yaml is out of date. Regenerate with:\n  \
             cargo run -p witness-gateway --bin gen_openapi --features openapi"
        );
    }
}
