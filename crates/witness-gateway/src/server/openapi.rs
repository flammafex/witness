//! OpenAPI document for the client-facing gateway surface.
//!
//! This module is compiled only when the `openapi` feature is enabled. It
//! aggregates the `#[utoipa::path]` annotations on the client-facing handlers
//! into a single [`ApiDoc`], which the `gen_openapi` binary serializes to
//! `docs/openapi.yaml`.
//!
//! Operator-facing routes (`/v1/federation/anchor`, `/metrics`, `/admin/*`)
//! are intentionally excluded — they are auth-gated peer/ops surfaces, not
//! part of the client SDK surface (spec §7.2–7.3).

use utoipa::OpenApi;

use witness_core::types::{AttestationJobResponse, AttestationJobStatus, CreateAttestationRequest};
use witness_core::{
    Attestation, AttestationBatch, AttestationSignatures, BatchInclusion, CrossAnchor,
    ExternalAnchorProof, FederationVerificationConfig, LogConsistencyProof,
    LogInclusionProofResponse, MerkleProof, MerkleProofResponse, NetworkConfigPublic,
    NetworkVerificationConfig, PeerNetworkVerificationInfo, ProofBundle, SignatureScheme,
    SignedAttestation, SignedTreeHead, TreeHead, VerificationWitnessInfo, VerifyRequest,
    VerifyResponse, WitnessSignature,
};

use super::routes::HealthResponse;

/// The client-facing Witness Gateway OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Witness Gateway API",
        description = "Client-facing HTTP API for the Witness quorum timestamper.\n\n\
            All hashes and signatures are lowercase hex strings (no `0x` prefix). \
            `AttestationSignatures` contains the ordinary Ed25519 signatures from \
            each witness. \
            See docs/sdk-enhancement-spec.md §3.4–3.5 for the normative encoding rules.\n\n\
            Operator-facing routes (`/v1/federation/anchor`, `/metrics`, `/admin/*`) are \
            intentionally not documented here. The WebSocket event stream is documented in \
            docs/asyncapi.yaml.",
        version = env!("CARGO_PKG_VERSION")
    ),
    paths(
        super::routes::health_handler,
        super::routes::config_handler,
        super::routes::network_config_handler,
        super::routes::create_attestation_handler,
        super::routes::get_attestation_handler,
        super::routes::verify_handler,
        super::routes::get_proof_handler,
        super::routes::get_proof_bundle_handler,
        super::routes::get_anchors_handler,
        super::routes::get_latest_sth_handler,
        super::routes::get_sth_at_size_handler,
        super::routes::get_consistency_handler,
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
            FederationVerificationConfig,
            PeerNetworkVerificationInfo,
            CreateAttestationRequest,
            AttestationJobResponse,
            AttestationJobStatus,
            Attestation,
            SignedAttestation,
            AttestationSignatures,
            WitnessSignature,
            VerifyRequest,
            VerifyResponse,
            MerkleProofResponse,
            ProofBundle,
            BatchInclusion,
            AttestationBatch,
            MerkleProof,
            CrossAnchor,
            ExternalAnchorProof,
            SignedTreeHead,
            TreeHead,
            LogConsistencyProof,
            LogInclusionProofResponse,
        )
    ),
    tags(
        (name = "health", description = "Liveness"),
        (name = "config", description = "Network configuration"),
        (name = "attestations", description = "Attestation lifecycle"),
        (name = "verify", description = "Gateway verification opinion"),
        (name = "proofs", description = "Merkle / proof bundle retrieval"),
        (name = "anchors", description = "External anchor proofs"),
        (name = "log", description = "RFC 9162 transparency log"),
        (name = "events", description = "WebSocket event stream (see docs/asyncapi.yaml)")
    )
)]
pub struct ApiDoc;

/// Utoipa's schema model does not expose JSON Schema's `not` keyword. Inject
/// the valid OpenAPI 3.1 always-failing schemas into the serialized document
/// instead of using the invalid empty-enum workaround.
fn harden_attestation_signatures_yaml(
    mut yaml: String,
) -> Result<String, Box<dyn std::error::Error>> {
    let name_start = yaml.find("AttestationSignatures:\n").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "OpenAPI document has no AttestationSignatures schema",
        )
    })?;
    let schema_start = yaml[..name_start]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let properties_name_start = yaml[name_start..]
        .find("properties:\n")
        .map(|offset| name_start + offset)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "AttestationSignatures schema has no properties",
            )
        })?;
    let properties_line_start = yaml[..properties_name_start]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let properties_indent = properties_name_start - properties_line_start;
    let child_indent = " ".repeat(properties_indent + 2);
    let value_indent = " ".repeat(properties_indent + 4);
    let properties_end = properties_name_start + "properties:\n".len();

    yaml.insert_str(
        properties_end,
        &format!(
            "{child_indent}signature:\n{value_indent}not: {{}}\n{child_indent}signers:\n{value_indent}not: {{}}\n"
        ),
    );

    debug_assert!(schema_start < properties_end);
    Ok(yaml)
}

/// Serialize the OpenAPI document to YAML.
pub fn to_yaml() -> Result<String, Box<dyn std::error::Error>> {
    let yaml = ApiDoc::openapi().to_yaml()?;
    harden_attestation_signatures_yaml(yaml)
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

    #[test]
    fn signature_schema_is_strict_single_multisig_object() {
        let yaml = to_yaml().expect("failed to serialize OpenAPI to YAML");
        assert!(yaml.starts_with("openapi: 3.1.0\n"));

        let start = yaml.find("AttestationSignatures:\n").unwrap();
        let end = yaml[start..]
            .find("BatchInclusion:\n")
            .map(|offset| start + offset)
            .unwrap();
        let schema = &yaml[start..end];

        assert!(!schema.contains("oneOf:"));
        assert!(schema.contains("signatures:\n"));
        assert!(schema.contains("signature:\n"));
        assert!(schema.contains("signers:\n"));
        assert_eq!(schema.matches("not: {}\n").count(), 2);
        assert!(!schema.contains("enum: []"));
    }
}
