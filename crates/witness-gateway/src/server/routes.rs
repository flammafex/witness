use std::net::SocketAddr;

use axum::{
    extract::{connect_info::ConnectInfo, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Json},
};
use witness_core::merkle::{consistency_path, inclusion_path};
use witness_core::types::{AttestationJobResponse, AttestationJobStatus, CreateAttestationRequest};
use witness_core::{
    CheckpointResponse, ConsistencyProof, KeyHistory, LogConsistencyProof, LogInclusionProof,
    NetworkConfigPublic, ProofBundle, VerifyRequest, VerifyResponse,
};

// Types referenced only by the (feature-gated) `#[utoipa::path]` annotations.
#[cfg(feature = "openapi")]
use witness_core::NetworkVerificationConfig;

use super::{AttestationState, CoreState, MetricsState};
use crate::epoch::epoch_secs;
use crate::error::AppError;
use crate::metrics::RequestTimer;
use crate::real_ip::real_ip;
use crate::storage::StoredCheckpoint;

/// Response body for `GET /health`.
#[cfg(feature = "openapi")]
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // schema-only type; fields are never read at runtime
pub(super) struct HealthResponse {
    pub status: String,
}

// ============================================================================
// CoreState handlers
// ============================================================================

pub(super) async fn root_handler() -> impl IntoResponse {
    axum::response::Redirect::temporary("/admin")
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/health",
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse)
    )
))]
pub(super) async fn health_handler() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/config",
    responses(
        (status = 200, description = "Public network configuration (informational only; not a trust anchor)", body = NetworkConfigPublic)
    )
))]
pub(super) async fn config_handler(State(state): State<CoreState>) -> impl IntoResponse {
    Json(NetworkConfigPublic {
        id: state.config.id.clone(),
        key_epoch: state.config.key_epoch,
        threshold: state.config.threshold,
        signature_scheme: state.config.signature_scheme,
        witness_count: state.config.witnesses.len(),
    })
}

/// Return the secret-free public verification configuration for offline
/// verification of receipts, checkpoints, and proof bundles. This is an explicit
/// projection of the operational [`NetworkConfig`] and never serializes
/// endpoints or bearer tokens.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/network",
    responses(
        (status = 200, description = "Secret-free public verification configuration", body = NetworkVerificationConfig)
    )
))]
pub(super) async fn network_config_handler(State(state): State<CoreState>) -> impl IntoResponse {
    Json((*state.verification_config).clone())
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/key-history",
    responses(
        (status = 200, description = "Public key history; verify against a pinned configuration", body = KeyHistory),
        (status = 429, description = "Rate limited")
    )
))]
pub(super) async fn key_history_handler(State(state): State<CoreState>) -> Json<KeyHistory> {
    Json((*state.key_history).clone())
}

/// Decode a hex-encoded SHA-256 hash from a path/query parameter into a
/// fixed-size byte array, mapping malformed hex or wrong-length values to
/// `AppError::InvalidHash`.
pub(super) fn decode_hash(hash: &str) -> Result<[u8; 32], AppError> {
    let hash_bytes = hex::decode(hash).map_err(|_| AppError::InvalidHash)?;
    hash_bytes.try_into().map_err(|_| AppError::InvalidHash)
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/attestations/{hash}",
    params(
        ("hash" = String, Path, description = "Hex-encoded SHA-256 hash (64 lowercase hex chars)")
    ),
    responses(
        (status = 200, description = "Attestation job for the hash", body = AttestationJobResponse),
        (status = 404, description = "No attestation job exists for this hash")
    )
))]
pub(super) async fn get_attestation_handler(
    State(state): State<CoreState>,
    axum::extract::Path(hash): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    tracing::debug!("Looking up attestation job for hash: {}", hash);

    let hash_array = decode_hash(&hash)?;

    let job = state
        .storage
        .get_job(&hash_array)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(job))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/verify",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "Gateway's verification opinion (non-authoritative; prefer local verification)", body = VerifyResponse)
    )
))]
pub(super) async fn verify_handler(
    State(state): State<CoreState>,
    Json(request): Json<VerifyRequest>,
) -> Result<impl IntoResponse, AppError> {
    tracing::info!(
        "Verifying attestation for hash: {}",
        hex::encode(request.attestation.attestation.hash)
    );

    let epoch = request.attestation.attestation.key_epoch;
    let config = state.verified_key_history.config_for_epoch(epoch);
    match witness_core::verify_receipt_with_history(
        &request.attestation,
        &state.verified_key_history,
    ) {
        Ok(verified) => {
            let message = format!(
                "Valid: {} signatures verified, {} required",
                verified.verified_signatures, verified.required_signatures
            );
            Ok(Json(VerifyResponse {
                valid: true,
                verified_signatures: verified.verified_signatures,
                required_signatures: verified.required_signatures,
                signed_at_latest: Some(verified.signed_at_latest),
                message,
            }))
        }
        Err(e) => {
            tracing::debug!("Attestation verification failed: {}", e);
            Ok(Json(VerifyResponse {
                valid: false,
                verified_signatures: 0,
                required_signatures: config.unwrap_or(&state.verification_config).threshold,
                signed_at_latest: None,
                message: "Signature verification failed".to_string(),
            }))
        }
    }
}

/// Return a self-contained [`ProofBundle`] for a hash.
///
/// The bundle includes the receipt and, when covered by a published
/// checkpoint, its inclusion proof under the latest checkpoint.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/bundle/{hash}",
    params(
        ("hash" = String, Path, description = "Hex-encoded SHA-256 hash (64 lowercase hex chars)")
    ),
    responses(
        (status = 200, description = "Self-contained proof bundle", body = ProofBundle),
        (status = 404, description = "Attestation not found")
    )
))]
pub(super) async fn get_proof_bundle_handler(
    State(state): State<CoreState>,
    axum::extract::Path(hash): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    tracing::debug!("Building proof bundle for hash: {}", hash);

    let hash_array = decode_hash(&hash)?;
    let signed_attestation = state
        .storage
        .get_attestation(&hash_array)
        .await?
        .ok_or(AppError::NotFound)?;
    let log_inclusion = match state
        .storage
        .get_latest_checkpoint(&state.config.id)
        .await?
    {
        Some(checkpoint) => build_log_inclusion(&state, &hash_array, checkpoint).await?,
        None => None,
    };

    Ok(Json(ProofBundle {
        signed_attestation,
        log_inclusion,
    }))
}

// ============================================================================
// Log checkpoints (C2SP signed notes) and RFC 9162 proofs
// ============================================================================

async fn latest_checkpoint(state: &CoreState) -> Result<StoredCheckpoint, AppError> {
    state
        .storage
        .get_latest_checkpoint(&state.config.id)
        .await?
        .ok_or(AppError::NotFound)
}

async fn checkpoint_at(state: &CoreState, tree_size: u64) -> Result<StoredCheckpoint, AppError> {
    state
        .storage
        .get_checkpoint(&state.config.id, tree_size)
        .await?
        .ok_or(AppError::NotFound)
}

/// Latest checkpoint as a plain-text C2SP signed note, at the location
/// tiled-log tooling expects. Returns 404 before the first checkpoint.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/checkpoint",
    responses(
        (status = 200, description = "Latest checkpoint (C2SP signed note, text/plain)", body = String, content_type = "text/plain"),
        (status = 404, description = "No checkpoint has been published yet")
    )
))]
pub(super) async fn get_checkpoint_text_handler(
    State(state): State<CoreState>,
) -> Result<impl IntoResponse, AppError> {
    let checkpoint = latest_checkpoint(&state).await?;
    Ok((
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        checkpoint.note,
    ))
}

/// Latest checkpoint note, as JSON.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/log/checkpoint",
    responses(
        (status = 200, description = "Latest checkpoint note", body = CheckpointResponse),
        (status = 404, description = "No checkpoint has been published yet")
    )
))]
pub(super) async fn get_latest_checkpoint_handler(
    State(state): State<CoreState>,
) -> Result<Json<CheckpointResponse>, AppError> {
    Ok(Json(CheckpointResponse {
        checkpoint: latest_checkpoint(&state).await?.note,
    }))
}

/// The checkpoint published at exactly `tree_size`, if any.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/log/checkpoint/{tree_size}",
    params(
        ("tree_size" = u64, Path, description = "Tree size of a published checkpoint")
    ),
    responses(
        (status = 200, description = "Checkpoint note at the given tree size", body = CheckpointResponse),
        (status = 404, description = "No checkpoint published at this tree size")
    )
))]
pub(super) async fn get_checkpoint_at_size_handler(
    State(state): State<CoreState>,
    axum::extract::Path(tree_size): axum::extract::Path<u64>,
) -> Result<Json<CheckpointResponse>, AppError> {
    Ok(Json(CheckpointResponse {
        checkpoint: checkpoint_at(&state, tree_size).await?.note,
    }))
}

#[derive(serde::Deserialize)]
pub(super) struct ConsistencyQuery {
    first: u64,
    second: u64,
}

/// RFC 9162 consistency proof between two published checkpoints, with both
/// checkpoint notes attached.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/log/consistency",
    params(
        ("first" = u64, Query, description = "Old tree size (>= 1)"),
        ("second" = u64, Query, description = "New tree size (>= first)")
    ),
    responses(
        (status = 200, description = "Consistency proof linking the two checkpoints", body = LogConsistencyProof),
        (status = 400, description = "Invalid tree size range"),
        (status = 404, description = "No checkpoint at one of the requested tree sizes")
    )
))]
pub(super) async fn get_consistency_handler(
    State(state): State<CoreState>,
    axum::extract::Query(q): axum::extract::Query<ConsistencyQuery>,
) -> Result<impl IntoResponse, AppError> {
    if q.first == 0 || q.first > q.second {
        return Err(AppError::InvalidConsistencyRange);
    }
    let old = checkpoint_at(&state, q.first).await?;
    let new = checkpoint_at(&state, q.second).await?;
    let leaves = state
        .storage
        .get_log_leaves_prefix(&state.config.id, q.second)
        .await?;
    if leaves.len() as u64 != q.second {
        return Err(AppError::InternalError);
    }
    let hashes = consistency_path(q.first as usize, &leaves)
        .ok_or_else(|| AppError::Other(anyhow::anyhow!("invalid consistency proof bounds")))?;

    Ok(Json(LogConsistencyProof {
        old_checkpoint: old.note,
        new_checkpoint: new.note,
        hashes,
    }))
}

/// Return a bare RFC 9162 proof between any two sizes in the closed log.
/// Neither size needs a published checkpoint.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/log/consistency-proof",
    params(
        ("first" = u64, Query, description = "Old tree size (>= 1)"),
        ("second" = u64, Query, description = "New tree size (>= first, <= closed log size)")
    ),
    responses(
        (status = 200, description = "Consistency proof without checkpoints; hashes is empty for equal sizes", body = ConsistencyProof),
        (status = 400, description = "Invalid tree size range"),
        (status = 429, description = "Rate limited")
    )
))]
pub(super) async fn get_consistency_proof_handler(
    State(state): State<CoreState>,
    axum::extract::Query(query): axum::extract::Query<ConsistencyQuery>,
) -> Result<Json<ConsistencyProof>, AppError> {
    let ConsistencyQuery { first, second } = query;
    let network_id = &state.config.id;
    if first == 0
        || first > second
        || second > state.storage.get_closed_log_size(network_id).await?
    {
        return Err(AppError::InvalidConsistencyRange);
    }

    let hashes = if first == second {
        Vec::new()
    } else {
        let leaves = state
            .storage
            .get_log_leaves_prefix(network_id, second)
            .await?;
        if leaves.len() as u64 != second {
            return Err(AppError::InternalError);
        }
        consistency_path(first as usize, &leaves).ok_or(AppError::InternalError)?
    };
    Ok(Json(ConsistencyProof {
        first,
        second,
        hashes,
    }))
}

#[derive(serde::Deserialize)]
pub(super) struct LogProofQuery {
    hash: String,
    tree_size: u64,
}

/// RFC 9162 inclusion proof for the receipt identified by `hash`, against
/// the checkpoint published at `tree_size`.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/log/proof",
    params(
        ("hash" = String, Query, description = "Hex-encoded SHA-256 hash (64 lowercase hex chars)"),
        ("tree_size" = u64, Query, description = "Tree size of a published checkpoint")
    ),
    responses(
        (status = 200, description = "Log inclusion proof for the receipt leaf", body = LogInclusionProof),
        (status = 404, description = "Hash not in the log at this tree size")
    )
))]
pub(super) async fn get_log_proof_handler(
    State(state): State<CoreState>,
    axum::extract::Query(q): axum::extract::Query<LogProofQuery>,
) -> Result<impl IntoResponse, AppError> {
    let hash_array = decode_hash(&q.hash)?;
    let checkpoint = checkpoint_at(&state, q.tree_size).await?;
    let proof = build_log_inclusion(&state, &hash_array, checkpoint)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(proof))
}

async fn build_log_inclusion(
    state: &CoreState,
    hash: &[u8; 32],
    checkpoint: StoredCheckpoint,
) -> Result<Option<LogInclusionProof>, AppError> {
    let tree_size = checkpoint.tree_size;
    let Some(leaf_index) = state.storage.get_log_index(&state.config.id, hash).await? else {
        return Ok(None);
    };
    if leaf_index >= tree_size {
        return Ok(None);
    }
    let leaves = state
        .storage
        .get_log_leaves_prefix(&state.config.id, tree_size)
        .await?;
    if leaves.len() as u64 != tree_size {
        return Err(AppError::InternalError);
    }

    let audit_path = inclusion_path(leaf_index as usize, &leaves)
        .ok_or_else(|| AppError::Other(anyhow::anyhow!("inclusion path generation failed")))?;

    Ok(Some(LogInclusionProof {
        leaf_index,
        tree_size,
        audit_path,
        checkpoint: checkpoint.note,
    }))
}

// ============================================================================
// AttestationState handler
// ============================================================================

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/attestations",
    request_body = CreateAttestationRequest,
    responses(
        (status = 200, description = "Attestation job reached a terminal state (confirmed or failed)", body = AttestationJobResponse),
        (status = 202, description = "Attestation job is pending or retryable", body = AttestationJobResponse),
        (status = 429, description = "Rate limited"),
        (status = 503, description = "Active attestation capacity exhausted")
    )
))]
pub(super) async fn create_attestation_handler(
    State(state): State<AttestationState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateAttestationRequest>,
) -> Result<(StatusCode, Json<AttestationJobResponse>), AppError> {
    let _timer = RequestTimer::new("attestations");
    let hash = decode_hash(&request.hash)?;

    // The direct limiter is deliberately checked before even looking up a
    // duplicate. Otherwise a cheap duplicate probe could bypass admission
    // controls and consume unbounded database work.
    if state.global_rate_limiter.check().is_err() {
        tracing::warn!("Global attestation rate limit exceeded");
        return Err(AppError::RateLimited);
    }

    let client_ip = real_ip(&headers, addr, &state.trusted_proxies);
    if state.rate_limiter.check_key(&client_ip).is_err() {
        tracing::warn!("Attestation rate limit exceeded for IP: {}", client_ip);
        return Err(AppError::RateLimited);
    }

    tracing::info!("Received attestation request for hash: {}", request.hash);
    // Reservation/creation is deliberately *not* broadcast: only confirmed
    // attestations emit a WebSocket event (see AttestationWorker).
    let reservation = state
        .storage
        .reserve_job(
            &hash,
            &state.config.id,
            state.config.key_epoch,
            epoch_secs(),
        )
        .await?;

    let status = job_http_status(reservation.job.status);
    Ok((status, Json(reservation.job)))
}

pub(super) fn job_http_status(status: AttestationJobStatus) -> StatusCode {
    match status {
        AttestationJobStatus::Pending | AttestationJobStatus::Retryable => StatusCode::ACCEPTED,
        AttestationJobStatus::Confirmed | AttestationJobStatus::Failed => StatusCode::OK,
    }
}

// ============================================================================
// MetricsState handler
// ============================================================================

pub(super) async fn metrics_handler(
    State(state): State<MetricsState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(ref expected_token) = state.metrics_token {
        let auth_ok = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| witness_core::constant_time_eq(t, expected_token))
            .unwrap_or(false);

        if !auth_ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Unauthorized" })),
            )
                .into_response();
        }
    }
    state.handle.render().into_response()
}

#[cfg(test)]
mod tests {
    use super::decode_hash;
    use crate::server::confirmed_event;

    #[test]
    fn confirmed_event_hash_is_canonical_for_uppercase_input() {
        let input = "A591A6D40BF420404A011733CFB7B190D62C65BF0BCDA32B57B277D9AD9F146E";
        let decoded = decode_hash(input).ok().unwrap();
        let event = confirmed_event(decoded, 123);

        assert_eq!(event.hash, input.to_ascii_lowercase());
        assert_eq!(event.timestamp, 123);
    }
}
