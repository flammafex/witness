use axum::{
    extract::{connect_info::ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::SigningKey;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use witness_core::{
    CheckpointSignRequest, CheckpointState, SignRequest, SignResponse, SignerCheckpoint,
    WitnessSignature,
};

use crate::checkpoint::CheckpointStore;
use crate::clock::Clock;
use crate::config::WitnessNodeConfig;

#[derive(Clone)]
pub struct WitnessServer {
    config: Arc<WitnessNodeConfig>,
    clock: Arc<Clock>,
    checkpoint: Arc<Mutex<CheckpointStore>>,
    sign_rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    checkpoint_read_rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
}

impl WitnessServer {
    pub fn new(config: WitnessNodeConfig) -> anyhow::Result<Self> {
        let clock = Clock::new(config.require_clock_sync, config.clock_recovery_secs);
        Self::with_clock(config, clock)
    }

    fn with_clock(config: WitnessNodeConfig, clock: Clock) -> anyhow::Result<Self> {
        let checkpoint =
            CheckpointStore::load(config.checkpoint_state_path.clone(), &config.network_id)?;
        let quota = Quota::per_minute(NonZeroU32::new(60).unwrap());
        Ok(Self {
            config: Arc::new(config),
            clock: Arc::new(clock),
            checkpoint: Arc::new(Mutex::new(checkpoint)),
            sign_rate_limiter: Arc::new(RateLimiter::dashmap(quota)),
            checkpoint_read_rate_limiter: Arc::new(RateLimiter::dashmap(quota)),
        })
    }

    fn router(self) -> Router {
        Router::new()
            .route("/health", get(health_handler))
            .route("/v1/sign", post(sign_handler))
            .route(
                "/v1/checkpoint",
                get(latest_checkpoint_handler).post(checkpoint_handler),
            )
            .route("/v1/checkpoint/state", get(checkpoint_state_handler))
            .route("/v1/info", get(info_handler))
            .with_state(self)
    }

    pub async fn run(self, host: &str, port: u16) -> anyhow::Result<()> {
        tracing::info!("Starting witness node: {}", self.config.id);
        tracing::info!("Public key: {}", self.config.public_key());

        let limiter = self.checkpoint_read_rate_limiter.clone();
        let app = self.router();

        let addr = format!("{}:{}", host, port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        tracing::info!("Witness node listening on {}", addr);

        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        );
        let limit_cleanup = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                limiter.retain_recent();
                limiter.shrink_to_fit();
            }
        };
        tokio::select! {
            result = server => result?,
            () = limit_cleanup => {}
        }
        Ok(())
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let provided_token = bearer_token(headers).ok_or(AppError::Unauthorized)?;
        let current_matches =
            witness_core::constant_time_eq(provided_token, &self.config.signing_auth_token);
        let previous_matches = self
            .config
            .previous_signing_auth_token
            .as_deref()
            .is_some_and(|prev| witness_core::constant_time_eq(provided_token, prev));

        if !current_matches && !previous_matches {
            tracing::warn!("Rejected unauthorized signer request");
            return Err(AppError::Unauthorized);
        }
        if previous_matches && !current_matches {
            tracing::warn!("Signer request authenticated with previous token — rotate soon");
        }
        Ok(())
    }

    fn authorize_signing(&self, headers: &HeaderMap, ip: IpAddr) -> Result<(), AppError> {
        // Authenticate first so unauthenticated callers can't exhaust rate limits.
        self.authenticate(headers)?;
        if self.sign_rate_limiter.check_key(&ip).is_err() {
            tracing::warn!("Sign rate limit exceeded for IP: {}", ip);
            return Err(AppError::RateLimited);
        }
        Ok(())
    }

    fn signing_time(&self, network_id: &str, epoch: u64, timestamp: u64) -> Result<u64, AppError> {
        if network_id != self.config.network_id {
            return Err(AppError::InvalidNetwork);
        }
        if epoch != self.config.key_epoch {
            return Err(AppError::InvalidEpoch);
        }
        let now = self.clock.signing_time().ok_or(AppError::UnhealthyClock)?;
        if timestamp.abs_diff(now) > self.config.max_clock_skew {
            tracing::warn!(
                "Timestamp too far from current time: {} vs {}",
                timestamp,
                now
            );
            return Err(AppError::InvalidTimestamp);
        }
        Ok(now)
    }

    fn signing_key(&self) -> Result<SigningKey, AppError> {
        self.config.ed25519_signing_key().map_err(|e| {
            tracing::error!("Failed to get Ed25519 signing key: {}", e);
            AppError::InternalError
        })
    }

    fn sign_checkpoint(
        &self,
        store: &mut CheckpointStore,
        request: CheckpointSignRequest,
    ) -> Result<SignResponse, AppError> {
        let head = request.tree_head;
        let signed_at = self.signing_time(&head.network_id, head.key_epoch, head.timestamp)?;
        let stored = &store.snapshot().ok_or(AppError::InternalError)?.state;
        if request.from_tree_size != stored.tree_size {
            return Err(AppError::CheckpointConflict(stored.clone()));
        }
        if head.tree_size < stored.tree_size {
            return Err(AppError::CheckpointRollback);
        }
        if head.tree_size == stored.tree_size && head.root_hash != stored.root_hash {
            return Err(AppError::CheckpointFork);
        }
        let advances = head.tree_size > stored.tree_size;
        if advances
            && stored.tree_size != 0
            && !witness_core::merkle::verify_consistency(
                stored.tree_size,
                head.tree_size,
                &stored.root_hash,
                &head.root_hash,
                &request.consistency_proof,
            )
        {
            return Err(AppError::InvalidConsistencyProof);
        }
        let key = self.signing_key()?;
        let checkpoint = SignerCheckpoint {
            signature: WitnessSignature {
                witness_id: self.config.id.clone(),
                signed_at,
                signature: witness_core::sign_checkpoint(&head, signed_at, &key),
            },
            tree_head: head,
        };
        store.commit(&checkpoint).map_err(|e| {
            tracing::error!("Failed to persist checkpoint state: {e:#}");
            AppError::InternalError
        })?;
        // A slow write or clock step may make the response untimely. The
        // durable checkpoint was legitimately signed using the healthy earlier
        // sample, so it remains available as evidence even if POST returns 503.
        let head = &checkpoint.tree_head;
        self.signing_time(&head.network_id, head.key_epoch, head.timestamp)
            .map_err(|_| AppError::CheckpointClockChanged)?;
        let WitnessSignature {
            witness_id,
            signed_at,
            signature,
        } = checkpoint.signature;
        Ok(SignResponse {
            witness_id,
            signed_at,
            signature,
        })
    }
}

async fn health_handler(State(server): State<WitnessServer>) -> impl IntoResponse {
    let (status, health) = if server.clock.signing_time().is_some() {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unhealthy")
    };
    (
        status,
        Json(serde_json::json!({ "status": health, "clock": health })),
    )
}

async fn info_handler(State(server): State<WitnessServer>) -> impl IntoResponse {
    Json(serde_json::json!({
        "id": server.config.id,
        "public_key": server.config.public_key(),
        "network_id": server.config.network_id,
    }))
}

async fn sign_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<SignRequest>,
) -> Result<Json<SignResponse>, AppError> {
    server.authorize_signing(&headers, addr.ip())?;
    let attestation = request.attestation;
    tracing::debug!("Received sign request: {}", attestation);
    let key = server.signing_key()?;
    let signed_at = server.signing_time(
        &attestation.network_id,
        attestation.key_epoch,
        attestation.timestamp,
    )?;
    let signature = witness_core::sign_receipt(&attestation, signed_at, &key);

    tracing::info!(
        "Signed attestation {} for hash {} using {}",
        attestation.sequence,
        hex::encode(attestation.hash),
        server.config.signature_scheme
    );

    Ok(Json(SignResponse {
        witness_id: server.config.id.clone(),
        signed_at,
        signature,
    }))
}

async fn checkpoint_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<CheckpointSignRequest>,
) -> Result<Json<SignResponse>, AppError> {
    server.authorize_signing(&headers, addr.ip())?;
    let mut store = server.checkpoint.clone().lock_owned().await;
    // The blocking job owns the lock through validation, signing, and the
    // durable update, even if the caller disconnects mid-request.
    tokio::task::spawn_blocking(move || server.sign_checkpoint(&mut store, request))
        .await
        .map_err(|e| {
            tracing::error!("Checkpoint signing task failed: {}", e);
            AppError::InternalError
        })?
        .map(Json)
}

async fn latest_checkpoint_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Result<Json<SignerCheckpoint>, AppError> {
    server
        .checkpoint_read_rate_limiter
        .check_key(&addr.ip())
        .map_err(|_| AppError::RateLimited)?;
    let store = server.checkpoint.lock().await;
    let snapshot = store.snapshot().ok_or(AppError::InternalError)?;
    Ok(Json(
        snapshot
            .last_signed
            .clone()
            .ok_or(AppError::NoCheckpointSigned)?,
    ))
}

async fn checkpoint_state_handler(
    State(server): State<WitnessServer>,
    headers: HeaderMap,
) -> Result<Json<CheckpointState>, AppError> {
    server.authenticate(&headers)?;
    let store = server.checkpoint.lock().await;
    let snapshot = store.snapshot().ok_or(AppError::InternalError)?;
    Ok(Json(snapshot.state.clone()))
}

#[derive(Debug)]
enum AppError {
    Unauthorized,
    InvalidTimestamp,
    InvalidNetwork,
    InvalidEpoch,
    UnhealthyClock,
    CheckpointClockChanged,
    NoCheckpointSigned,
    CheckpointConflict(CheckpointState),
    CheckpointRollback,
    CheckpointFork,
    InvalidConsistencyProof,
    InternalError,
    RateLimited,
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let (status, message) = match self {
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized"),
            AppError::InvalidTimestamp => (StatusCode::BAD_REQUEST, "Invalid timestamp"),
            AppError::InvalidNetwork => (StatusCode::BAD_REQUEST, "Invalid network ID"),
            AppError::InvalidEpoch => (StatusCode::BAD_REQUEST, "Invalid key epoch"),
            AppError::UnhealthyClock => (StatusCode::SERVICE_UNAVAILABLE, "Clock is unhealthy"),
            AppError::CheckpointClockChanged => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Clock or timestamp check failed after saving checkpoint",
            ),
            AppError::NoCheckpointSigned => (StatusCode::NOT_FOUND, "No checkpoint signed yet"),
            AppError::CheckpointConflict(state) => {
                return (StatusCode::CONFLICT, Json(state)).into_response();
            }
            AppError::CheckpointRollback => {
                (StatusCode::UNPROCESSABLE_ENTITY, "Checkpoint rollback")
            }
            AppError::CheckpointFork => (StatusCode::UNPROCESSABLE_ENTITY, "Checkpoint fork"),
            AppError::InvalidConsistencyProof => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Invalid consistency proof",
            ),
            AppError::InternalError => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error"),
            AppError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "Too many requests"),
        };

        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value.strip_prefix("Bearer ")
}

#[cfg(test)]
mod tests;
