use axum::{
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path, State},
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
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
    merkle::{empty_root, verify_consistency},
    tlog_witness::{origin_hash, AddCheckpointRequest, CONFLICT_CONTENT_TYPE},
    Checkpoint, Note, NoteSignature, SignRequest, SignResponse, SIG_TYPE_ED25519,
};

use crate::checkpoint::{CheckpointStore, WitnessState};
use crate::clock::Clock;
use crate::config::WitnessNodeConfig;

/// Upper bound for an `add-checkpoint` body: 63 proof lines, a three-line
/// checkpoint, and up to 64 signature lines fit comfortably.
const MAX_ADD_CHECKPOINT_BODY: usize = 64 * 1024;

#[derive(Clone)]
pub struct WitnessServer {
    config: Arc<WitnessNodeConfig>,
    clock: Arc<Clock>,
    checkpoint: Arc<Mutex<CheckpointStore>>,
    sign_rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    add_checkpoint_rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    checkpoint_read_rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
}

impl WitnessServer {
    pub fn new(config: WitnessNodeConfig) -> anyhow::Result<Self> {
        let clock = Clock::new(config.require_clock_sync, config.clock_recovery_secs);
        Self::with_clock(config, clock)
    }

    fn with_clock(config: WitnessNodeConfig, clock: Clock) -> anyhow::Result<Self> {
        let checkpoint =
            CheckpointStore::load(config.checkpoint_state_path.clone(), &config.log_origin)?;
        let quota = Quota::per_minute(NonZeroU32::new(60).unwrap());
        Ok(Self {
            config: Arc::new(config),
            clock: Arc::new(clock),
            checkpoint: Arc::new(Mutex::new(checkpoint)),
            sign_rate_limiter: Arc::new(RateLimiter::dashmap(quota)),
            add_checkpoint_rate_limiter: Arc::new(RateLimiter::dashmap(quota)),
            checkpoint_read_rate_limiter: Arc::new(RateLimiter::dashmap(quota)),
        })
    }

    fn router(self) -> Router {
        Router::new()
            .route("/health", get(health_handler))
            .route("/v1/sign", post(sign_handler))
            .route("/v1/info", get(info_handler))
            .route(
                "/add-checkpoint",
                post(add_checkpoint_handler).layer(DefaultBodyLimit::max(MAX_ADD_CHECKPOINT_BODY)),
            )
            .route("/:origin_hash/checkpoint", get(monitor_checkpoint_handler))
            .with_state(self)
    }

    pub async fn run(self, host: &str, port: u16) -> anyhow::Result<()> {
        tracing::info!("Starting witness node: {}", self.config.id);
        tracing::info!("Public key: {}", self.config.public_key());
        tracing::info!("Witnessing log: {}", self.config.log_origin);

        let limiters = [
            self.sign_rate_limiter.clone(),
            self.add_checkpoint_rate_limiter.clone(),
            self.checkpoint_read_rate_limiter.clone(),
        ];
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
                for limiter in &limiters {
                    limiter.retain_recent();
                    limiter.shrink_to_fit();
                }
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

    fn signing_key(&self) -> Result<SigningKey, AppError> {
        self.config.ed25519_signing_key().map_err(|e| {
            tracing::error!("Failed to get Ed25519 signing key: {}", e);
            AppError::InternalError
        })
    }

    /// Validate the parts of an `add-checkpoint` request that don't depend on
    /// witness state: framing, origin, and the log signature.
    fn check_submission(&self, body: &str) -> Result<Submission, AppError> {
        let request = AddCheckpointRequest::parse(body)
            .map_err(|_| AppError::BadRequest("Malformed add-checkpoint request"))?;
        let note = Note::parse(&request.checkpoint)
            .map_err(|_| AppError::BadRequest("Malformed checkpoint note"))?;
        let checkpoint = Checkpoint::from_note_text(&note.text)
            .map_err(|_| AppError::BadRequest("Malformed checkpoint"))?;
        if checkpoint.origin != self.config.log_origin {
            return Err(AppError::UnknownOrigin);
        }
        let log_key = self
            .config
            .log_verifying_key()
            .map_err(|_| AppError::InternalError)?;
        let log_key_id =
            witness_core::key_id(&checkpoint.origin, SIG_TYPE_ED25519, log_key.as_bytes());
        // Signatures from unknown keys are ignored. A line naming the trusted
        // key that fails to verify makes the note malformed.
        let log_signature = note
            .signatures
            .into_iter()
            .find(|line| line.name == checkpoint.origin && line.key_id == log_key_id)
            .ok_or(AppError::Forbidden)?;
        witness_core::verify_log_signature(&checkpoint, &log_signature, &log_key)
            .map_err(|_| AppError::Forbidden)?;
        if request.old_size > checkpoint.tree_size {
            return Err(AppError::BadRequest("Old size exceeds checkpoint size"));
        }
        Ok(Submission {
            old_size: request.old_size,
            consistency_proof: request.consistency_proof,
            checkpoint,
            log_signature,
        })
    }

    /// Check consistency with the stored checkpoint, cosign, and persist
    /// before replying. Runs under the state lock.
    fn cosign(
        &self,
        store: &mut CheckpointStore,
        submission: Submission,
    ) -> Result<NoteSignature, AppError> {
        let now = self.clock.signing_time().ok_or(AppError::UnhealthyClock)?;
        let stored = store.state().ok_or(AppError::InternalError)?;
        let Submission {
            old_size,
            consistency_proof,
            checkpoint,
            log_signature,
        } = submission;
        if old_size != stored.tree_size {
            return Err(AppError::Conflict(stored.tree_size));
        }
        if checkpoint.tree_size == 0 && checkpoint.root_hash != empty_root() {
            return Err(AppError::Unprocessable(
                "Empty tree must have the empty root",
            ));
        }
        if old_size == 0 {
            if !consistency_proof.is_empty() {
                return Err(AppError::Unprocessable(
                    "Consistency proof from the empty tree must be empty",
                ));
            }
        } else if old_size == checkpoint.tree_size && checkpoint.root_hash != stored.root_hash {
            return Err(AppError::Unprocessable(
                "Root hash does not match same-size checkpoint",
            ));
        } else if !verify_consistency(
            old_size,
            checkpoint.tree_size,
            &stored.root_hash,
            &checkpoint.root_hash,
            &consistency_proof,
        ) {
            return Err(AppError::Unprocessable("Invalid consistency proof"));
        }

        let key = self.signing_key()?;
        let cosignature = witness_core::cosign(&checkpoint, &self.config.id, now, &key);
        let note = witness_core::signed_checkpoint_note(
            &checkpoint,
            log_signature,
            vec![cosignature.clone()],
        );
        store
            .commit(WitnessState {
                origin: checkpoint.origin,
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note: Some(note),
            })
            .map_err(|e| {
                tracing::error!("Failed to persist checkpoint state: {e:#}");
                AppError::InternalError
            })?;
        // A clock step during a slow write makes the response untimely. The
        // saved checkpoint was legitimately cosigned with the earlier healthy
        // sample, so it stays published even when the reply is a 503.
        self.clock
            .signing_time()
            .ok_or(AppError::CheckpointClockChanged)?;
        Ok(cosignature)
    }
}

struct Submission {
    old_size: u64,
    consistency_proof: Vec<[u8; 32]>,
    checkpoint: Checkpoint,
    log_signature: NoteSignature,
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
        "log_origin": server.config.log_origin,
        "cosigner_vkey": server.config.cosigner_vkey().ok(),
    }))
}

async fn sign_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<SignRequest>,
) -> Result<Json<SignResponse>, AppError> {
    // Authenticate first so unauthenticated callers can't exhaust rate limits.
    server.authenticate(&headers)?;
    if server.sign_rate_limiter.check_key(&addr.ip()).is_err() {
        tracing::warn!("Sign rate limit exceeded for IP: {}", addr.ip());
        return Err(AppError::RateLimited);
    }
    let attestation = request.attestation;
    tracing::debug!("Received sign request: {}", attestation);
    if attestation.network_id != server.config.network_id {
        return Err(AppError::InvalidNetwork);
    }
    if attestation.key_epoch != server.config.key_epoch {
        return Err(AppError::InvalidEpoch);
    }
    let key = server.signing_key()?;
    let signed_at = server
        .clock
        .signing_time()
        .ok_or(AppError::UnhealthyClock)?;
    if attestation.timestamp.abs_diff(signed_at) > server.config.max_clock_skew {
        tracing::warn!(
            "Timestamp too far from current time: {} vs {}",
            attestation.timestamp,
            signed_at
        );
        return Err(AppError::InvalidTimestamp);
    }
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

/// C2SP `tlog-witness` `add-checkpoint`. Authenticated only by the log
/// signature on the checkpoint, as the specification requires.
async fn add_checkpoint_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: String,
) -> Result<Response, AppError> {
    if server
        .add_checkpoint_rate_limiter
        .check_key(&addr.ip())
        .is_err()
    {
        return Err(AppError::RateLimited);
    }
    let submission = server.check_submission(&body)?;
    let mut store = server.checkpoint.clone().lock_owned().await;
    // The blocking job owns the lock through checking, cosigning, and the
    // durable update, even if the caller disconnects mid-request.
    let cosignature = tokio::task::spawn_blocking(move || server.cosign(&mut store, submission))
        .await
        .map_err(|e| {
            tracing::error!("Checkpoint cosigning task failed: {}", e);
            AppError::InternalError
        })??;
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        cosignature.to_line(),
    )
        .into_response())
}

/// C2SP `tlog-witness` monitoring endpoint: the latest cosigned checkpoint.
async fn monitor_checkpoint_handler(
    State(server): State<WitnessServer>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(requested): Path<String>,
) -> Result<Response, AppError> {
    server
        .checkpoint_read_rate_limiter
        .check_key(&addr.ip())
        .map_err(|_| AppError::RateLimited)?;
    if requested != origin_hash(&server.config.log_origin) {
        return Err(AppError::UnknownOrigin);
    }
    let store = server.checkpoint.lock().await;
    let note = store
        .state()
        .ok_or(AppError::InternalError)?
        .note
        .clone()
        .ok_or(AppError::NoCheckpointSigned)?;
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        note,
    )
        .into_response())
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
    BadRequest(&'static str),
    UnknownOrigin,
    Forbidden,
    Conflict(u64),
    Unprocessable(&'static str),
    InternalError,
    RateLimited,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized"),
            AppError::InvalidTimestamp => (StatusCode::BAD_REQUEST, "Invalid timestamp"),
            AppError::InvalidNetwork => (StatusCode::BAD_REQUEST, "Invalid network ID"),
            AppError::InvalidEpoch => (StatusCode::BAD_REQUEST, "Invalid key epoch"),
            AppError::UnhealthyClock => (StatusCode::SERVICE_UNAVAILABLE, "Clock is unhealthy"),
            AppError::CheckpointClockChanged => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Clock check failed after saving checkpoint",
            ),
            AppError::NoCheckpointSigned => (StatusCode::NOT_FOUND, "No checkpoint cosigned yet"),
            AppError::BadRequest(reason) => (StatusCode::BAD_REQUEST, reason),
            AppError::UnknownOrigin => (StatusCode::NOT_FOUND, "Unknown log origin"),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "Missing or invalid log signature"),
            AppError::Conflict(size) => {
                return (
                    StatusCode::CONFLICT,
                    [(CONTENT_TYPE, CONFLICT_CONTENT_TYPE)],
                    format!("{size}\n"),
                )
                    .into_response();
            }
            AppError::Unprocessable(reason) => (StatusCode::UNPROCESSABLE_ENTITY, reason),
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
