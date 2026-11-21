use axum::{
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Request, State},
    http::{
        header::{AUTHORIZATION, RETRY_AFTER, WWW_AUTHENTICATE},
        HeaderValue, Method, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine};
use governor::{
    clock::{Clock, DefaultClock},
    DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter,
};
use ipnet::IpNet;
use metrics_exporter_prometheus::PrometheusHandle;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use witness_core::{
    Attestation, AttestationEvent, NetworkConfig, NetworkVerificationConfig, SignResponse,
    WitnessInfo,
};

use crate::admin::{admin_router, AdminState};
use crate::metrics;
use crate::real_ip::real_ip;
use crate::storage::Storage;
use crate::traits::WitnessClientTrait;

pub use federation_auth::FederationAuthStore;

mod federation_auth;
mod routes;
mod ws;

#[cfg(feature = "openapi")]
pub mod openapi;

// ============================================================================
// Public types
// ============================================================================

/// Build the WebSocket/broadcast event for a **confirmed** attestation.
///
/// Only confirmed attestations (persisted, threshold-signed, servable via
/// `GET /v1/attestations/{hash}`) are broadcast; job creation and reservation
/// emit no event.
pub(crate) fn confirmed_event(hash: [u8; 32], timestamp: u64) -> AttestationEvent {
    AttestationEvent {
        event_type: "attestation".to_string(),
        hash: hex::encode(hash),
        timestamp,
    }
}

/// Per-client-IP limits for the unauthenticated `/v1` GET read surface.
///
/// Two classes are used because downstream products poll the attestation
/// endpoint much more aggressively than they read proofs, config, or the log.
/// A rate of `0` disables limiting for that class (the burst is then ignored).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadRateLimits {
    /// Sustained requests/second per client IP for `GET /v1/attestations/{hash}`.
    pub attestation_poll_rps: u32,
    /// Burst capacity per client IP for `GET /v1/attestations/{hash}`.
    pub attestation_poll_burst: u32,
    /// Sustained requests/second per client IP for the remaining `/v1` GET routes.
    pub read_rps: u32,
    /// Burst capacity per client IP for the remaining `/v1` GET routes.
    pub read_burst: u32,
}

impl Default for ReadRateLimits {
    fn default() -> Self {
        Self {
            // Polling products (clout ~1/s, rendezvous ~2/s) must never trip
            // these; the defaults leave an order of magnitude of headroom.
            attestation_poll_rps: 20,
            attestation_poll_burst: 40,
            read_rps: 5,
            read_burst: 10,
        }
    }
}

impl ReadRateLimits {
    /// Reject configurations whose enabled rate has no burst capacity.
    pub fn validate(&self) -> anyhow::Result<()> {
        let classes = [
            (
                "attestation-poll",
                self.attestation_poll_rps,
                self.attestation_poll_burst,
            ),
            ("read", self.read_rps, self.read_burst),
        ];
        for (name, rps, burst) in classes {
            if rps > 0 && burst == 0 {
                anyhow::bail!(
                    "{name} rate limit burst must be non-zero when its rate is enabled (0 = unlimited)"
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// Focused state structs
// ============================================================================

/// State for `POST /v1/attestations` — includes admission controls.
#[derive(Clone)]
struct AttestationState {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    global_rate_limiter: Arc<DefaultDirectRateLimiter>,
    trusted_proxies: Arc<Vec<IpNet>>,
}

/// State for /metrics GET — only needs the handle and optional auth token.
#[derive(Clone)]
struct MetricsState {
    handle: PrometheusHandle,
    metrics_token: Option<Arc<str>>,
}

/// State for all other routes — config, storage, WebSocket broadcast.
#[derive(Clone)]
struct CoreState {
    config: Arc<NetworkConfig>,
    verification_config: Arc<NetworkVerificationConfig>,
    storage: Arc<Storage>,
    event_tx: broadcast::Sender<AttestationEvent>,
    ws_auth_token: Option<Arc<str>>,
}

/// State for the `/v1` GET rate-limit middleware. A `None` limiter means that
/// class is disabled (unlimited).
#[derive(Clone)]
struct ReadRateLimitState {
    attestation_poll: Option<Arc<DefaultKeyedRateLimiter<IpAddr>>>,
    other: Option<Arc<DefaultKeyedRateLimiter<IpAddr>>>,
    trusted_proxies: Arc<Vec<IpNet>>,
}

impl ReadRateLimitState {
    fn new(limits: ReadRateLimits, trusted_proxies: Arc<Vec<IpNet>>) -> Self {
        Self {
            attestation_poll: keyed_limiter(
                limits.attestation_poll_rps,
                limits.attestation_poll_burst,
            ),
            other: keyed_limiter(limits.read_rps, limits.read_burst),
            trusted_proxies,
        }
    }

    fn limiter_for(&self, path: &str) -> Option<&Arc<DefaultKeyedRateLimiter<IpAddr>>> {
        if path.starts_with("/v1/attestations/") {
            self.attestation_poll.as_ref()
        } else {
            self.other.as_ref()
        }
    }
}

/// Build a keyed token bucket, or `None` when the class is disabled.
fn keyed_limiter(rps: u32, burst: u32) -> Option<Arc<DefaultKeyedRateLimiter<IpAddr>>> {
    if rps == 0 {
        return None;
    }
    // `Quota::with_period` divides time by the period; clamp to one nanosecond
    // so absurd rates saturate instead of silently disabling the limiter.
    let period = Duration::from_nanos((1_000_000_000u64 / u64::from(rps)).max(1));
    let quota = Quota::with_period(period)?.allow_burst(NonZeroU32::new(burst)?);
    Some(Arc::new(RateLimiter::keyed(quota)))
}

/// State threaded through the admin auth middleware.
#[derive(Clone)]
struct AdminAuthState {
    api_key: Arc<str>,
    rate_limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    trusted_proxies: Arc<Vec<IpNet>>,
}

// ============================================================================
// GatewayServer — thin orchestrator
// ============================================================================

pub struct GatewayServer {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    metrics_handle: PrometheusHandle,
    ws_auth_token: Option<Arc<str>>,
    metrics_token: Option<Arc<str>>,
    trusted_proxies: Arc<Vec<IpNet>>,
    global_rate_limit_per_minute: u32,
    event_sender: Option<broadcast::Sender<AttestationEvent>>,
    read_rate_limits: ReadRateLimits,
}

impl GatewayServer {
    pub fn new(
        config: Arc<NetworkConfig>,
        storage: Arc<Storage>,
        metrics_handle: PrometheusHandle,
        ws_auth_token: Option<String>,
        metrics_token: Option<String>,
        trusted_proxies: Vec<IpNet>,
    ) -> Self {
        Self::new_with_global_limit(
            config,
            storage,
            metrics_handle,
            ws_auth_token,
            metrics_token,
            trusted_proxies,
            600,
        )
    }

    pub fn new_with_global_limit(
        config: Arc<NetworkConfig>,
        storage: Arc<Storage>,
        metrics_handle: PrometheusHandle,
        ws_auth_token: Option<String>,
        metrics_token: Option<String>,
        trusted_proxies: Vec<IpNet>,
        global_rate_limit_per_minute: u32,
    ) -> Self {
        assert!(global_rate_limit_per_minute > 0);
        Self {
            config,
            storage,
            metrics_handle,
            // An empty/whitespace token would authenticate anyone who sends an
            // empty string; treat it as "not configured" so the WS stays off.
            ws_auth_token: ws_auth_token
                .filter(|token| !token.trim().is_empty())
                .map(Arc::<str>::from),
            metrics_token: metrics_token.map(Arc::<str>::from),
            trusted_proxies: Arc::new(trusted_proxies),
            global_rate_limit_per_minute,
            event_sender: None,
            read_rate_limits: ReadRateLimits::default(),
        }
    }

    /// Share an external broadcast sender so background workers can emit
    /// confirmed-attestation events to WebSocket subscribers.
    pub fn with_event_sender(mut self, event_tx: broadcast::Sender<AttestationEvent>) -> Self {
        self.event_sender = Some(event_tx);
        self
    }

    /// Override the `/v1` GET read rate limits.
    pub fn with_read_rate_limits(mut self, limits: ReadRateLimits) -> Self {
        self.read_rate_limits = limits;
        self
    }

    pub async fn run(
        self,
        host: &str,
        port: u16,
        admin_state: Option<AdminState>,
        admin_api_key: Option<String>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<()> {
        let event_tx = self
            .event_sender
            .clone()
            .unwrap_or_else(|| broadcast::channel(256).0);
        let verification_config = Arc::new(self.config.verification_config()?);
        let core_state = CoreState {
            config: self.config.clone(),
            verification_config,
            storage: self.storage.clone(),
            event_tx: event_tx.clone(),
            ws_auth_token: self.ws_auth_token.clone(),
        };

        let attestation_state = AttestationState {
            config: self.config.clone(),
            storage: self.storage.clone(),
            rate_limiter: Arc::new(RateLimiter::dashmap(Quota::per_minute(
                NonZeroU32::new(30).unwrap(),
            ))),
            global_rate_limiter: Arc::new(RateLimiter::direct(Quota::per_minute(
                NonZeroU32::new(self.global_rate_limit_per_minute).unwrap(),
            ))),
            trusted_proxies: self.trusted_proxies.clone(),
        };

        spawn_limiter_housekeeping(attestation_state.rate_limiter.clone(), cancel.clone());

        let metrics_state = MetricsState {
            handle: self.metrics_handle,
            metrics_token: self.metrics_token.clone(),
        };

        let trusted_proxies = self.trusted_proxies.clone();

        let read_rate_limit_state =
            ReadRateLimitState::new(self.read_rate_limits, self.trusted_proxies.clone());
        if let Some(limiter) = read_rate_limit_state.attestation_poll.as_ref() {
            spawn_limiter_housekeeping(limiter.clone(), cancel.clone());
        }
        if let Some(limiter) = read_rate_limit_state.other.as_ref() {
            spawn_limiter_housekeeping(limiter.clone(), cancel.clone());
        }
        tracing::info!(
            attestation_poll_rps = self.read_rate_limits.attestation_poll_rps,
            attestation_poll_burst = self.read_rate_limits.attestation_poll_burst,
            read_rps = self.read_rate_limits.read_rps,
            read_burst = self.read_rate_limits.read_burst,
            "Configured /v1 GET read rate limits (0 = unlimited)"
        );

        // Unauthenticated `/v1` GET read surface. POST routes, /health,
        // /metrics, /admin, and the WebSocket upgrade are deliberately outside
        // this router so they are never subject to the read buckets.
        let read_routes = Router::new()
            .route("/v1/config", get(self::routes::config_handler))
            .route("/v1/network", get(self::routes::network_config_handler))
            .route(
                "/v1/attestations/:hash",
                get(self::routes::get_attestation_handler),
            )
            .route("/v1/anchors/:hash", get(self::routes::get_anchors_handler))
            .route("/v1/proof/:hash", get(self::routes::get_proof_handler))
            .route(
                "/v1/bundle/:hash",
                get(self::routes::get_proof_bundle_handler),
            )
            .route("/v1/log/sth", get(self::routes::get_latest_sth_handler))
            .route(
                "/v1/log/sth/:tree_size",
                get(self::routes::get_sth_at_size_handler),
            )
            .route(
                "/v1/log/consistency",
                get(self::routes::get_consistency_handler),
            )
            .route("/v1/log/proof", get(self::routes::get_log_proof_handler))
            .with_state(core_state.clone())
            .layer(middleware::from_fn_with_state(
                read_rate_limit_state,
                read_rate_limit_middleware,
            ));

        let mut app = Router::new()
            .route("/", get(self::routes::root_handler))
            .route("/health", get(self::routes::health_handler))
            .route("/v1/verify", post(self::routes::verify_handler))
            .route("/ws/events", get(self::ws::ws_events_handler))
            .with_state(core_state)
            .merge(read_routes)
            .merge(
                Router::new()
                    .route(
                        "/v1/attestations",
                        post(self::routes::create_attestation_handler),
                    )
                    .with_state(attestation_state),
            )
            .merge(
                Router::new()
                    .route("/metrics", get(self::routes::metrics_handler))
                    .with_state(metrics_state),
            )
            .layer(DefaultBodyLimit::max(65_536))
            .layer(CorsLayer::permissive());

        if let Some(admin) = admin_state {
            let api_key = admin_api_key.ok_or_else(|| {
                anyhow::anyhow!("admin_api_key must be set when admin_ui is enabled")
            })?;
            let auth_state = AdminAuthState {
                api_key: Arc::<str>::from(api_key),
                rate_limiter: Arc::new(RateLimiter::dashmap(Quota::per_minute(
                    NonZeroU32::new(5).unwrap(),
                ))),
                trusted_proxies: trusted_proxies.clone(),
            };
            spawn_limiter_housekeeping(auth_state.rate_limiter.clone(), cancel.clone());

            app = app.nest(
                "/admin",
                admin_router(admin).layer(middleware::from_fn_with_state(
                    auth_state,
                    admin_auth_middleware,
                )),
            );
        }

        let addr = format!("{}:{}", host, port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        tracing::info!("Gateway listening on {}", addr);

        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { cancel.cancelled().await })
        .await?;
        Ok(())
    }
}

// ============================================================================
// Admin middleware
// ============================================================================

async fn admin_auth_middleware(
    State(state): State<AdminAuthState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    // Authenticate first — rate-limiting before auth leaks state to unauthenticated callers
    if !is_admin_authorized(&request, &state.api_key) {
        return admin_unauthorized_response();
    }

    let client_ip = real_ip(request.headers(), addr, &state.trusted_proxies);

    // Rate-limit authenticated requests to prevent abuse of expensive admin operations
    if state.rate_limiter.check_key(&client_ip).is_err() {
        tracing::warn!("Admin rate limit exceeded for IP: {}", client_ip);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Too many requests" })),
        )
            .into_response();
    }

    next.run(request).await
}

// ============================================================================
// Read rate-limit middleware
// ============================================================================

/// Token-bucket limiter for the unauthenticated `/v1` GET read surface.
///
/// The client IP is derived with the same trusted-proxy rules used by the
/// attestation admission limiter; no additional forwarding header is trusted.
async fn read_rate_limit_middleware(
    State(state): State<ReadRateLimitState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    // Only GET reads are metered. CORS preflight (and any future non-GET
    // method on this router) passes through untouched.
    if request.method() != Method::GET {
        return next.run(request).await;
    }

    let Some(limiter) = state.limiter_for(request.uri().path()) else {
        return next.run(request).await;
    };

    let client_ip = real_ip(request.headers(), addr, &state.trusted_proxies);

    match limiter.check_key(&client_ip) {
        Ok(()) => next.run(request).await,
        Err(not_until) => {
            let wait = not_until.wait_time_from(DefaultClock::default().now());
            let retry_after = wait.as_secs().max(1);
            tracing::warn!(
                client_ip = %client_ip,
                path = %request.uri().path(),
                "Read rate limit exceeded"
            );

            let mut response = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "Too many requests" })),
            )
                .into_response();
            response.headers_mut().insert(
                RETRY_AFTER,
                HeaderValue::from_str(&retry_after.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("1")),
            );
            response
        }
    }
}

fn spawn_limiter_housekeeping(
    limiter: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    cancel: tokio_util::sync::CancellationToken,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    limiter.retain_recent();
                    limiter.shrink_to_fit();
                }
                _ = cancel.cancelled() => break,
            }
        }
    });
}

fn is_admin_authorized(request: &Request, expected_key: &str) -> bool {
    if let Some(provided_key) = request
        .headers()
        .get("x-admin-key")
        .and_then(|v| v.to_str().ok())
    {
        if witness_core::constant_time_eq(provided_key, expected_key) {
            return true;
        }
    }

    if let Some(auth) = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            if witness_core::constant_time_eq(token, expected_key) {
                return true;
            }
        }

        if let Some(encoded) = auth
            .strip_prefix("Basic ")
            .or_else(|| auth.strip_prefix("basic "))
        {
            if basic_password_matches(encoded, expected_key) {
                return true;
            }
        }
    }

    false
}

fn basic_password_matches(encoded_credentials: &str, expected_key: &str) -> bool {
    let Ok(decoded) = BASE64_STANDARD.decode(encoded_credentials) else {
        return false;
    };
    let Ok(decoded_str) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((_, password)) = decoded_str.split_once(':') else {
        return false;
    };

    witness_core::constant_time_eq(password, expected_key)
}

fn admin_unauthorized_response() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Basic realm="witness-admin", charset="UTF-8""#),
    );
    response
}

// Collect a quorum of verified, distinct responses for batch/STH signing.
pub(crate) async fn collect_signatures_until_threshold(
    witnesses: &[WitnessInfo],
    attestation: &Attestation,
    client: &Arc<dyn WitnessClientTrait>,
    threshold: usize,
) -> Vec<SignResponse> {
    if threshold == 0 {
        return Vec::new();
    }

    let mut set = tokio::task::JoinSet::new();

    for witness in witnesses {
        let witness = witness.clone();
        let attestation = attestation.clone();
        let client = client.clone();
        set.spawn(async move {
            let response = client.request_signature(&witness, &attestation).await;
            (witness, response)
        });
    }

    let mut responses = Vec::new();
    let mut accepted_ids = std::collections::HashSet::new();
    while let Some(result) = set.join_next().await {
        let Ok((witness, response)) = result else {
            continue;
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(witness = %witness.id, "Batch signature request failed: {error}");
                continue;
            }
        };

        // The requested witness comes directly from the trusted config. An
        // ID mismatch is rejected even if it names another configured witness.
        if response.witness_id != witness.id || accepted_ids.contains(&response.witness_id) {
            tracing::warn!(witness = %witness.id, "Rejected mismatched or duplicate batch signature response");
            continue;
        }
        let verified = witness_core::decode_public_key(&witness.pubkey).and_then(|public_key| {
            witness_core::verify_signature(attestation, &response.signature, &public_key)
        });
        if let Err(error) = verified {
            tracing::warn!(witness = %witness.id, "Rejected invalid batch signature: {error}");
            continue;
        }

        accepted_ids.insert(response.witness_id.clone());
        metrics::record_signatures(&response.witness_id);
        responses.push(response);
        if responses.len() == threshold {
            set.abort_all();
            break;
        }
    }
    responses
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, extract::DefaultBodyLimit, routing::post, Router};
    use tower::Service;

    #[tokio::test]
    async fn body_limit_rejects_oversized_payload() {
        let app = Router::new()
            .route(
                "/test",
                post(|_body: Json<serde_json::Value>| async { "ok" }),
            )
            .layer(DefaultBodyLimit::max(65_536));

        let large_payload = serde_json::json!({
            "data": "x".repeat(70_000)
        });
        let body = Body::from(large_payload.to_string());

        let mut app = app;
        let response = app
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header("Content-Type", "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn body_limit_accepts_sized_payload() {
        let app = Router::new()
            .route(
                "/test",
                post(|_body: Json<serde_json::Value>| async { "ok" }),
            )
            .layer(DefaultBodyLimit::max(65_536));

        let small_payload = serde_json::json!({
            "hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
        });
        let body = Body::from(small_payload.to_string());

        let mut app = app;
        let response = app
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header("Content-Type", "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cors_preflight_returns_allow_origin_header() {
        let app = Router::new()
            .route("/v1/config", get(|| async { "ok" }))
            .layer(CorsLayer::permissive());

        let mut app = app;
        let response = app
            .call(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/v1/config")
                    .header("Access-Control-Request-Method", "GET")
                    .header("Access-Control-Request-Headers", "origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .contains_key("access-control-allow-origin"),
            "Preflight response must include Access-Control-Allow-Origin header"
        );
    }

    #[tokio::test]
    async fn cors_get_with_origin_returns_allow_origin_header() {
        let app = Router::new()
            .route("/v1/config", get(|| async { "ok" }))
            .layer(CorsLayer::permissive());

        let mut app = app;
        let response = app
            .call(
                Request::builder()
                    .method("GET")
                    .uri("/v1/config")
                    .header("Origin", "http://example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .contains_key("access-control-allow-origin"),
            "GET response with Origin header must include Access-Control-Allow-Origin"
        );
    }
}
