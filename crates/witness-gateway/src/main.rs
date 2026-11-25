use anyhow::{Context, Result};
use clap::Parser;
use ipnet::IpNet;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use witness_core::{KeyHistory, NetworkConfig};
use witness_evidence::{EvidenceSources, TrustPolicy};
use witness_gateway::{
    admin::AdminState,
    batch_manager::{load_external_witnesses, BatchManager, DEFAULT_CHECKPOINT_REFRESH_SECS},
    evidence::{EvidenceBatcher, HttpFetch},
    job_policy::AttestationJobPolicy,
    log_key::load_log_key,
    metrics,
    node_client::NodeClient,
    reconciler::{AttestationWorker, Reconciler},
    server::{GatewayServer, ReadRateLimits},
    storage::Storage,
};

fn is_non_loopback_host(host: &str) -> bool {
    let host_lower = host.to_lowercase();
    if host_lower == "localhost" {
        return false;
    }
    if host_lower == "127.0.0.1" || host_lower == "::1" {
        return false;
    }
    if let Ok(ip) = host.parse() {
        return !is_loopback_ip(&ip);
    }
    true
}

fn is_loopback_ip(ip: &std::net::IpAddr) -> bool {
    ip.is_loopback()
}

#[derive(Parser, Debug)]
#[command(name = "witness-gateway")]
#[command(about = "Gateway for aggregating witness signatures", long_about = None)]
struct Args {
    /// Path to network configuration file
    #[arg(short, long, default_value = "network.json")]
    config: PathBuf,

    /// Path to the authenticated public key history JSON file
    #[arg(long, env = "WITNESS_KEY_HISTORY")]
    key_history: Option<PathBuf>,

    /// HTTP port to listen on
    #[arg(short, long, default_value = "8080")]
    port: u16,

    /// Host/interface to bind to (secure default: localhost)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Path to SQLite database
    #[arg(short, long, default_value = "gateway.db")]
    database: PathBuf,

    /// File holding the log's hex-encoded Ed25519 seed; required unless batching is disabled.
    #[arg(long, env = "WITNESS_LOG_KEY_FILE")]
    log_key: Option<PathBuf>,

    /// JSON list of external C2SP witnesses to submit checkpoints to (best effort).
    #[arg(long, env = "WITNESS_EXTERNAL_WITNESSES")]
    external_witnesses: Option<PathBuf>,

    /// Batch closure and log checkpoint interval in seconds; 0 disables both.
    #[arg(long, env = "WITNESS_BATCH_PERIOD_SECS", default_value_t = 60)]
    batch_period_secs: u64,

    /// Re-sign idle checkpoints on batch ticks once older than this interval; 0 disables refresh.
    #[arg(long, env = "WITNESS_CHECKPOINT_REFRESH_SECS", default_value_t = DEFAULT_CHECKPOINT_REFRESH_SECS)]
    checkpoint_refresh_secs: u64,

    #[command(flatten)]
    evidence: EvidenceArgs,

    /// Enable admin dashboard UI at /admin
    #[arg(long, default_value = "false")]
    admin_ui: bool,

    /// Admin API key required to access /admin (or set WITNESS_ADMIN_API_KEY)
    #[arg(long, env = "WITNESS_ADMIN_API_KEY")]
    admin_api_key: Option<String>,

    /// Token required for WebSocket connections (or set WITNESS_WS_AUTH_TOKEN)
    #[arg(long, env = "WITNESS_WS_AUTH_TOKEN")]
    ws_auth_token: Option<String>,

    /// Bearer token required to access /metrics (or set WITNESS_METRICS_TOKEN)
    #[arg(long, env = "WITNESS_METRICS_TOKEN")]
    metrics_token: Option<String>,

    /// Trusted reverse-proxy CIDR; may be repeated (or comma-separated in the environment).
    #[arg(
        long = "trusted-proxy",
        env = "WITNESS_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    trusted_proxies: Vec<IpNet>,

    /// Global attestation admission limit per minute.
    #[arg(
        long,
        env = "WITNESS_GLOBAL_RATE_LIMIT_PER_MINUTE",
        default_value = "600"
    )]
    global_rate_limit_per_minute: NonZeroU32,

    /// Per-IP read limit (requests/second) for `GET /v1/attestations/{hash}`; 0 = unlimited.
    #[arg(
        long = "attestation-poll-rate-limit-rps",
        env = "WITNESS_RATE_LIMIT_ATTESTATION_POLL_RPS",
        default_value = "20"
    )]
    attestation_poll_rate_limit_rps: u32,

    /// Per-IP burst capacity for `GET /v1/attestations/{hash}`.
    #[arg(
        long = "attestation-poll-rate-limit-burst",
        env = "WITNESS_RATE_LIMIT_ATTESTATION_POLL_BURST",
        default_value = "40"
    )]
    attestation_poll_rate_limit_burst: u32,

    /// Per-IP read limit (requests/second) for the remaining `/v1` GET routes; 0 = unlimited.
    #[arg(
        long = "read-rate-limit-rps",
        env = "WITNESS_RATE_LIMIT_READ_RPS",
        default_value = "5"
    )]
    read_rate_limit_rps: u32,

    /// Per-IP burst capacity for the remaining `/v1` GET routes.
    #[arg(
        long = "read-rate-limit-burst",
        env = "WITNESS_RATE_LIMIT_READ_BURST",
        default_value = "10"
    )]
    read_rate_limit_burst: u32,
}

#[derive(clap::Args, Debug)]
struct EvidenceArgs {
    /// RFC 3161 authority URL; omit to disable evidence issuance and export.
    #[arg(long, env = "WITNESS_TSA_URL")]
    tsa_url: Option<String>,

    /// PEM file containing the TSA trust anchor(s); required with --tsa-url.
    #[arg(long, env = "WITNESS_TSA_TRUST_ANCHORS", requires = "tsa_url")]
    tsa_trust_anchor: Option<PathBuf>,

    /// Optional PEM file containing intermediate certificate(s) for the TSA.
    #[arg(long, env = "WITNESS_TSA_INTERMEDIATES", requires = "tsa_url")]
    tsa_intermediates: Option<PathBuf>,

    /// Operator-configured CRL URL; repeatable (or comma-separated in the environment).
    #[arg(
        long,
        env = "WITNESS_TSA_CRL_URLS",
        value_delimiter = ',',
        requires = "tsa_url"
    )]
    tsa_crl_url: Vec<String>,

    /// Evidence batch interval in seconds; 0 disables issuance.
    #[arg(long, env = "WITNESS_EVIDENCE_PERIOD_SECS", default_value_t = 600)]
    evidence_period_secs: u64,

    /// Maximum number of receipts (two objects each) reserved per evidence batch.
    #[arg(long, env = "WITNESS_EVIDENCE_MAX_RECEIPTS", default_value = "5000", value_parser = clap::value_parser!(i64).range(1..))]
    evidence_max_receipts: i64,
}

impl EvidenceArgs {
    fn batcher(self, storage: Arc<Storage>) -> Result<Option<EvidenceBatcher>> {
        let Some(tsa_url) = self.tsa_url else {
            return Ok(None);
        };
        let fetch = Arc::new(HttpFetch::new(&tsa_url, &self.tsa_crl_url)?);
        let path = self
            .tsa_trust_anchor
            .as_deref()
            .context("--tsa-trust-anchor (WITNESS_TSA_TRUST_ANCHORS) is required with --tsa-url")?;
        let anchors = load_certificates(path, "TSA trust anchors")?;
        let intermediates = self
            .tsa_intermediates
            .as_deref()
            .map(|path| load_certificates(path, "TSA intermediates").map(|certs| certs.anchors))
            .transpose()?
            .unwrap_or_default();
        let policy = anchors.with_intermediates(intermediates.clone());
        let sources = EvidenceSources {
            intermediates,
            crl_urls: self.tsa_crl_url,
        };
        Ok(Some(EvidenceBatcher::new(
            storage,
            tsa_url,
            policy,
            sources,
            fetch,
            self.evidence_max_receipts,
        )?))
    }
}

fn load_certificates(path: &std::path::Path, label: &str) -> Result<TrustPolicy> {
    let input = std::fs::read(path)
        .with_context(|| format!("failed to read {label} at {}", path.display()))?;
    TrustPolicy::from_pem_or_der(&[input])
        .with_context(|| format!("invalid {label} at {}", path.display()))
}

fn validate_signing_window(policy: AttestationJobPolicy, config: &NetworkConfig) -> Result<()> {
    anyhow::ensure!(
        policy.signing_window_secs <= config.time_policy.max_skew_secs,
        "WITNESS_JOB_SIGNING_WINDOW_SECS ({}) exceeds time_policy.max_skew_secs ({})",
        policy.signing_window_secs,
        config.time_policy.max_skew_secs
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "witness_gateway=info,tower_http=info".into()),
        )
        .init();

    // Initialize Prometheus metrics
    let metrics_handle = metrics::init_metrics();
    tracing::info!("Prometheus metrics initialized");

    let args = Args::parse();
    let job_policy = AttestationJobPolicy::from_env()?;

    let ws_auth_token = args.ws_auth_token.filter(|token| !token.trim().is_empty());
    if ws_auth_token.is_none() {
        tracing::warn!("WebSocket disabled: WITNESS_WS_AUTH_TOKEN not set");
    }

    let read_rate_limits = ReadRateLimits {
        attestation_poll_rps: args.attestation_poll_rate_limit_rps,
        attestation_poll_burst: args.attestation_poll_rate_limit_burst,
        read_rps: args.read_rate_limit_rps,
        read_burst: args.read_rate_limit_burst,
    };
    read_rate_limits.validate()?;

    // Load network configuration
    let config_content = std::fs::read_to_string(&args.config)?;
    let network_config: NetworkConfig = serde_json::from_str(&config_content)?;

    // Validate configuration
    network_config.validate()?;
    validate_signing_window(job_policy, &network_config)?;

    for witness in &network_config.witnesses {
        if witness.auth_token.as_deref().unwrap_or("").is_empty() {
            anyhow::bail!(
                "witness '{}' is missing auth_token in network config",
                witness.id
            );
        }
        witness_gateway::http_client::check_base_url(&witness.endpoint)
            .with_context(|| format!("witness '{}' has an invalid endpoint", witness.id))?;
    }

    tracing::info!("Loaded network configuration: {}", network_config.id);
    tracing::info!("Witnesses: {}", network_config.witnesses.len());
    tracing::info!("Threshold: {}", network_config.threshold);

    // Initialize storage
    // For sqlx-sqlite: sqlite:path?mode=rwc (read-write-create)
    // The ?mode=rwc tells SQLite to create the database file if it doesn't exist
    let db_url = format!("sqlite:{}?mode=rwc", args.database.display());
    let storage = Storage::new_with_policy(&db_url, job_policy).await?;
    storage.migrate().await?;

    tracing::info!("Database initialized: {:?}", args.database);

    // Wrap in Arc for sharing
    let network_config = Arc::new(network_config);
    let storage = Arc::new(storage);

    let evidence_period = Duration::from_secs(args.evidence.evidence_period_secs);
    anyhow::ensure!(
        Instant::now().checked_add(evidence_period).is_some(),
        "--evidence-period-secs is too large"
    );
    let evidence_batcher = args.evidence.batcher(storage.clone())?;

    // Single broadcast channel shared by the confirmation workers (producer)
    // and the HTTP server (WebSocket subscribers).
    let (event_tx, _) = tokio::sync::broadcast::channel(256);

    let mut server = GatewayServer::new_with_global_limit(
        network_config.clone(),
        storage.clone(),
        metrics_handle,
        ws_auth_token,
        args.metrics_token,
        args.trusted_proxies.clone(),
        args.global_rate_limit_per_minute.get(),
    )
    .with_event_sender(event_tx.clone())
    .with_read_rate_limits(read_rate_limits)
    .with_evidence(evidence_batcher.is_some());
    if let Some(path) = args.key_history {
        let file = std::fs::File::open(&path)
            .with_context(|| format!("Failed to open key history {}", path.display()))?;
        let history: KeyHistory = serde_json::from_reader(std::io::BufReader::new(file))
            .with_context(|| format!("Failed to read key history {}", path.display()))?;
        server = server
            .with_key_history(history)
            .with_context(|| format!("Invalid key history {}", path.display()))?;
    }

    // Witness HTTP client shared between the leased attestation worker and
    // batch-manager checkpoint signing.
    let witness_client = Arc::new(NodeClient::new());

    // Start periodic batch closure and log checkpointing.
    if args.batch_period_secs == 0 {
        tracing::warn!("Batch closure and log checkpointing disabled (batch period is zero)");
    } else {
        let log_key_path = args
            .log_key
            .as_deref()
            .context("--log-key (or WITNESS_LOG_KEY_FILE) is required to sign log checkpoints")?;
        let log_key = load_log_key(log_key_path, &network_config.log.public_key)?;
        let external_witnesses = match &args.external_witnesses {
            Some(path) => load_external_witnesses(
                &std::fs::read_to_string(path).with_context(|| {
                    format!("Failed to read external witnesses {}", path.display())
                })?,
                &network_config,
            )?,
            None => Vec::new(),
        };
        tracing::info!(
            origin = %network_config.log.origin,
            external_witnesses = external_witnesses.len(),
            checkpoint_refresh_secs = args.checkpoint_refresh_secs,
            "Configured log checkpointing (refresh 0 = disabled)"
        );
        let mut batch_manager = BatchManager::new(
            network_config.clone(),
            storage.clone(),
            witness_client.clone(),
            log_key,
            Duration::from_secs(args.batch_period_secs),
        )
        .with_checkpoint_refresh(Duration::from_secs(args.checkpoint_refresh_secs))
        .with_external_witnesses(external_witnesses);
        if let Some(history) = server.verified_key_history() {
            batch_manager = batch_manager.with_key_history(history);
        }
        Arc::new(batch_manager).start();
    }

    // Create admin state if admin UI is enabled
    let admin_api_key = if args.admin_ui {
        let key = args
            .admin_api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("--admin-ui requires --admin-api-key (or WITNESS_ADMIN_API_KEY)")
            })?
            .to_string();

        tracing::info!("Admin dashboard enabled at /admin (auth required)");
        Some(key)
    } else {
        None
    };
    let admin_state = admin_api_key
        .as_ref()
        .map(|_| AdminState::new(network_config.clone(), storage.clone()));

    // Start background metrics tasks
    let start_time = Instant::now();

    // Uptime metric updater (every 60 seconds)
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let uptime = start_time.elapsed().as_secs();
            metrics::set_uptime(uptime);
        }
    });

    // Witness health checker (every 30 seconds)
    let health_config = network_config.clone();
    tokio::spawn(async move {
        let client = NodeClient::new();
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            for witness in &health_config.witnesses {
                let healthy = client.health_check(witness).await;
                metrics::set_witness_health(&witness.id, healthy);
            }
        }
    });

    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_clone = cancel.clone();
    let evidence_handle = evidence_batcher
        .filter(|_| !evidence_period.is_zero())
        .map(|batcher| tokio::spawn(batcher.run(evidence_period, cancel.clone())));
    let mut reconciler_handles = Vec::with_capacity(job_policy.workers);
    for _ in 0..job_policy.workers {
        let worker = AttestationWorker::new(
            network_config.clone(),
            storage.clone(),
            witness_client.clone(),
        )
        .with_event_tx(event_tx.clone());
        reconciler_handles.push(tokio::spawn(Reconciler::new(worker, cancel.clone()).run()));
    }

    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("failed to install SIGTERM handler");

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Received SIGINT, initiating graceful shutdown");
                }
                _ = sigterm.recv() => {
                    tracing::info!("Received SIGTERM, initiating graceful shutdown");
                }
            }
        }

        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await;
            tracing::info!("Received SIGINT, initiating graceful shutdown");
        }

        cancel_clone.cancel();
    });

    if is_non_loopback_host(&args.host) {
        tracing::warn!(
            "Gateway listening on non-loopback address {}. Traffic is unencrypted HTTP - ensure a TLS terminator (nginx, traefik, cloud load balancer) is in front.",
            args.host
        );
        if args.trusted_proxies.is_empty() {
            tracing::warn!(
                "SECURITY: no trusted proxy CIDR is configured while listening on non-loopback address {}. \
                 X-Forwarded-For headers will not be trusted.",
                args.host
            );
        }
    }

    let server_result = server
        .run(
            &args.host,
            args.port,
            admin_state,
            admin_api_key,
            cancel.clone(),
        )
        .await;
    cancel.cancel();
    if let Some(handle) = evidence_handle {
        if let Err(error) = handle.await {
            tracing::warn!("Evidence batcher ended unexpectedly: {error}");
        }
    }
    for handle in reconciler_handles {
        if let Err(error) = handle.await {
            tracing::warn!("Attestation worker task ended unexpectedly: {error}");
        }
    }
    server_result?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    use crate::is_non_loopback_host;

    #[test]
    fn startup_rejects_job_window_above_network_skew() {
        let config = witness_core::NetworkConfig {
            id: "network".to_string(),
            key_epoch: 1,
            log: witness_core::LogInfo {
                origin: "example.org/log".into(),
                public_key: String::new(),
            },
            witnesses: Vec::new(),
            threshold: 1,
            signature_scheme: witness_core::SignatureScheme::Ed25519,
            time_policy: witness_core::TimePolicy { max_skew_secs: 60 },
        };
        let policy = super::AttestationJobPolicy::new(61, 1, 10).unwrap();
        let error = super::validate_signing_window(policy, &config).unwrap_err();
        assert!(error
            .to_string()
            .contains("exceeds time_policy.max_skew_secs"));
        let policy = super::AttestationJobPolicy::new(60, 1, 10).unwrap();
        super::validate_signing_window(policy, &config).unwrap();
    }

    #[tokio::test]
    async fn cancellation_token_triggers_on_signal() {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_clone.cancel();
        });

        tokio::time::timeout(Duration::from_secs(5), cancel.cancelled())
            .await
            .expect("timed out waiting for cancellation");

        assert!(cancel.is_cancelled());
    }

    #[test]
    fn test_is_non_loopback_host() {
        assert!(!is_non_loopback_host("127.0.0.1"));
        assert!(!is_non_loopback_host("::1"));
        assert!(!is_non_loopback_host("localhost"));
        assert!(!is_non_loopback_host("LOCALHOST"));

        assert!(is_non_loopback_host("0.0.0.0"));
        assert!(is_non_loopback_host("::"));
        assert!(is_non_loopback_host("192.168.1.1"));
        assert!(is_non_loopback_host("10.0.0.1"));
        assert!(is_non_loopback_host("172.16.0.1"));
        assert!(is_non_loopback_host("public.example.com"));
    }
}
