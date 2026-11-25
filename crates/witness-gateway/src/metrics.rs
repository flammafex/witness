//! Prometheus metrics for Witness Gateway

use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::time::Instant;

/// Initialize the Prometheus metrics exporter
pub fn init_metrics() -> PrometheusHandle {
    PrometheusBuilder::new()
        .install_recorder()
        .expect("Failed to install Prometheus recorder")
}

/// Record a successful attestation
pub fn record_attestation() {
    counter!("witness_attestations_total").increment(1);
}

/// Record signatures collected from witnesses
pub fn record_signatures(witness_id: &str) {
    counter!("witness_signatures_collected", "witness" => witness_id.to_string()).increment(1);
}

/// Record a batch creation
pub fn record_batch() {
    counter!("witness_batches_total").increment(1);
}

/// Record a failed evidence step: `timestamp`, `complete`, or `pending`
/// (waiting for a CRL issued after the token).
pub fn record_evidence_failure(stage: &'static str) {
    counter!("witness_evidence_failures_total", "stage" => stage).increment(1);
}

/// Publish evidence batch counts and ages (Unix seconds).
pub fn set_evidence_state(
    reserved: u64,
    timestamped: u64,
    complete: u64,
    oldest_unfinished_age: u64,
    receipts_waiting: u64,
    last_complete_at: Option<u64>,
) {
    for (state, count) in [
        ("reserved", reserved),
        ("timestamped", timestamped),
        ("complete", complete),
    ] {
        gauge!("witness_evidence_batches", "state" => state).set(count as f64);
    }
    gauge!("witness_evidence_oldest_unfinished_age_seconds").set(oldest_unfinished_age as f64);
    gauge!("witness_evidence_receipts_waiting").set(receipts_waiting as f64);
    if let Some(at) = last_complete_at {
        gauge!("witness_evidence_last_complete_timestamp_seconds").set(at as f64);
    }
}

/// Update the 24h attestation gauge
pub fn set_attestations_24h(count: u64) {
    gauge!("witness_attestations_24h").set(count as f64);
}

/// Update witness health status
pub fn set_witness_health(witness_id: &str, healthy: bool) {
    gauge!("witness_witness_health", "witness" => witness_id.to_string()).set(if healthy {
        1.0
    } else {
        0.0
    });
}

/// Update uptime gauge
pub fn set_uptime(seconds: u64) {
    gauge!("witness_uptime_seconds").set(seconds as f64);
}

/// Helper for timing request duration
pub struct RequestTimer {
    start: Instant,
    endpoint: &'static str,
}

impl RequestTimer {
    pub fn new(endpoint: &'static str) -> Self {
        Self {
            start: Instant::now(),
            endpoint,
        }
    }
}

impl Drop for RequestTimer {
    fn drop(&mut self) {
        let duration = self.start.elapsed().as_secs_f64();
        histogram!("witness_request_duration_seconds", "endpoint" => self.endpoint)
            .record(duration);
    }
}
