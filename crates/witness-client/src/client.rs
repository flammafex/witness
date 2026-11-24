//! The [`WitnessClient`] HTTP surface and [`PollConfig`] polling semantics.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Client, RequestBuilder, StatusCode};
use serde::de::{DeserializeOwned, Error as _};
use witness_core::types::{AttestationJobResponse, AttestationJobStatus, CreateAttestationRequest};
use witness_core::{
    ConsistencyProof, EvidencePackage, KeyHistory, LogConsistencyProof, LogInclusionProof,
    NetworkConfigPublic, NetworkVerificationConfig, ProofBundle, SignedAttestation, VerifyRequest,
    VerifyResponse, EVIDENCE_PACKAGE_FORMAT,
};

use crate::error::{Error, Result};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_secs(180);

/// Configuration for [`WitnessClient::wait_for_confirmation`].
#[derive(Debug, Clone)]
pub struct PollConfig {
    /// Base polling interval. The effective wait is never below the server's
    /// `next_attempt_at` hint when `respect_next_attempt_at` is set.
    pub interval: Duration,
    /// Overall deadline for confirmation.
    pub timeout: Duration,
    /// Whether to honor the server's `next_attempt_at` hint.
    pub respect_next_attempt_at: bool,
}

impl Default for PollConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_POLL_INTERVAL,
            timeout: DEFAULT_POLL_TIMEOUT,
            respect_next_attempt_at: true,
        }
    }
}

/// Builder for [`WitnessClient`] with configurable timeout and user-agent.
pub struct WitnessClientBuilder {
    gateway_url: String,
    timeout: Duration,
    user_agent: Option<String>,
}

impl WitnessClientBuilder {
    /// Set the per-request timeout (default 30s).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the HTTP `User-Agent` header.
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Build the client.
    pub fn build(self) -> Result<WitnessClient> {
        let mut builder = Client::builder().timeout(self.timeout);
        if let Some(ua) = self.user_agent {
            builder = builder.user_agent(ua);
        }
        let client = builder.build()?;
        Ok(WitnessClient {
            client,
            gateway_url: self.gateway_url.trim_end_matches('/').to_string(),
        })
    }
}

/// A typed, keyless client for the Witness gateway.
///
/// Covers the full attestation lifecycle, the transparency-log read surface,
/// optional WebSocket push events, and local verification. The client performs
/// **no** URL filtering — the gateway-side SSRF hardening protects
/// server-initiated traffic, not client endpoint choice.
pub struct WitnessClient {
    client: Client,
    gateway_url: String,
}

impl WitnessClient {
    /// Create a client with a 30s default timeout.
    pub fn new(gateway_url: &str) -> Result<Self> {
        Self::builder(gateway_url).build()
    }

    /// Start building a client with custom timeout / user-agent.
    pub fn builder(gateway_url: &str) -> WitnessClientBuilder {
        WitnessClientBuilder {
            gateway_url: gateway_url.to_string(),
            timeout: DEFAULT_TIMEOUT,
            user_agent: None,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.gateway_url, path)
    }

    fn hash_path(hash: &[u8; 32]) -> String {
        hex::encode(hash)
    }

    /// Classify a non-2xx response. 404 on read endpoints → `NotFound`;
    /// other non-2xx → `Http`.
    async fn check_status(
        &self,
        response: reqwest::Response,
        read: bool,
    ) -> Result<reqwest::Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let body = response.text().await.unwrap_or_default();
        if read && status == StatusCode::NOT_FOUND {
            Err(Error::NotFound(body))
        } else {
            Err(Error::Http {
                status: status.as_u16(),
                body,
            })
        }
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        read: bool,
    ) -> Result<T> {
        let response = self.check_status(request.send().await?, read).await?;
        let bytes = response.bytes().await?;
        serde_json::from_slice(&bytes).map_err(Error::Decode)
    }

    fn check_job(job: &AttestationJobResponse, requested_hash: [u8; 32]) -> Result<()> {
        if job.attestation.hash != requested_hash {
            return Err(Error::ResponseMismatch {
                reason: format!(
                    "job hash {} does not match requested hash {}",
                    Self::hash_path(&job.attestation.hash),
                    Self::hash_path(&requested_hash)
                ),
            });
        }
        if let Some(signed) = &job.signed_attestation {
            if signed.attestation != job.attestation {
                return Err(Error::ResponseMismatch {
                    reason: "signed_attestation.attestation does not match job.attestation"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    // ========================================================================
    // Write path
    // ========================================================================

    /// Submit a hash for attestation. Idempotent: duplicate hashes return the
    /// canonical existing job. Rejects responses for another hash or with an
    /// inconsistent nested receipt.
    pub async fn create_attestation(&self, hash: [u8; 32]) -> Result<AttestationJobResponse> {
        let request = CreateAttestationRequest {
            hash: Self::hash_path(&hash),
        };
        let req = self
            .client
            .post(self.url("/v1/attestations"))
            .json(&request);
        #[cfg(feature = "tracing")]
        tracing::debug!(hash = %request.hash, "submitting attestation");
        let job = self.send_json(req, false).await?;
        Self::check_job(&job, hash)?;
        Ok(job)
    }

    // ========================================================================
    // Read path
    // ========================================================================

    /// Fetch the canonical attestation job for a hash.
    ///
    /// Rejects responses for another hash or with an inconsistent nested receipt.
    pub async fn get_attestation(&self, hash: [u8; 32]) -> Result<AttestationJobResponse> {
        let path = format!("/v1/attestations/{}", Self::hash_path(&hash));
        let req = self.client.get(self.url(&path));
        let job = self.send_json(req, true).await?;
        Self::check_job(&job, hash)?;
        Ok(job)
    }

    /// Poll the job endpoint until the job reaches a terminal state.
    ///
    /// - `confirmed` with a `signed_attestation` → `Ok(signed)`.
    /// - `confirmed` **without** a signed attestation is a protocol violation
    ///   and returns a `Decode` error (never a silent success).
    /// - `failed` → `Error::JobFailed`.
    /// - A mismatched job or nested attestation → `Error::ResponseMismatch`.
    /// - Timeout → `Error::ConfirmationTimeout` carrying the last status.
    ///
    /// The effective sleep per iteration is `max(poll.interval,
    /// next_attempt_at - now)` when `respect_next_attempt_at` is set, clamped
    /// to the remaining timeout. Dropping the returned future stops polling
    /// (no detached tasks).
    pub async fn wait_for_confirmation(
        &self,
        hash: [u8; 32],
        poll: PollConfig,
    ) -> Result<SignedAttestation> {
        let start = Instant::now();
        let deadline = start + poll.timeout;
        let mut last_status = AttestationJobStatus::Pending;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ConfirmationTimeout {
                    hash: Self::hash_path(&hash),
                    elapsed: start.elapsed(),
                    last_status,
                });
            }

            // The client-wide timeout is only an upper bound for ordinary
            // requests. Each poll attempt gets the time left on this absolute
            // deadline so a slow HTTP request cannot restart the polling clock.
            let req = self
                .client
                .get(self.url(&format!("/v1/attestations/{}", Self::hash_path(&hash))));
            let job: AttestationJobResponse =
                match tokio::time::timeout(remaining, self.send_json(req.timeout(remaining), true))
                    .await
                {
                    Ok(Ok(job)) => job,
                    Err(_) => {
                        return Err(Error::ConfirmationTimeout {
                            hash: Self::hash_path(&hash),
                            elapsed: start.elapsed(),
                            last_status,
                        })
                    }
                    Ok(Err(Error::Transport(error))) if error.is_timeout() => {
                        return Err(Error::ConfirmationTimeout {
                            hash: Self::hash_path(&hash),
                            elapsed: start.elapsed(),
                            last_status,
                        })
                    }
                    Ok(Err(error)) => return Err(error),
                };
            if Instant::now() >= deadline {
                return Err(Error::ConfirmationTimeout {
                    hash: Self::hash_path(&hash),
                    elapsed: start.elapsed(),
                    last_status,
                });
            }
            Self::check_job(&job, hash)?;
            last_status = job.status;

            match job.status {
                AttestationJobStatus::Confirmed => {
                    return job.signed_attestation.ok_or_else(|| {
                        Error::Decode(serde_json::Error::custom(format!(
                            "job for hash {} reported confirmed without a signed_attestation",
                            Self::hash_path(&hash)
                        )))
                    });
                }
                AttestationJobStatus::Failed => {
                    return Err(Error::JobFailed {
                        hash: Self::hash_path(&hash),
                        attempts: job.attempts,
                        last_error: job.last_error,
                    });
                }
                AttestationJobStatus::Pending | AttestationJobStatus::Retryable => {}
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ConfirmationTimeout {
                    hash: Self::hash_path(&hash),
                    elapsed: start.elapsed(),
                    last_status,
                });
            }
            let mut sleep = poll.interval;
            if poll.respect_next_attempt_at {
                if let Some(next) = job.next_attempt_at {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let hint = Duration::from_secs(next.saturating_sub(now));
                    sleep = sleep.max(hint);
                }
            }
            sleep = sleep.min(remaining);
            #[cfg(feature = "tracing")]
            tracing::debug!(hash = %Self::hash_path(&hash), ?sleep, "polling attestation job");
            if tokio::time::timeout(remaining, tokio::time::sleep(sleep))
                .await
                .is_err()
            {
                return Err(Error::ConfirmationTimeout {
                    hash: Self::hash_path(&hash),
                    elapsed: start.elapsed(),
                    last_status,
                });
            }
        }
    }

    /// Fetch a receipt and optional log inclusion proof, bound to the requested hash.
    pub async fn bundle(&self, hash: [u8; 32]) -> Result<ProofBundle> {
        let path = format!("/v1/bundle/{}", Self::hash_path(&hash));
        let req = self.client.get(self.url(&path));
        let bundle: ProofBundle = self.send_json(req, true).await?;
        crate::verify::check_hash(&bundle.signed_attestation, hash)?;
        Ok(bundle)
    }

    /// Fetch a completed evidence package (`GET /v1/evidence/{hash}`).
    ///
    /// Checks the package format and requested document hash, but does not
    /// verify the evidence records, receipt, or proof bundle.
    pub async fn evidence(&self, hash: [u8; 32]) -> Result<EvidencePackage> {
        let path = format!("/v1/evidence/{}", Self::hash_path(&hash));
        let package: EvidencePackage = self
            .send_json(self.client.get(self.url(&path)), true)
            .await?;
        if package.format != EVIDENCE_PACKAGE_FORMAT {
            return Err(Error::ResponseMismatch {
                reason: "unsupported evidence package format".to_owned(),
            });
        }
        if package.document.sha256 != hash {
            return Err(Error::ResponseMismatch {
                reason: format!(
                    "evidence document hash {} does not match requested hash {}",
                    Self::hash_path(&package.document.sha256),
                    Self::hash_path(&hash)
                ),
            });
        }
        Ok(package)
    }

    /// Check gateway health (`{"status":"ok"}`).
    pub async fn health(&self) -> Result<()> {
        let req = self.client.get(self.url("/health"));
        let response = self.check_status(req.send().await?, true).await?;
        let bytes = response.bytes().await?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(Error::Decode)?;
        if value.get("status").and_then(|s| s.as_str()) == Some("ok") {
            Ok(())
        } else {
            Err(Error::Decode(serde_json::Error::custom(
                "unexpected health response",
            )))
        }
    }

    // ========================================================================
    // Config surfaces
    // ========================================================================

    /// Fetch the public config (`GET /v1/config`).
    ///
    /// This is **informational only** (witness count, scheme, threshold). It is
    /// **not** a trust anchor and is insufficient for verification — use an
    /// independently pinned [`NetworkVerificationConfig`].
    pub async fn public_config(&self) -> Result<NetworkConfigPublic> {
        let req = self.client.get(self.url("/v1/config"));
        self.send_json(req, true).await
    }

    /// Fetch the secret-free [`NetworkVerificationConfig`] (`GET /v1/network`):
    /// epoch, witness public keys, threshold, scheme, and time policy.
    /// Using these keys as a trust anchor means explicitly trusting the gateway.
    pub async fn network(&self) -> Result<NetworkVerificationConfig> {
        let req = self.client.get(self.url("/v1/network"));
        self.send_json(req, true).await
    }

    /// Fetch the unverified key history. Authenticate it with [`KeyHistory::verify`].
    pub async fn key_history(&self) -> Result<KeyHistory> {
        let req = self.client.get(self.url("/v1/key-history"));
        self.send_json(req, true).await
    }

    // ========================================================================
    // Transparency log
    // ========================================================================

    /// Latest C2SP checkpoint note.
    pub async fn checkpoint(&self) -> Result<String> {
        #[derive(serde::Deserialize)]
        struct Response {
            checkpoint: String,
        }
        let req = self.client.get(self.url("/v1/log/checkpoint"));
        let response: Response = self.send_json(req, true).await?;
        Ok(response.checkpoint)
    }

    /// Look up a historical checkpoint note, rejecting a different tree size.
    pub async fn checkpoint_at_size(&self, tree_size: u64) -> Result<String> {
        #[derive(serde::Deserialize)]
        struct Response {
            checkpoint: String,
        }
        let path = format!("/v1/log/checkpoint/{}", tree_size);
        let req = self.client.get(self.url(&path));
        let response: Response = self.send_json(req, true).await?;
        let note =
            witness_core::note::Note::parse(&response.checkpoint).map_err(Error::Verification)?;
        let checkpoint =
            witness_core::Checkpoint::from_note_text(&note.text).map_err(Error::Verification)?;
        if checkpoint.tree_size != tree_size {
            return Err(Error::ResponseMismatch {
                reason: "checkpoint is not for the requested tree size".into(),
            });
        }
        Ok(response.checkpoint)
    }

    /// Consistency proof linking two published checkpoints.
    pub async fn consistency(&self, first: u64, second: u64) -> Result<LogConsistencyProof> {
        let path = format!("/v1/log/consistency?first={}&second={}", first, second);
        let req = self.client.get(self.url(&path));
        self.send_json(req, true).await
    }

    /// Fetch a bare RFC 9162 consistency proof, without requiring checkpoints at
    /// either size. Verify the hashes against independently obtained heads.
    pub async fn consistency_proof(&self, first: u64, second: u64) -> Result<ConsistencyProof> {
        let req = self
            .client
            .get(self.url("/v1/log/consistency-proof"))
            .query(&[("first", first), ("second", second)]);
        let proof: ConsistencyProof = self.send_json(req, true).await?;
        if (proof.first, proof.second) != (first, second) {
            return Err(Error::ResponseMismatch {
                reason: format!(
                    "consistency proof is not for the requested sizes {first}→{second}"
                ),
            });
        }
        Ok(proof)
    }

    /// Fetch a signer's latest checkpoint directly from its public base URL.
    /// A signer with no checkpoint returns [`Error::NotFound`]. This does not
    /// authenticate the checkpoint; verify the signature against trusted keys.
    pub async fn signer_checkpoint(&self, signer_base_url: &str, origin: &str) -> Result<String> {
        use sha2::{Digest, Sha256};
        let url = format!(
            "{}/{}/checkpoint",
            signer_base_url.trim_end_matches('/'),
            hex::encode(Sha256::digest(origin.as_bytes()))
        );
        let response = self.client.get(url).send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await?;
            return Err(if status.as_u16() == 404 {
                Error::NotFound(body)
            } else {
                Error::Http {
                    status: status.as_u16(),
                    body,
                }
            });
        }
        Ok(response.text().await?)
    }

    /// RFC 9162 inclusion proof for the receipt leaf at `tree_size`.
    pub async fn log_proof(&self, hash: [u8; 32], tree_size: u64) -> Result<LogInclusionProof> {
        let path = format!(
            "/v1/log/proof?hash={}&tree_size={}",
            Self::hash_path(&hash),
            tree_size
        );
        let req = self.client.get(self.url(&path));
        let proof: LogInclusionProof = self.send_json(req, true).await?;
        if proof.tree_size != tree_size {
            return Err(Error::ResponseMismatch {
                reason: format!("log proof is not for the requested tree size {tree_size}"),
            });
        }
        Ok(proof)
    }

    // ========================================================================
    // Push (feature = "ws")
    // ========================================================================

    /// Subscribe to attestation events over WebSocket.
    ///
    /// If a token is supplied, performs the first-message auth handshake
    /// (`{"type":"auth_required"}` → reply `{"token": ...}` within the server's
    /// 5s window). A close code of 4001 indicates an auth failure.
    #[cfg(feature = "ws")]
    pub async fn subscribe_events(
        &self,
        token: Option<String>,
    ) -> Result<impl futures_util::Stream<Item = Result<crate::AttestationEvent>>> {
        crate::ws::subscribe_events(&self.gateway_url, token).await
    }

    // ========================================================================
    // Remote verification (non-authoritative)
    // ========================================================================

    /// Ask the gateway to verify an attestation (`POST /v1/verify`).
    ///
    /// **Non-authoritative**: this is the gateway's opinion. Prefer
    /// [`crate::verify`] for a trust-minimizing verdict.
    pub async fn verify_remote(&self, signed: &SignedAttestation) -> Result<VerifyResponse> {
        let request = VerifyRequest {
            attestation: signed.clone(),
        };
        let req = self.client.post(self.url("/v1/verify")).json(&request);
        self.send_json(req, false).await
    }
}
