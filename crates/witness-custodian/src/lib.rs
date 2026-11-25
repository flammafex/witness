//! Custody and renewal for Witness evidence packages. Trust settings come
//! from the caller, never from the package or from network responses.

mod http;
mod storage;

pub use http::OperatorFetch;

use std::{fs, path::Path};

use anyhow::{bail, ensure, Context, Result};
use der::Decode;
use serde::Serialize;
use sqlx::sqlite::SqlitePool;
use witness_core::{
    verify_proof_bundle, verify_receipt_with_history, EvidencePackage, KeyHistory,
    NetworkVerificationConfig, SignedAttestation, EVIDENCE_PACKAGE_FORMAT,
};
use witness_evidence::{
    asn1::EvidenceRecord, record, sha256, token, validation, Digest, EvidenceError,
    EvidenceSources, Fetch, TrustPolicy, VerifiedRecord, VerifyOptions,
};

use storage::{GroupRecord, NewRecord};

pub const DEFAULT_MARGIN_DAYS: u64 = 90;
/// A due record that has not been renewed this long after its due time is
/// overdue: renewals are failing and need attention.
pub const OVERDUE_AFTER_SECONDS: u64 = 86_400;
const MAX_SKEW_SECONDS: u64 = 300;

pub struct Custodian {
    pool: SqlitePool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    Imported,
    AlreadyPresent,
    Extended,
    KeptExisting,
}

/// How urgently a record needs renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordState {
    /// Not yet within the renewal margin.
    Ok,
    /// Within the renewal margin; the next renewal pass should renew it.
    Due,
    /// Due for longer than [`OVERDUE_AFTER_SECONDS`] but still renewable.
    Overdue,
    /// The newest timestamp can no longer be verified; it cannot be renewed.
    Expired,
}

impl RecordState {
    pub fn at(now: u64, due_at: u64, expires_at: u64) -> Self {
        if now >= expires_at {
            Self::Expired
        } else if now >= due_at.saturating_add(OVERDUE_AFTER_SECONDS) {
            Self::Overdue
        } else if now >= due_at {
            Self::Due
        } else {
            Self::Ok
        }
    }

    /// Whether an operator needs to act.
    pub fn needs_attention(self) -> bool {
        matches!(self, Self::Overdue | Self::Expired)
    }
}

/// All times are Unix seconds. `expires_at` is the earlier of the document
/// and receipt expirations; `due_at` applies the renewal margin.
#[derive(Debug, Serialize)]
pub struct CustodyStatus {
    pub hash: String,
    pub tip_gen_time: u64,
    pub receipt_tip_gen_time: u64,
    pub expires_at: u64,
    pub due_at: u64,
    pub state: RecordState,
}

/// The result of one renewal pass, for logs and alerting.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PassSummary {
    /// Records renewed in this pass.
    pub renewed: usize,
    /// Renewal groups waiting for revocation evidence.
    pub pending: usize,
    /// Renewal groups that failed or conflicted.
    pub failed: usize,
    /// Records in each state after the pass.
    pub due: usize,
    pub overdue: usize,
    pub expired: usize,
    /// The earliest due time among records that are not yet due.
    pub next_due_at: Option<u64>,
}

impl PassSummary {
    /// Whether the pass needs an operator's attention: a renewal failed, or
    /// a record is overdue or expired. Waiting for a CRL is not a failure.
    pub fn needs_attention(&self) -> bool {
        self.failed > 0 || self.overdue > 0 || self.expired > 0
    }
}

pub struct RenewOptions<'a> {
    pub tsa_url: &'a str,
    pub policy: &'a TrustPolicy,
    pub sources: &'a EvidenceSources,
    pub margin_days: u64,
    pub all: bool,
}

#[derive(Debug)]
pub struct RenewalOutcome {
    pub previous_tip: Digest,
    pub status: RenewalStatus,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RenewalStatus {
    Renewed { records: usize },
    Pending { reason: String },
    Conflict,
    Failed { reason: String },
}

impl Custodian {
    pub async fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            pool: storage::open(path).await?,
        })
    }

    pub async fn import(
        &self,
        mut package: EvidencePackage,
        policy: &TrustPolicy,
        pin: &NetworkVerificationConfig,
        key_history: Option<KeyHistory>,
        now: u64,
    ) -> Result<ImportOutcome> {
        ensure!(
            package.format == EVIDENCE_PACKAGE_FORMAT,
            "unsupported evidence package format"
        );
        if let Some(history) = key_history {
            package.key_history = history;
        }
        let history = package
            .key_history
            .verify(pin)
            .context("authenticate key history against pinned network config")?;
        let receipt: SignedAttestation = serde_json::from_slice(&package.receipt.content)
            .context("parse exact receipt bytes")?;
        let hash = package.document.sha256;
        ensure!(
            receipt.attestation.hash == hash,
            "receipt is for a different document hash"
        );
        ensure!(
            sha256(&package.receipt.content) == package.receipt.sha256,
            "receipt bytes do not match receipt SHA-256"
        );
        if let Some(bundle) = &package.proof_bundle {
            ensure!(
                bundle.signed_attestation == receipt,
                "proof bundle signed attestation does not match receipt"
            );
            verify_proof_bundle(bundle, &history, now, None).context("verify proof bundle")?;
        } else {
            verify_receipt_with_history(&receipt, &history)
                .context("verify receipt with key history")?;
        }

        // Archival records must be verifiable using roots alone; operators
        // cannot be expected to have the issuer's local intermediates.
        let archival_policy = policy.clone().with_intermediates(Vec::new());
        let document = checked_record(
            package.document.evidence_record,
            &hash,
            &archival_policy,
            now,
        )
        .context("verify document evidence record")?;
        let receipt = checked_record(
            package.receipt.evidence_record,
            &package.receipt.sha256,
            &archival_policy,
            now,
        )
        .context("verify receipt evidence record")?;

        let mut tx = self.pool.begin().await?;
        // Take the write lock through the insert before reading any existing
        // records, so a concurrent renewal cannot change what we compare.
        let insert = sqlx::query(
            "INSERT INTO packages
                 (document_hash, receipt_hash, receipt_content, proof_bundle, key_history)
             VALUES (?, ?, ?, ?, ?) ON CONFLICT(document_hash) DO NOTHING",
        )
        .bind(hash.as_slice())
        .bind(package.receipt.sha256.as_slice())
        .bind(&package.receipt.content)
        .bind(
            package
                .proof_bundle
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        )
        .bind(serde_json::to_string(&package.key_history)?)
        .execute(&mut *tx)
        .await?;

        let outcome = if insert.rows_affected() == 1 {
            storage::write_record(&mut tx, &hash, "document", &document).await?;
            storage::write_record(&mut tx, &hash, "receipt", &receipt).await?;
            ImportOutcome::Imported
        } else {
            let existing = storage::stored_package(&mut tx, &hash)
                .await?
                .context("custody database has an incomplete package")?;
            let document_same = document.der == existing.document_record;
            let receipt_same = receipt.der == existing.receipt_record;
            if package.receipt.content != existing.receipt_content {
                ImportOutcome::KeptExisting
            } else if document_same && receipt_same {
                ImportOutcome::AlreadyPresent
            } else if (document_same || extends(&existing.document_record, &document.der)?)
                && (receipt_same || extends(&existing.receipt_record, &receipt.der)?)
            {
                if !document_same {
                    storage::write_record(&mut tx, &hash, "document", &document).await?;
                }
                if !receipt_same {
                    storage::write_record(&mut tx, &hash, "receipt", &receipt).await?;
                }
                ImportOutcome::Extended
            } else {
                ImportOutcome::KeptExisting
            }
        };
        tx.commit().await?;
        Ok(outcome)
    }

    /// Status at the current system time with the default margin.
    pub async fn status(&self) -> Result<Vec<CustodyStatus>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs();
        self.status_at(now, DEFAULT_MARGIN_DAYS).await
    }

    pub async fn status_at(&self, now: u64, margin_days: u64) -> Result<Vec<CustodyStatus>> {
        Ok(storage::status(&self.pool)
            .await?
            .into_iter()
            .map(|(hash, tip_gen_time, receipt_tip_gen_time, expires_at)| {
                let due_at = expires_at.saturating_sub(margin_seconds(margin_days));
                CustodyStatus {
                    hash,
                    tip_gen_time,
                    receipt_tip_gen_time,
                    expires_at,
                    due_at,
                    state: RecordState::at(now, due_at, expires_at),
                }
            })
            .collect())
    }

    /// Renew everything due, then summarize the state of every record. Errors
    /// for individual records are reported in the outcomes, not returned.
    pub async fn renewal_pass(
        &self,
        options: &RenewOptions<'_>,
        fetch: &dyn Fetch,
        clock: impl Fn() -> Result<u64>,
    ) -> Result<(Vec<RenewalOutcome>, PassSummary)> {
        let outcomes = self.renew(options, fetch, &clock).await?;
        let mut summary = PassSummary::default();
        for outcome in &outcomes {
            match &outcome.status {
                RenewalStatus::Renewed { records } => summary.renewed += records,
                RenewalStatus::Pending { .. } => summary.pending += 1,
                RenewalStatus::Conflict | RenewalStatus::Failed { .. } => summary.failed += 1,
            }
        }
        for status in self.status_at(clock()?, options.margin_days).await? {
            match status.state {
                RecordState::Ok => {
                    summary.next_due_at = Some(
                        summary
                            .next_due_at
                            .map_or(status.due_at, |next| next.min(status.due_at)),
                    )
                }
                RecordState::Due => summary.due += 1,
                RecordState::Overdue => summary.overdue += 1,
                RecordState::Expired => summary.expired += 1,
            }
        }
        Ok((outcomes, summary))
    }

    /// Clock returns Unix seconds; read it again around network I/O so an
    /// expiration during a slow request cannot slip through preflight.
    pub async fn renew(
        &self,
        options: &RenewOptions<'_>,
        fetch: &dyn Fetch,
        clock: impl Fn() -> Result<u64>,
    ) -> Result<Vec<RenewalOutcome>> {
        // Expired records cannot be renewed. Unless `all` is set, skip them
        // instead of failing on every pass; `status` reports them.
        let now = clock()?;
        let deadline = now.saturating_add(margin_seconds(options.margin_days));
        let tips = storage::due_tips(&self.pool, now, deadline, options.all).await?;
        let mut outcomes = Vec::with_capacity(tips.len());
        for tip in tips {
            let status = match self.renew_group(tip, options, fetch, &clock).await {
                Ok(status) => status,
                Err(error) => RenewalStatus::Failed {
                    reason: format!("{error:#}"),
                },
            };
            outcomes.push(RenewalOutcome {
                previous_tip: tip,
                status,
            });
        }
        Ok(outcomes)
    }

    async fn renew_group(
        &self,
        tip: Digest,
        options: &RenewOptions<'_>,
        fetch: &dyn Fetch,
        clock: &impl Fn() -> Result<u64>,
    ) -> Result<RenewalStatus> {
        let group = storage::group(&self.pool, &tip).await?;
        if group.is_empty() {
            return Ok(RenewalStatus::Conflict);
        }
        let now = clock()?;
        let archival_policy = options.policy.clone().with_intermediates(Vec::new());
        let mut expires_at = u64::MAX;
        let mut previous_gen_time = 0;
        for row in &group {
            let verified = verify_current(row, &tip, &archival_policy, now).with_context(|| {
                format!(
                    "{} record for {}",
                    row.kind,
                    hex::encode(&row.document_hash)
                )
            })?;
            expires_at = expires_at.min(verified.expires_at);
            previous_gen_time = previous_gen_time.max(tip_time(&verified)?);
        }

        let frozen = match storage::frozen_token(&self.pool, &tip).await? {
            Some(frozen) => frozen,
            None => {
                let (request, nonce) = token::request(&tip).context("build renewal request")?;
                let response = fetch
                    .post_timestamp_query(options.tsa_url, &request)
                    .await?;
                let issued = token::token_from_response(&response, &tip, nonce)
                    .context("check renewal response against request")?;
                let now = clock()?;
                ensure!(
                    now < expires_at,
                    "too late: previous TSA path expired during renewal"
                );
                let verified = token::verify(
                    &issued,
                    &tip,
                    options.policy,
                    VerifyOptions {
                        valid_at: now,
                        require_revocation: false,
                        live_at: None,
                    },
                )
                .context("verify issued renewal token")?;
                ensure!(
                    verified.gen_time.abs_diff(now) <= MAX_SKEW_SECONDS,
                    "renewal token genTime differs from the operator clock by more than 300 seconds"
                );
                ensure!(
                    verified.gen_time > previous_gen_time,
                    "renewal token genTime must be later than the previous token"
                );
                ensure!(
                    verified.gen_time < expires_at,
                    "too late: renewal token genTime is at or after previous TSA path expiry"
                );
                let frozen = match validation::complete(
                    &issued,
                    options.policy,
                    options.sources,
                    fetch,
                    now,
                )
                .await
                {
                    Ok(frozen) => frozen,
                    Err(EvidenceError::Pending(reason)) => {
                        return Ok(RenewalStatus::Pending { reason })
                    }
                    Err(error) => {
                        return Err(error).context("complete renewal revocation evidence")
                    }
                };
                let now = clock()?;
                ensure!(
                    now < expires_at,
                    "too late: previous TSA path expired during renewal"
                );
                token::verify(
                    &frozen,
                    &tip,
                    &archival_policy,
                    VerifyOptions {
                        valid_at: now,
                        require_revocation: true,
                        live_at: Some(now),
                    },
                )
                .context("check frozen renewal token at current time")?;
                storage::freeze_token(&self.pool, &tip, &frozen).await?
            }
        };

        let now = clock()?;
        ensure!(
            now < expires_at,
            "too late: previous TSA path expired during renewal"
        );
        let mut replacements = Vec::with_capacity(group.len());
        let mut renewal_expires_at = u64::MAX;
        for row in group {
            let updated = record::append_renewal(&row.record_der, &frozen)?;
            let digest = storage::digest(&row.digest)?;
            let verified =
                checked_record(updated, &digest, &archival_policy, now).with_context(|| {
                    format!(
                        "verify renewed {} record for {}",
                        row.kind,
                        hex::encode(&row.document_hash)
                    )
                })?;
            renewal_expires_at = renewal_expires_at.min(verified.expires_at.try_into()?);
            replacements.push((row, verified));
        }
        let check_deadline = || {
            let now = clock()?;
            ensure!(
                now < expires_at,
                "too late: previous TSA path expired during renewal"
            );
            ensure!(
                now < renewal_expires_at,
                "renewal TSA path expired before commit"
            );
            Ok(())
        };
        if storage::update_group(&self.pool, &tip, &replacements, check_deadline).await? {
            Ok(RenewalStatus::Renewed {
                records: replacements.len(),
            })
        } else {
            Ok(RenewalStatus::Conflict)
        }
    }

    pub async fn package(&self, hash: Digest) -> Result<EvidencePackage> {
        let mut db = self.pool.acquire().await?;
        storage::stored_package(&mut db, &hash)
            .await?
            .with_context(|| format!("no imported package for {}", hex::encode(hash)))?
            .into_package(hash)
    }

    /// Write a consistent snapshot of both records and the original receipt
    /// bytes. The JSON package carries no trust anchors.
    pub async fn export(&self, hash: Digest, out: &Path) -> Result<()> {
        let package = self.package(hash).await?;
        fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
        let proof_path = out.join("proof.json");
        if package.proof_bundle.is_none() && fs::symlink_metadata(&proof_path).is_ok() {
            bail!(
                "{} would leave a stale proof; export to another directory",
                proof_path.display()
            );
        }
        let write = |name, bytes: &[u8]| {
            let path = out.join(name);
            fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))
        };
        write("document.ers", &package.document.evidence_record)?;
        write("receipt.ers", &package.receipt.evidence_record)?;
        write("receipt.json", &package.receipt.content)?;
        write(
            "key-history.json",
            &serde_json::to_vec_pretty(&package.key_history)?,
        )?;
        if let Some(proof) = &package.proof_bundle {
            write("proof.json", &serde_json::to_vec_pretty(proof)?)?;
        }
        write("package.json", &serde_json::to_vec_pretty(&package)?)?;
        Ok(())
    }
}

fn margin_seconds(days: u64) -> u64 {
    days.saturating_mul(86_400)
}

fn extends(old_der: &[u8], new_der: &[u8]) -> Result<bool> {
    let old = EvidenceRecord::from_der(old_der).context("read stored evidence record")?;
    let new = EvidenceRecord::from_der(new_der).context("read incoming evidence record")?;
    let [old_chain] = old.archive_time_stamp_sequence.as_slice() else {
        bail!("invalid stored archive timestamp sequence")
    };
    let [new_chain] = new.archive_time_stamp_sequence.as_slice() else {
        bail!("invalid incoming archive timestamp sequence")
    };
    Ok(new_chain.len() > old_chain.len() && new_chain.starts_with(old_chain))
}

fn tip_time(verified: &VerifiedRecord) -> Result<u64> {
    verified
        .timestamps
        .last()
        .map(|tip| tip.token.gen_time)
        .context("empty verified record")
}

fn checked_record(
    der: Vec<u8>,
    digest: &Digest,
    policy: &TrustPolicy,
    now: u64,
) -> Result<NewRecord> {
    let verified = record::verify(&der, digest, policy, now)?;
    Ok(NewRecord {
        tip: record::renewal_leaf(&der)?,
        gen_time: tip_time(&verified)?.try_into()?,
        expires_at: verified.expires_at.try_into()?,
        der,
    })
}

fn verify_current(
    row: &GroupRecord,
    tip: &Digest,
    policy: &TrustPolicy,
    now: u64,
) -> Result<VerifiedRecord> {
    let digest = storage::digest(&row.digest)?;
    ensure!(
        record::renewal_leaf(&row.record_der)? == *tip,
        "stored tip does not match record"
    );
    let verified = record::verify(&row.record_der, &digest, policy, now).with_context(|| {
        if i64::try_from(now).map_or(true, |now| now >= row.expires_at) {
            "too late: previous TSA path is no longer valid"
        } else {
            "current record does not verify; renewal refused"
        }
    })?;
    ensure!(
        now < verified.expires_at,
        "too late: previous TSA path is no longer valid"
    );
    Ok(verified)
}
