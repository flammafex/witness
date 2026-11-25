use std::path::Path;

use anyhow::{Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqliteSynchronous};
use witness_core::{DocumentEvidence, EvidencePackage, ReceiptEvidence, EVIDENCE_PACKAGE_FORMAT};
use witness_evidence::Digest;

pub(crate) async fn open(path: &Path) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full);
    let pool = SqlitePool::connect_with(options)
        .await
        .with_context(|| format!("open custody database {}", path.display()))?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("initialize custody database")?;
    Ok(pool)
}

pub(crate) struct NewRecord {
    pub(crate) der: Vec<u8>,
    pub(crate) tip: Digest,
    pub(crate) gen_time: i64,
    pub(crate) expires_at: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct GroupRecord {
    pub(crate) document_hash: Vec<u8>,
    pub(crate) kind: String,
    pub(crate) digest: Vec<u8>,
    pub(crate) record_der: Vec<u8>,
    pub(crate) expires_at: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct StoredPackage {
    pub(crate) document_record: Vec<u8>,
    pub(crate) receipt_record: Vec<u8>,
    pub(crate) receipt_content: Vec<u8>,
    receipt_hash: Vec<u8>,
    proof_bundle: Option<String>,
    key_history: String,
}

impl StoredPackage {
    pub(crate) fn into_package(self, hash: Digest) -> Result<EvidencePackage> {
        Ok(EvidencePackage {
            format: EVIDENCE_PACKAGE_FORMAT.into(),
            document: DocumentEvidence {
                sha256: hash,
                evidence_record: self.document_record,
            },
            receipt: ReceiptEvidence {
                sha256: digest(&self.receipt_hash)?,
                content: self.receipt_content,
                evidence_record: self.receipt_record,
            },
            proof_bundle: self
                .proof_bundle
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .context("read stored proof bundle")?,
            key_history: serde_json::from_str(&self.key_history)
                .context("read stored key history")?,
        })
    }
}

pub(crate) async fn stored_package(
    db: &mut sqlx::SqliteConnection,
    hash: &Digest,
) -> Result<Option<StoredPackage>> {
    Ok(sqlx::query_as(
        "SELECT d.record_der AS document_record, r.record_der AS receipt_record,
                p.receipt_content, p.receipt_hash, p.proof_bundle, p.key_history
         FROM packages p
         JOIN records d ON p.document_hash = d.document_hash AND d.kind = 'document'
         JOIN records r ON p.document_hash = r.document_hash AND r.kind = 'receipt'
         WHERE p.document_hash = ?",
    )
    .bind(hash.as_slice())
    .fetch_optional(db)
    .await?)
}

pub(crate) async fn write_record(
    db: &mut sqlx::SqliteConnection,
    document_hash: &Digest,
    kind: &str,
    record: &NewRecord,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO records (document_hash, kind, record_der, tip, gen_time, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(document_hash, kind) DO UPDATE SET
             record_der = excluded.record_der, tip = excluded.tip,
             gen_time = excluded.gen_time, expires_at = excluded.expires_at",
    )
    .bind(document_hash.as_slice())
    .bind(kind)
    .bind(&record.der)
    .bind(record.tip.as_slice())
    .bind(record.gen_time)
    .bind(record.expires_at)
    .execute(db)
    .await?;
    Ok(())
}

/// Per document: hash, document and receipt tip times, earliest expiry.
pub(crate) async fn status(pool: &SqlitePool) -> Result<Vec<(String, u64, u64, u64)>> {
    let rows: Vec<(Vec<u8>, i64, i64, i64)> = sqlx::query_as(
        "SELECT d.document_hash, d.gen_time, r.gen_time, min(d.expires_at, r.expires_at)
         FROM records d JOIN records r ON d.document_hash = r.document_hash
         WHERE d.kind = 'document' AND r.kind = 'receipt' ORDER BY d.document_hash",
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(hash, doc_time, receipt_time, expires_at)| {
            Ok((
                hex::encode(hash),
                u64::try_from(doc_time)?,
                u64::try_from(receipt_time)?,
                u64::try_from(expires_at)?,
            ))
        })
        .collect()
}

/// Tips of records due by `deadline` that have not expired at `now`, or every
/// tip when `all` is set.
pub(crate) async fn due_tips(
    pool: &SqlitePool,
    now: u64,
    deadline: u64,
    all: bool,
) -> Result<Vec<Digest>> {
    let tips: Vec<Vec<u8>> = if all {
        sqlx::query_scalar("SELECT DISTINCT tip FROM records ORDER BY tip")
            .fetch_all(pool)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT tip FROM records WHERE expires_at <= ? AND expires_at > ? ORDER BY tip",
        )
        .bind(i64::try_from(deadline).unwrap_or(i64::MAX))
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .fetch_all(pool)
        .await?
    };
    tips.iter().map(|tip| digest(tip)).collect()
}

pub(crate) async fn group(pool: &SqlitePool, tip: &Digest) -> Result<Vec<GroupRecord>> {
    Ok(sqlx::query_as(
        "SELECT r.document_hash, r.kind,
                CASE r.kind WHEN 'document' THEN r.document_hash ELSE p.receipt_hash END AS digest,
                r.record_der, r.expires_at
         FROM records r JOIN packages p ON r.document_hash = p.document_hash
         WHERE r.tip = ? ORDER BY r.document_hash, r.kind",
    )
    .bind(tip.as_slice())
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn frozen_token(pool: &SqlitePool, tip: &Digest) -> Result<Option<Vec<u8>>> {
    Ok(
        sqlx::query_scalar("SELECT token_der FROM renewals WHERE previous_tip = ?")
            .bind(tip.as_slice())
            .fetch_optional(pool)
            .await?,
    )
}

pub(crate) async fn freeze_token(pool: &SqlitePool, tip: &Digest, token: &[u8]) -> Result<Vec<u8>> {
    sqlx::query(
        "INSERT INTO renewals (previous_tip, token_der) VALUES (?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(tip.as_slice())
    .bind(token)
    .execute(pool)
    .await?;
    // A competing process may have won this insert. Use only the frozen
    // bytes actually saved in the database.
    frozen_token(pool, tip)
        .await?
        .context("saved renewal token is missing")
}

pub(crate) async fn update_group(
    pool: &SqlitePool,
    tip: &Digest,
    replacements: &[(GroupRecord, NewRecord)],
    check_deadline: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    for (old, new) in replacements {
        let changed = sqlx::query(
            "UPDATE records SET record_der = ?, tip = ?, gen_time = ?, expires_at = ?
             WHERE document_hash = ? AND kind = ? AND tip = ? AND record_der = ?",
        )
        .bind(&new.der)
        .bind(new.tip.as_slice())
        .bind(new.gen_time)
        .bind(new.expires_at)
        .bind(&old.document_hash)
        .bind(&old.kind)
        .bind(tip.as_slice())
        .bind(&old.record_der)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(false);
        }
    }
    // An import may have added a member while the TSA request was in flight.
    // Do not commit a partial group in that case.
    let remaining: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM records WHERE tip = ?)")
        .bind(tip.as_slice())
        .fetch_one(&mut *tx)
        .await?;
    if remaining {
        tx.rollback().await?;
        return Ok(false);
    }
    if let Err(error) = check_deadline() {
        tx.rollback().await?;
        return Err(error);
    }
    tx.commit().await?;
    Ok(true)
}

pub(crate) fn digest(bytes: &[u8]) -> Result<Digest> {
    bytes.try_into().context("invalid stored SHA-256 digest")
}
