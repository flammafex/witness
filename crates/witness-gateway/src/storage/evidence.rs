use anyhow::{ensure, Context, Result};
use sqlx::Row;
use witness_core::{DocumentEvidence, ReceiptEvidence, SignedAttestation};
use witness_evidence::{record, sha256, token, Digest, HashTree};

use super::Storage;

pub(crate) struct ReservedBatch {
    pub id: i64,
    pub root: Digest,
    pub nonce: u64,
    pub request_der: Vec<u8>,
    pub tsa_url: String,
}

impl Storage {
    /// Reserve both objects of each selected receipt in one write transaction.
    /// The frozen membership is independent of the log's batching.
    pub(crate) async fn reserve_evidence_batch(
        &self,
        tsa_url: &str,
        max_receipts: i64,
        now: u64,
    ) -> Result<Option<ReservedBatch>> {
        let mut tx = self.pool.begin().await?;
        // Acquire SQLite's write lock before selecting membership. Otherwise
        // concurrent writers can invalidate our deferred read snapshot.
        sqlx::query("UPDATE evidence_batches SET state = state WHERE 0")
            .execute(&mut *tx)
            .await?;
        let rows = sqlx::query(
            "SELECT hash, timestamp, network_id, sequence, key_epoch FROM attestations AS a
             WHERE status = 'confirmed'
               AND NOT EXISTS (SELECT 1 FROM evidence_objects WHERE attestation_hash = a.hash)
             ORDER BY sequence, hash LIMIT ?",
        )
        .bind(max_receipts)
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            tx.commit().await?;
            return Ok(None);
        }

        let mut receipts = Vec::with_capacity(rows.len());
        let mut leaves = Vec::with_capacity(rows.len() * 2);
        for row in rows {
            let hash: String = row.try_get("hash")?;
            let attestation = Self::attestation_from_row(&row)?;
            leaves.push(attestation.hash);
            let signed = SignedAttestation {
                attestation,
                signatures: Self::read_signatures_on(&mut tx, &hash).await?,
            };
            let content = serde_json::to_vec(&signed)?;
            leaves.push(sha256(&content));
            receipts.push((hash, content));
        }
        let root = HashTree::build(&leaves)?.root();
        let (request_der, nonce) = token::request(&root)?;
        let now = Self::u64_to_i64(now, "evidence reservation time")?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO evidence_batches
             (root, nonce, request_der, state, tsa_url, created_at, updated_at)
             VALUES (?, ?, ?, 'reserved', ?, ?, ?) RETURNING id",
        )
        .bind(root.as_slice())
        .bind(nonce as i64)
        .bind(&request_der)
        .bind(tsa_url)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        for (index, (hash, content)) in receipts.into_iter().enumerate() {
            let leaf = index * 2;
            sqlx::query(
                "INSERT INTO evidence_objects
                 (attestation_hash, kind, batch_id, leaf_index, digest, content)
                 VALUES (?1, 'document', ?2, ?3, ?4, NULL),
                        (?1, 'receipt', ?2, ?5, ?6, ?7)",
            )
            .bind(hash)
            .bind(id)
            .bind(i64::try_from(leaf)?)
            .bind(leaves[leaf].as_slice())
            .bind(i64::try_from(leaf + 1)?)
            .bind(leaves[leaf + 1].as_slice())
            .bind(content)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(Some(ReservedBatch {
            id,
            root,
            nonce,
            request_der,
            tsa_url: tsa_url.to_owned(),
        }))
    }

    pub(crate) async fn reserved_evidence_batches(&self) -> Result<Vec<ReservedBatch>> {
        sqlx::query(
            "SELECT id, root, nonce, request_der, tsa_url FROM evidence_batches
             WHERE state = 'reserved' ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| {
            Ok(ReservedBatch {
                id: row.try_get("id")?,
                root: digest(row.try_get("root")?)?,
                nonce: row.try_get::<i64, _>("nonce")? as u64,
                request_der: row.try_get("request_der")?,
                tsa_url: row.try_get("tsa_url")?,
            })
        })
        .collect()
    }

    pub(crate) async fn timestamped_evidence_batch_ids(&self) -> Result<Vec<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM evidence_batches WHERE state = 'timestamped' ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub(crate) async fn timestamped_evidence_token(&self, id: i64) -> Result<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar(
            "SELECT issued_token FROM evidence_batches WHERE id = ? AND state = 'timestamped'",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub(crate) async fn timestamp_evidence_batch(
        &self,
        id: i64,
        token: &[u8],
        gen_time: u64,
        now: u64,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE evidence_batches
             SET state = 'timestamped', issued_token = ?, gen_time = ?,
                 updated_at = ?, attempts = attempts + 1, last_error = NULL
             WHERE id = ? AND state = 'reserved'",
        )
        .bind(token)
        .bind(Self::u64_to_i64(gen_time, "token genTime")?)
        .bind(Self::u64_to_i64(now, "evidence timestamp time")?)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() != 0)
    }

    pub(crate) async fn complete_evidence_batch(
        &self,
        id: i64,
        frozen_token: &[u8],
        now: u64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE evidence_batches
             SET state = 'complete', frozen_token = ?, updated_at = ?,
                 attempts = attempts + 1, last_error = NULL
             WHERE id = ? AND state = 'timestamped'",
        )
        .bind(frozen_token)
        .bind(Self::u64_to_i64(now, "evidence completion time")?)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn note_evidence_error(
        &self,
        id: i64,
        expected_state: &str,
        error: &str,
        now: u64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE evidence_batches SET attempts = attempts + 1, last_error = ?, updated_at = ?
             WHERE id = ? AND state = ?",
        )
        .bind(Self::sanitize_job_error(error))
        .bind(Self::u64_to_i64(now, "evidence attempt time")?)
        .bind(id)
        .bind(expected_state)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn has_confirmed_receipt(&self, hash: &Digest) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attestations WHERE hash = ? AND status = 'confirmed')",
        )
        .bind(hex::encode(hash))
        .fetch_one(&self.pool)
        .await?)
    }

    /// Read one immutable completed batch and reconstruct the two records.
    pub(crate) async fn evidence_records(
        &self,
        hash: &Digest,
    ) -> Result<Option<(DocumentEvidence, ReceiptEvidence)>> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT b.id, b.root, b.frozen_token,
                    d.leaf_index AS doc_index, r.leaf_index AS receipt_index, r.content
             FROM evidence_objects AS d
             JOIN evidence_batches AS b ON b.id = d.batch_id AND b.state = 'complete'
             JOIN evidence_objects AS r ON r.attestation_hash = d.attestation_hash
                  AND r.kind = 'receipt' AND r.batch_id = b.id
             WHERE d.attestation_hash = ? AND d.kind = 'document'",
        )
        .bind(hex::encode(hash))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let rows = sqlx::query(
            "SELECT leaf_index, digest FROM evidence_objects WHERE batch_id = ? ORDER BY leaf_index",
        )
        .bind(row.try_get::<i64, _>("id")?)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let leaves = rows
            .into_iter()
            .enumerate()
            .map(|(index, leaf)| {
                ensure!(
                    leaf.try_get::<i64, _>("leaf_index")? == i64::try_from(index)?,
                    "noncontiguous evidence leaf indices"
                );
                digest(leaf.try_get("digest")?)
            })
            .collect::<Result<Vec<_>>>()?;
        let tree = HashTree::build(&leaves)?;
        ensure!(
            tree.root() == digest(row.try_get("root")?)?,
            "stored evidence root mismatch"
        );
        let doc_index = usize::try_from(row.try_get::<i64, _>("doc_index")?)?;
        let receipt_index = usize::try_from(row.try_get::<i64, _>("receipt_index")?)?;
        let content: Vec<u8> = row.try_get("content")?;
        let receipt_digest = sha256(&content);
        ensure!(
            leaves.get(doc_index) == Some(hash)
                && leaves.get(receipt_index) == Some(&receipt_digest),
            "stored evidence digest mismatch"
        );
        let token: Vec<u8> = row.try_get("frozen_token")?;
        Ok(Some((
            DocumentEvidence {
                sha256: *hash,
                evidence_record: record::create(&tree.reduced(doc_index)?, &token)?,
            },
            ReceiptEvidence {
                content,
                sha256: receipt_digest,
                evidence_record: record::create(&tree.reduced(receipt_index)?, &token)?,
            },
        )))
    }
}

fn digest(bytes: Vec<u8>) -> Result<Digest> {
    bytes
        .as_slice()
        .try_into()
        .context("invalid stored evidence digest")
}
