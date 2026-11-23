//! Persistent RFC 9162 complete subtrees. All writes share the batch transaction.
use super::*;
use witness_core::merkle::{hash_internal, hash_leaf};

fn node_hash(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt log node hash"))
}

impl Storage {
    pub(crate) async fn log_tip(&self, network_id: &str) -> Result<Option<(u64, i64)>> {
        let row =
            sqlx::query("SELECT tree_size, last_batch_id FROM log_tips WHERE network_id = ?1")
                .bind(network_id)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|r| {
            Ok((
                Self::nonnegative_i64_to_u64(r.get("tree_size"), "log size")?,
                r.get("last_batch_id"),
            ))
        })
        .transpose()
    }

    /// Indexed point lookups in one read snapshot; duplicates retain their order.
    pub(crate) async fn log_nodes(
        &self,
        network_id: &str,
        positions: &[(u8, u64)],
    ) -> Result<Vec<[u8; 32]>> {
        let mut tx = self.pool.begin().await?;
        let mut hashes = Vec::with_capacity(positions.len());
        for &(height, index) in positions {
            anyhow::ensure!(height <= 62, "invalid log node height");
            let bytes: Vec<u8> = sqlx::query_scalar(
                "SELECT hash FROM log_nodes WHERE network_id = ?1 AND height = ?2 AND node_index = ?3",
            )
            .bind(network_id)
            .bind(i64::from(height))
            .bind(Self::u64_to_i64(index, "node index")?)
            .fetch_one(&mut *tx)
            .await?;
            hashes.push(node_hash(bytes)?);
        }
        tx.commit().await?;
        Ok(hashes)
    }

    pub(crate) async fn log_node_range(
        &self,
        network_id: &str,
        height: u8,
        first: u64,
        count: u16,
    ) -> Result<Vec<[u8; 32]>> {
        anyhow::ensure!(height <= 62, "invalid log node height");
        let end = first
            .checked_add(u64::from(count))
            .ok_or_else(|| anyhow::anyhow!("log node range overflow"))?;
        let rows = sqlx::query(
            "SELECT node_index, hash FROM log_nodes WHERE network_id = ?1 AND height = ?2 AND node_index >= ?3 AND node_index < ?4 ORDER BY node_index",
        )
        .bind(network_id)
        .bind(i64::from(height))
        .bind(Self::u64_to_i64(first, "first node")?)
        .bind(Self::u64_to_i64(end, "node range end")?)
        .fetch_all(&self.pool)
        .await?;
        anyhow::ensure!(rows.len() == usize::from(count), "missing log nodes");
        rows.into_iter()
            .enumerate()
            .map(|(offset, row)| {
                anyhow::ensure!(
                    row.get::<i64, _>("node_index") == (first + offset as u64) as i64,
                    "noncontiguous log nodes"
                );
                node_hash(row.get("hash"))
            })
            .collect()
    }

    pub(crate) async fn has_checkpoint_in_range(
        &self,
        network_id: &str,
        min: u64,
        max: u64,
    ) -> Result<bool> {
        if min > max || min > i64::MAX as u64 {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM checkpoints WHERE network_id = ?1 AND tree_size BETWEEN ?2 AND ?3)",
        )
        .bind(network_id)
        .bind(min as i64)
        .bind(max.min(i64::MAX as u64) as i64)
        .fetch_one(&self.pool)
        .await?)
    }

    pub(super) async fn append_log_index(
        tx: &mut Transaction<'_, sqlx::Sqlite>,
        network_id: &str,
        batch_id: i64,
        hashes: &[[u8; 32]],
        leaves: &[[u8; 32]],
    ) -> Result<()> {
        let tip =
            sqlx::query("SELECT tree_size, last_batch_id FROM log_tips WHERE network_id = ?1")
                .bind(network_id)
                .fetch_optional(&mut **tx)
                .await?;
        let mut size = match tip {
            Some(row) => {
                anyhow::ensure!(
                    row.get::<i64, _>("last_batch_id") < batch_id,
                    "log batch order regression"
                );
                Self::nonnegative_i64_to_u64(row.get("tree_size"), "log size")?
            }
            None => 0,
        };
        anyhow::ensure!(hashes.len() == leaves.len(), "log leaf count mismatch");
        for (hash, leaf) in hashes.iter().zip(leaves) {
            let next = size
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("log size overflow"))?;
            Self::u64_to_i64(next, "log size")?;
            sqlx::query(
                "INSERT INTO log_positions (network_id, hash, log_index) VALUES (?1, ?2, ?3)",
            )
            .bind(network_id)
            .bind(hex::encode(hash))
            .bind(size as i64)
            .execute(&mut **tx)
            .await?;
            let mut height = 0u8;
            let mut index = size;
            let mut hash = hash_leaf(leaf);
            loop {
                sqlx::query("INSERT INTO log_nodes (network_id, height, node_index, hash) VALUES (?1, ?2, ?3, ?4)")
                    .bind(network_id)
                    .bind(i64::from(height))
                    .bind(index as i64)
                    .bind(&hash[..])
                    .execute(&mut **tx)
                    .await?;
                if index & 1 == 0 {
                    break;
                }
                let left: Vec<u8> = sqlx::query_scalar("SELECT hash FROM log_nodes WHERE network_id = ?1 AND height = ?2 AND node_index = ?3")
                    .bind(network_id)
                    .bind(i64::from(height))
                    .bind((index - 1) as i64)
                    .fetch_one(&mut **tx)
                    .await?;
                hash = hash_internal(&node_hash(left)?, &hash);
                height += 1;
                index >>= 1;
            }
            size = next;
        }
        sqlx::query("INSERT INTO log_tips (network_id, tree_size, last_batch_id) VALUES (?1, ?2, ?3) ON CONFLICT(network_id) DO UPDATE SET tree_size = excluded.tree_size, last_batch_id = excluded.last_batch_id")
            .bind(network_id)
            .bind(size as i64)
            .bind(batch_id)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// The marker, rebuilt data and checkpoint verification commit together.
    /// Its first write serializes concurrent startup/backfill on other pools.
    pub(super) async fn backfill_log_index(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query("INSERT OR IGNORE INTO log_index_ready (id) VALUES (1)")
            .execute(&mut *tx)
            .await?;
        if inserted.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(());
        }
        let mut after = 0i64;
        loop {
            let batch = sqlx::query("SELECT id, network_id, merkle_root, attestation_count FROM batches WHERE id > ?1 ORDER BY id LIMIT 1")
                .bind(after)
                .fetch_optional(&mut *tx)
                .await?;
            let Some(batch) = batch else { break };
            let id: i64 = batch.get("id");
            let network: String = batch.get("network_id");
            let rows = sqlx::query("SELECT a.hash, a.timestamp, a.network_id, a.sequence, a.key_epoch, ba.merkle_index FROM batch_attestations ba JOIN attestations a ON a.hash = ba.hash AND a.batch_id = ba.batch_id WHERE ba.batch_id = ?1 AND a.network_id = ?2 AND a.status = 'confirmed' ORDER BY ba.merkle_index")
                .bind(id)
                .bind(&network)
                .fetch_all(&mut *tx)
                .await?;
            anyhow::ensure!(
                !rows.is_empty() && rows.len() as i64 == batch.get::<i64, _>("attestation_count"),
                "invalid historical batch count"
            );
            let mut hashes = Vec::with_capacity(rows.len());
            let mut leaves = Vec::with_capacity(rows.len());
            for (position, row) in rows.iter().enumerate() {
                anyhow::ensure!(
                    row.get::<i64, _>("merkle_index") == position as i64,
                    "invalid historical batch positions"
                );
                let attestation = Self::attestation_from_row(row)?;
                hashes.push(attestation.hash);
                leaves.push(receipt_leaf(&attestation));
            }
            anyhow::ensure!(
                merkle_tree_hash(&leaves) == node_hash(batch.get("merkle_root"))?,
                "historical batch root mismatch"
            );
            Self::append_log_index(&mut tx, &network, id, &hashes, &leaves).await?;
            after = id;
        }
        // Stream checkpoints with a keyset cursor; never retain the historical log.
        let mut cursor: Option<(String, i64)> = None;
        loop {
            let row = if let Some((network, size)) = &cursor {
                sqlx::query("SELECT network_id, tree_size, root_hash FROM checkpoints WHERE (network_id, tree_size) > (?1, ?2) ORDER BY network_id, tree_size LIMIT 1")
                    .bind(network)
                    .bind(size)
                    .fetch_optional(&mut *tx)
                    .await?
            } else {
                sqlx::query("SELECT network_id, tree_size, root_hash FROM checkpoints ORDER BY network_id, tree_size LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?
            };
            let Some(row) = row else { break };
            let network: String = row.get("network_id");
            let size = Self::nonnegative_i64_to_u64(row.get("tree_size"), "checkpoint size")?;
            let mut offset = 0u64;
            let mut frontier = Vec::new();
            for height in (0..63u8).rev() {
                if size & (1u64 << height) != 0 {
                    let bytes: Vec<u8> = sqlx::query_scalar("SELECT hash FROM log_nodes WHERE network_id = ?1 AND height = ?2 AND node_index = ?3")
                        .bind(&network)
                        .bind(i64::from(height))
                        .bind((offset >> height) as i64)
                        .fetch_one(&mut *tx)
                        .await?;
                    frontier.push(node_hash(bytes)?);
                    offset += 1u64 << height;
                }
            }
            let root = frontier
                .into_iter()
                .rev()
                .reduce(|right, left| hash_internal(&left, &right))
                .unwrap_or_else(|| merkle_tree_hash(&[]));
            anyhow::ensure!(
                root == node_hash(row.get("root_hash"))?,
                "persisted checkpoint root disagrees with log index"
            );
            cursor = Some((network, size as i64));
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn batch(storage: &Storage, network: &str, start: u8, count: u8) -> (i64, Vec<[u8; 32]>) {
        let mut hashes = Vec::new();
        let mut leaves = Vec::new();
        for n in start..start + count {
            let attestation = Attestation {
                hash: [n; 32],
                timestamp: 1700000000 + u64::from(n),
                network_id: network.into(),
                sequence: u64::from(n),
                key_epoch: 1,
            };
            hashes.push(attestation.hash);
            leaves.push(receipt_leaf(&attestation));
            storage
                .store_attestation(
                    &SignedAttestation {
                        attestation,
                        signatures: vec![WitnessSignature {
                            witness_id: "w1".into(),
                            signed_at: 123,
                            signature: vec![1; 64],
                        }],
                    },
                    None,
                )
                .await
                .unwrap();
        }
        let batch = AttestationBatch {
            id: 0,
            network_id: network.into(),
            merkle_root: merkle_tree_hash(&leaves),
            period_start: 1,
            period_end: 2,
            attestation_count: u64::from(count),
        };
        let before = storage.log_tip(network).await.unwrap();
        let mut invalid = batch.clone();
        invalid.merkle_root = [0; 32];
        assert!(storage.store_batch(&invalid, &hashes).await.is_err());
        assert_eq!(storage.log_tip(network).await.unwrap(), before);
        assert_eq!(
            storage.get_log_index(network, &hashes[0]).await.unwrap(),
            None
        );
        let id = storage.store_batch(&batch, &hashes).await.unwrap();
        (id, leaves)
    }

    async fn pre_index(storage: &Storage) {
        // Emulate an on-disk v3 database, leaving receipts/checkpoints untouched.
        sqlx::raw_sql("DROP TABLE log_nodes; DROP TABLE log_positions; DROP TABLE log_tips; DROP TABLE log_index_ready; DELETE FROM _sqlx_migrations WHERE version = 4;")
            .execute(&storage.pool).await.unwrap();
    }

    #[tokio::test]
    async fn indexed_positions_subtrees_and_networks() {
        let storage = Storage::new("sqlite::memory:").await.unwrap();
        storage.migrate().await.unwrap();
        let (_, mut leaves) = batch(&storage, "a", 1, 3).await;
        let (last, rest) = batch(&storage, "a", 4, 6).await;
        leaves.extend(rest);
        batch(&storage, "b", 20, 2).await;
        assert_eq!(storage.log_tip("a").await.unwrap(), Some((9, last)));
        assert_eq!(storage.get_closed_log_size("b").await.unwrap(), 2);
        assert_eq!(storage.get_log_index("a", &[4; 32]).await.unwrap(), Some(3));
        assert_eq!(storage.get_log_index("b", &[4; 32]).await.unwrap(), None);
        for height in 0..=3 {
            let width = 1usize << height;
            for index in 0..leaves.len() / width {
                let expected = merkle_tree_hash(&leaves[index * width..(index + 1) * width]);
                assert_eq!(
                    storage
                        .log_nodes("a", &[(height, index as u64); 2])
                        .await
                        .unwrap(),
                    vec![expected; 2]
                );
            }
        }
        assert_eq!(
            storage.log_node_range("a", 0, 0, 9).await.unwrap(),
            leaves.iter().map(hash_leaf).collect::<Vec<_>>()
        );
        assert!(storage.log_node_range("a", 0, 0, 10).await.is_err());
        assert!(storage.log_nodes("a", &[(4, 0)]).await.is_err());
        assert!(storage.log_nodes("a", &[(63, 0)]).await.is_err());
        sqlx::query("UPDATE log_nodes SET hash = zeroblob(32) WHERE network_id = 'a' AND height = 0 AND node_index = 0")
            .execute(&storage.pool).await.unwrap();
        // Length corruption is rejected even if an external writer bypasses CHECK.
        sqlx::raw_sql("PRAGMA ignore_check_constraints = ON; UPDATE log_nodes SET hash = X'00' WHERE network_id = 'a' AND height = 0 AND node_index = 0;")
            .execute(&storage.pool).await.unwrap();
        assert!(storage.log_nodes("a", &[(0, 0)]).await.is_err());
    }

    #[tokio::test]
    async fn pre_index_upgrade_reopen_and_checkpoint_rollback() {
        let mut random = [0u8; 8];
        OsRng.fill_bytes(&mut random);
        let path =
            std::env::temp_dir().join(format!("witness-log-index-{}.sqlite", hex::encode(random)));
        let url = format!("sqlite://{}", path.display());
        let storage = Storage::new(&url).await.unwrap();
        storage.migrate().await.unwrap();
        let (_, mut leaves) = batch(&storage, "a", 1, 3).await;
        let (last, rest) = batch(&storage, "a", 4, 4).await;
        leaves.extend(rest);
        batch(&storage, "b", 20, 3).await;
        let checkpoint = StoredCheckpoint {
            tree_size: 7,
            root_hash: merkle_tree_hash(&leaves),
            key_epoch: 1,
            fresh_as_of: 123,
            note: "fixture".into(),
        };
        storage
            .store_checkpoint("a", &checkpoint, last)
            .await
            .unwrap();
        assert!(storage.has_checkpoint_in_range("a", 7, 7).await.unwrap());
        assert!(!storage.has_checkpoint_in_range("b", 0, 100).await.unwrap());
        pre_index(&storage).await;
        sqlx::query("UPDATE checkpoints SET root_hash = zeroblob(32)")
            .execute(&storage.pool)
            .await
            .unwrap();
        assert!(storage.migrate().await.is_err());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_nodes")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let ready: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_index_ready")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
        assert_eq!(ready, 0);
        sqlx::query("UPDATE checkpoints SET root_hash = ?1")
            .bind(&checkpoint.root_hash[..])
            .execute(&storage.pool)
            .await
            .unwrap();
        let other = Storage::new(&url).await.unwrap();
        let (first_result, second_result) = tokio::join!(storage.migrate(), other.migrate());
        first_result.unwrap();
        second_result.unwrap();
        assert_eq!(other.log_tip("a").await.unwrap(), Some((7, last)));
        other.pool.close().await;
        assert_eq!(storage.log_tip("a").await.unwrap(), Some((7, last)));
        assert_eq!(
            storage.log_node_range("a", 0, 0, 7).await.unwrap(),
            leaves.iter().map(hash_leaf).collect::<Vec<_>>()
        );
        storage.pool.close().await;
        let reopened = Storage::new(&url).await.unwrap();
        reopened.migrate().await.unwrap();
        reopened.migrate().await.unwrap();
        assert_eq!(
            reopened.get_log_index("a", &[4; 32]).await.unwrap(),
            Some(3)
        );
        assert_eq!(reopened.get_closed_log_size("b").await.unwrap(), 3);
        assert_eq!(
            reopened.get_checkpoint("a", 7).await.unwrap(),
            Some(checkpoint)
        );
        reopened.pool.close().await;
        std::fs::remove_file(&path).unwrap();
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
