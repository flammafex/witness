-- C2SP checkpoints (v0.11). Checkpoints are stored as the exact signed note
-- served to clients and witnesses. v0.10 JSON tree heads cannot be verified
-- by v0.11 clients, so they are dropped; the log leaves (batches) are kept and
-- the gateway publishes a fresh C2SP checkpoint for them on its next tick.
DROP INDEX IF EXISTS idx_sth_batch_id;
DROP INDEX IF EXISTS idx_sth_network_latest;
DROP TABLE signed_tree_heads;

CREATE TABLE checkpoints (
    network_id TEXT NOT NULL,
    tree_size INTEGER NOT NULL,
    root_hash BLOB NOT NULL,
    key_epoch INTEGER NOT NULL,
    -- Threshold-th newest signer cosignature time (Unix seconds).
    fresh_as_of INTEGER NOT NULL,
    note TEXT NOT NULL,
    batch_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (network_id, tree_size),
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);

CREATE INDEX idx_checkpoints_batch_id ON checkpoints(batch_id);
