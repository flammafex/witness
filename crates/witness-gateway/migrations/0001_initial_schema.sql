CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id TEXT NOT NULL,
    merkle_root BLOB NOT NULL,
    period_start INTEGER NOT NULL,
    period_end INTEGER NOT NULL,
    attestation_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS attestations (
    hash TEXT PRIMARY KEY,
    timestamp INTEGER NOT NULL,
    network_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    batch_id INTEGER REFERENCES batches(id),
    status TEXT NOT NULL DEFAULT 'confirmed',
    lease_token TEXT,
    lease_expires_at INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER,
    last_error TEXT,
    completed_at INTEGER
);

CREATE TABLE IF NOT EXISTS signatures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hash TEXT NOT NULL,
    witness_id TEXT NOT NULL,
    signature BLOB NOT NULL,
    FOREIGN KEY (hash) REFERENCES attestations(hash),
    UNIQUE(hash, witness_id)
);

CREATE TABLE IF NOT EXISTS batch_attestations (
    batch_id INTEGER NOT NULL,
    hash TEXT NOT NULL,
    merkle_index INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(id),
    FOREIGN KEY (hash) REFERENCES attestations(hash),
    PRIMARY KEY (batch_id, hash)
);

CREATE TABLE IF NOT EXISTS cross_anchors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL,
    witnessing_network TEXT NOT NULL,
    witness_attestation_json TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);

CREATE TABLE IF NOT EXISTS sequences (
    network_id TEXT PRIMARY KEY,
    next_val INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS external_anchor_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    proof_json TEXT NOT NULL,
    anchored_data BLOB,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);

CREATE INDEX IF NOT EXISTS idx_external_anchors_batch
ON external_anchor_proofs(batch_id);

CREATE TABLE IF NOT EXISTS signed_tree_heads (
    tree_size INTEGER NOT NULL,
    network_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    root_hash BLOB NOT NULL,
    batch_id INTEGER NOT NULL,
    signed_attestation_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (network_id, tree_size),
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);

CREATE INDEX IF NOT EXISTS idx_sth_batch_id
    ON signed_tree_heads(batch_id);
CREATE INDEX IF NOT EXISTS idx_sth_network_latest
    ON signed_tree_heads(network_id, tree_size DESC);

CREATE TABLE IF NOT EXISTS log_state (
    network_id TEXT PRIMARY KEY,
    current_root BLOB NOT NULL,
    tree_size INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attestations_timestamp
    ON attestations(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_attestations_status
    ON attestations(status);
CREATE UNIQUE INDEX idx_attestations_network_sequence
    ON attestations(network_id, sequence);
CREATE INDEX idx_attestation_jobs_due
    ON attestations(status, next_attempt_at, lease_expires_at, sequence, hash);

CREATE INDEX IF NOT EXISTS idx_cross_anchors_batch
    ON cross_anchors(batch_id);

CREATE TRIGGER attestations_status_insert
BEFORE INSERT ON attestations
WHEN NEW.status NOT IN ('pending', 'retryable', 'confirmed', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'invalid attestation job status');
END;

CREATE TRIGGER attestations_status_update
BEFORE UPDATE OF status ON attestations
WHEN NEW.status NOT IN ('pending', 'retryable', 'confirmed', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'invalid attestation job status');
END;
