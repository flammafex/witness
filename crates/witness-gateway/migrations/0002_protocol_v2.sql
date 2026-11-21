DROP TABLE cross_anchors;
DROP TABLE external_anchor_proofs;
DROP TABLE log_state;

-- Epochs are opaque u64 values stored bit-for-bit in SQLite's signed INTEGER.
ALTER TABLE attestations ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signatures ADD COLUMN signed_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signed_tree_heads ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signed_tree_heads ADD COLUMN signatures_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE signed_tree_heads DROP COLUMN signed_attestation_json;

CREATE INDEX idx_batch_attestations_hash ON batch_attestations(hash);
