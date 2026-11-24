CREATE TABLE evidence_batches (
    id INTEGER PRIMARY KEY,
    root BLOB NOT NULL CHECK (length(root) = 32),
    -- Opaque u64 nonce stored bit-for-bit as a signed SQLite INTEGER.
    nonce INTEGER NOT NULL,
    request_der BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'timestamped', 'complete')),
    issued_token BLOB,
    frozen_token BLOB,
    gen_time INTEGER,
    tsa_url TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((state = 'reserved' AND issued_token IS NULL AND gen_time IS NULL)
        OR (state <> 'reserved' AND issued_token IS NOT NULL AND gen_time IS NOT NULL)),
    CHECK ((state = 'complete') = (frozen_token IS NOT NULL))
);

CREATE INDEX idx_evidence_batches_unfinished ON evidence_batches(state, id)
    WHERE state IN ('reserved', 'timestamped');

CREATE TABLE evidence_objects (
    attestation_hash TEXT NOT NULL REFERENCES attestations(hash),
    kind TEXT NOT NULL CHECK (kind IN ('document', 'receipt')),
    batch_id INTEGER NOT NULL REFERENCES evidence_batches(id),
    leaf_index INTEGER NOT NULL CHECK (leaf_index >= 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    content BLOB,
    PRIMARY KEY (attestation_hash, kind),
    UNIQUE (batch_id, leaf_index),
    CHECK ((kind = 'receipt') = (content IS NOT NULL))
);
