CREATE TABLE packages (
    document_hash BLOB NOT NULL PRIMARY KEY CHECK (length(document_hash) = 32),
    receipt_hash BLOB NOT NULL CHECK (length(receipt_hash) = 32),
    receipt_content BLOB NOT NULL,
    proof_bundle TEXT,
    key_history TEXT NOT NULL
);

CREATE TABLE records (
    document_hash BLOB NOT NULL REFERENCES packages(document_hash) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('document', 'receipt')),
    record_der BLOB NOT NULL,
    tip BLOB NOT NULL CHECK (length(tip) = 32),
    gen_time INTEGER NOT NULL CHECK (gen_time >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at >= gen_time),
    PRIMARY KEY (document_hash, kind)
);

CREATE INDEX records_by_tip ON records(tip);
CREATE INDEX records_by_expiry ON records(expires_at, tip);

-- An accepted, complete token is immutable and can be reused after a restart
-- or by a competing worker. No network I/O takes place in the records' CAS.
CREATE TABLE renewals (
    previous_tip BLOB NOT NULL PRIMARY KEY CHECK (length(previous_tip) = 32),
    token_der BLOB NOT NULL
);
