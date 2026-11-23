-- Hash-only complete binary subtrees; positions are aligned subtree indices.
CREATE TABLE log_index_ready (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);
CREATE TABLE log_tips (
    network_id TEXT PRIMARY KEY,
    tree_size INTEGER NOT NULL CHECK (tree_size > 0),
    last_batch_id INTEGER NOT NULL REFERENCES batches(id)
);
CREATE TABLE log_positions (
    network_id TEXT NOT NULL,
    hash TEXT NOT NULL,
    log_index INTEGER NOT NULL CHECK (log_index >= 0),
    PRIMARY KEY (network_id, hash),
    UNIQUE (network_id, log_index)
);
CREATE TABLE log_nodes (
    network_id TEXT NOT NULL,
    height INTEGER NOT NULL CHECK (height BETWEEN 0 AND 62),
    node_index INTEGER NOT NULL CHECK (node_index >= 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    PRIMARY KEY (network_id, height, node_index)
) WITHOUT ROWID;
