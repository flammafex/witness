# crates/witness-gateway/migrations/

## Responsibility

SQL migrations for the gateway's SQLite database, compiled in via
`sqlx::migrate!("./migrations")` and applied automatically at startup
(`storage::Storage::migrate`). The migrations define attestations, signatures,
batches, checkpoints, and durable lease-based jobs.

## Design

- **Pre-launch clean break**: use a new database for v0.11. Archive existing
  state instead of trying to translate old checkpoint signatures.
- **Compiled at build time**: `sqlx::migrate!` embeds the SQL and tracks applied
  versions in SQLite's `_sqlx_migrations` table; a checksum mismatch on an
  already-applied migration is a startup failure.
- **Key constraints**: the `attestations.hash` primary key is the *global
  canonical* reservation key across all networks, and `(network_id, sequence)`
  is unique — a tuple is never rewritten on retry, so signatures stay valid.
- **WAL journal mode is NOT a migration**: SQLite cannot change journal mode or
  `synchronous` inside a transaction, so those pragmas are applied per
  connection via `SqliteConnectOptions` in `storage.rs`.

## Migration

### 0001_initial_schema.sql
- Defines the baseline jobs, signatures, batches, and original log tables.

### 0002_protocol_v2.sql
- Adds key epochs and signer timestamps and removes retired tables.

### 0003_c2sp_checkpoints.sql
- Replaces the old checkpoint table with `checkpoints`, which holds the
  signed note, root, tree size, key epoch, and freshness time.

### 0004_log_index.sql
- Adds per-network append tips, indexed receipt positions and hash-only complete
  binary subtrees at every height (`log_nodes` uses a `WITHOUT ROWID` composite
  primary key). `Storage::migrate` performs a one-time,
  transactional backfill, preserving `(batch_id, merkle_index)` order and
  checking historical batch and checkpoint roots before publishing the index.
- The readiness marker commits with the entire rebuild; a failed rebuild can
  be retried without exposing a partial index. New nodes commit with each batch.

### 0005_evidence.sql
- Adds evidence batches (root, stored TSA request and nonce, token as issued,
  frozen token with CRLs, state) and evidence objects (document and receipt
  per receipt, leaf position, exact receipt bytes).

## Flow

1. **Startup**: `Storage::new` opens the pool with WAL + busy timeout →
   `Storage::migrate` runs pending migrations and records them in
   `_sqlx_migrations`.
2. **Runtime reads/writes** are shaped by the current schema: `reserve_job`
   inserts `pending` rows and consumes `sequences`; `claim_job` picks due
   unexpired jobs; `complete_verified_job` flips to `confirmed` under a
   matching `lease_token`; `store_batch` sets `batch_id` and fills
   `batch_attestations`; `store_checkpoint` persists signed notes and replaces
   notes only when the same tree has newer signatures.

## Integration

- **storage.rs** is the only consumer — every table is referenced by `sqlx::query`
  in that module; other gateway modules go through `Storage` and never touch SQL
  directly.
- **witness-core types** map onto these tables: `Attestation` → `attestations`,
   `WitnessSignature` → `signatures`,
   `AttestationBatch` → `batches` and `batch_attestations`.
- **Future changes**: use a new migration version rather than changing
   applied migrations.
