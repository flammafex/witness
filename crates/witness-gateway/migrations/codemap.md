# crates/witness-gateway/migrations/

## Responsibility

SQL migrations for the gateway's SQLite database, compiled in via
`sqlx::migrate!("./migrations")` and applied automatically at startup
(`storage::Storage::migrate`). The pre-launch schema is a single clean-break
initial migration defining attestations, signatures, batches, cross-anchors,
signed tree heads, anchor proofs, and durable lease-based jobs.

## Design

- **Pre-launch clean break**: the initial migration intentionally represents the
  complete current schema. Databases created by the removed legacy sequence are
  not compatible and must be deleted and recreated.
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
- **Defines**: the complete current schema, including durable attestation jobs,
  individual witness signatures, batches, cross-anchors with embedded signed
  attestations, signed tree heads, log state, external anchor proofs, indexes,
  and attestation status triggers.
- **Origin**: Phase 1 pre-launch clean break.

## Flow

1. **Startup**: `Storage::new` opens the pool with WAL + busy timeout →
   `Storage::migrate` runs the single initial migration and records it in
   `_sqlx_migrations`.
2. **Runtime reads/writes** are shaped by the current schema: `reserve_job`
   inserts `pending` rows and consumes `sequences`; `claim_job` picks due
   unexpired jobs; `complete_verified_job` flips to `confirmed` under a
   matching `lease_token`; `store_batch` sets `batch_id` and fills
   `batch_attestations`; `store_sth` appends STH rows; anchor methods append
   proofs.
3. **Database reset**: databases from the removed legacy sequence are not
   upgraded; pre-launch operators must delete and recreate them.

## Integration

- **storage.rs** is the only consumer — every table is referenced by `sqlx::query`
  in that module; other gateway modules go through `Storage` and never touch SQL
  directly.
- **witness-core types** map onto these tables: `Attestation` → `attestations`,
  `WitnessSignature`/`AttestationSignatures::MultiSig` → `signatures`,
  `AttestationBatch` → `batches` +
  `batch_attestations`, `CrossAnchor` → `cross_anchors`, `SignedTreeHead` →
  `signed_tree_heads`, `ExternalAnchorProof` → `external_anchor_proofs`.
- **Future changes**: schema changes after launch must be additive and use a new
  migration version. The current one-file layout is a pre-launch exception.
