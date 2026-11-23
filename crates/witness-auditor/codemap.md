# crates/witness-auditor/

## Responsibility

Independent, keyless C2SP checkpoint auditor. Remembers accepted log positions
across restarts, checks authenticated consistency proofs, and detects rollback,
same-size forks, stale checkpoints and inconsistent witness views.

## Modules

- `src/main.rs`: clap `check`, `watch`, `status`, `history`. Check/watch require
  an independently supplied `--network-config`. Global repeatable
  `--signer ID=URL` and `--monitor-witness VKEY=URL` configure direct monitoring;
  global `--witness-policy FILE` requires independent cosignatures.
  Keep repetitions of the same global option on one side of the subcommand:
  clap propagation replaces rather than merges values split across both sides.
- `src/client.rs`: HTTP reads of gateway `/checkpoint` (plain text),
  `/v1/key-history`, `/v1/log/consistency` and
  `/v1/log/consistency-proof`. Witness monitoring reads text from
  `<base>/<lowercase SHA-256(origin)>/checkpoint`; 404 means no checkpoint.
- `src/audit.rs`: authenticates history against the pin, calls core
  `verify_checkpoint` with optional policy, uses threshold-derived
  `fresh_as_of` for freshness, and compares against persistent state.
  Growth requires `verify_log_consistency` and exact binding of both verified
  checkpoint bodies to observed positions. Same-size refreshes may only advance
  freshness, never change roots. Direct signer and external witness notes use
  `verify_witness_checkpoint` over non-compromised authenticated epochs, reject
  configured signer keys paired with a different epoch's log key, reject
  future timestamps, and compare roots/consistency with the gateway and peers.
  Unavailable monitoring endpoints/proofs are not evidence of a split view.
- `src/storage.rs`: SQLite WAL persistence of `VerifiedCheckpoint` values and
  append-only failures. Existing SQL table/column names remain internal:
  `audited_sths.network_id` stores origin, `timestamp` stores `fresh_as_of`,
  `signed_attestation_json` stores `{ verified, note }`, preserving the complete
  verified C2SP checkpoint and its original signed note. Status/history continue
  to expose verified positions. Split-view evidence contains actual gateway and
  witness signed notes, earlier conflicting peer notes, and available proofs.
  Pre-C2SP stored JSON is incompatible; there is no fallback decoder.
- `tests/audit_integration.rs`: real local HTTP accepted/rejected note and policy
  cases, time checks, refresh, persistent rollback/fork memory, proof validation
  and observed-position binding, signer/external monitoring and malformed notes.

## Constraints

No keys or signing logic outside tests. Verification is delegated to core.
The existing `migrations/0001_initial_schema.sql` is unchanged and compiled into
the binary. No network config is fetched from the gateway as a trust anchor.
