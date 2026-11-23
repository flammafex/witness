# Witness SDK Golden Vectors

This directory holds the **conformance contract** for the Witness SDKs
(`@witness/sdk`, Phase 2 of `docs/sdk-enhancement-spec.md`). The TypeScript SDK
is tested against these vectors in CI; **100% parity is a release gate**
(spec §4.2).

The vectors are generated deterministically by
`crates/witness-core/src/bin/gen_vectors.rs` and verified by the integration
test `crates/witness-core/tests/golden_vectors.rs`. They pin the wire and
crypto parameters in [Protocol v2](../../docs/architecture/protocol-v2.md).

## Files

| File | Category (spec §4.1) |
|------|----------------------|
| `to_bytes.json` | Canonical receipt bytes, signing message and receipt leaf — empty, multibyte (CJK/emoji), length-prefix-boundary `network_id`s |
| `ed25519.json` | Receipt verification — accepted and rejected cases, including tampering, invalid signers, insufficient signatures and excessive clock skew |
| `merkle.json` | RFC 9162 roots/inclusion/consistency for tree sizes 0..=17 — rejected (tampered root, wrong index, wrong tree size, truncated path) |
| `note.json` | C2SP checkpoint note, log signature, cosignature messages, vkeys/key IDs and quorum freshness |
| `key_transition.json` | Key-set digest and canonical routine/compromise transition messages and signatures |
| `wire.json` | Flat v2 signatures with signer time, hex adapters, enums, rejected legacy/malformed payloads |

Every file carries a `version` field. Bump it (and regenerate) whenever the
vector format or the pinned protocol parameters change. Version 5 covers
Protocol v2 receipts and C2SP checkpoints (no legacy JSON STH compatibility).

## Regenerating

From the workspace root:

```bash
cargo run -p witness-core --bin gen_vectors
```

The generator uses **fixed seeds / fixed IKM only** — no `OsRng` — so output is
byte-for-byte reproducible. After regenerating, verify with:

```bash
cargo test -p witness-core --test golden_vectors
npm --prefix sdk/ts run test:conformance
```

## Verifying

```bash
cargo test -p witness-core --test golden_vectors
```

## Stability policy

Per spec §3.9, any change to the pinned wire/crypto parameters is a breaking
change: bump the minor version, **regenerate these vectors**, and note it in
`docs/release` + `CHANGELOG.md`.

## Signature list decoding

`wire.json` includes legacy aggregate and nested v1 payloads, malformed
hex, and signatures missing `signed_at` in `malformed[]`. The SDK decoder and
the WASM-compiled Rust decoder accept only the flat v2 list.
