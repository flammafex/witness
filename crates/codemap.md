# crates/

## Responsibility

The Rust workspace — seven crates implementing Witness with strict boundary
rules: `witness-core` is the shared trust root (types, crypto, proof
verification), `witness-node` and `witness-gateway` are the only crates allowed
to contain signing logic, `witness-cli` / `witness-auditor` are HTTP clients
only, and `witness-client` / `witness-core-wasm` are the keyless SDK and WASM
verifier built on the same trust root. Workspace dependencies are centralized in the root `Cargo.toml`
`[workspace.dependencies]`.

## Design

- Layered trust: core defines the domain model and all cryptographic primitives; node and gateway consume it and never re-implement crypto.
- Forward-only SQL migrations per crate, compiled via `sqlx::migrate!`, run on startup.
- Security hygiene: `zeroize` on key material, `subtle` constant-time ops, bearer tokens and signer URLs validated at startup, outbound HTTP goes only to configured URLs (no redirects or environment proxies).

## Flow

1. Client → gateway API (`witness-gateway`).
2. Gateway → signing servers (`witness-node`) collect individual Ed25519 signatures, verify the required signer count, close batches, issue STHs.
3. Verification of returned attestations / proof bundles happens locally via `witness-cli`; `witness-auditor` independently audits the STH chain.

## Integration

| Crate | Role | Consumes | Detailed Map |
|-------|------|----------|--------------|
| `witness-core` | Trust root: types, Ed25519 multisignatures, Merkle/log/proofs | — (no deps on other crates) | [View Map](witness-core/codemap.md) |
| `witness-node` | Signing service (holds private key) | `witness-core` | [View Map](witness-node/codemap.md) |
| `witness-gateway` | Main binary: API, signature collection, storage, batching | `witness-core` | [View Map](witness-gateway/codemap.md) |
| `witness-cli` | Client binary with local verification | `witness-core` | [View Map](witness-cli/codemap.md) |
| `witness-auditor` | Independent STH-chain auditor | `witness-core` | [View Map](witness-auditor/codemap.md) |
| `witness-client` | Rust SDK: typed HTTP client + local verification wrappers | `witness-core` | — |
| `witness-core-wasm` | WASM build of `witness-core` verification functions | `witness-core` | — |

## Security-Sensitive Areas

Signing/verification in `witness-node` and `witness-gateway`; all crypto in
`witness-core`; migration sequences (forward-only) in each crate's
`migrations/`.
