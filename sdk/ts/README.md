# @witness/sdk — TypeScript SDK

The TypeScript SDK for the Witness timestamping network. It provides the full
client surface, the local verifier, WebSocket support, and a typed error
hierarchy (spec §6 of `docs/sdk-enhancement-spec.md`).

ESM-first, `fetch` injectable (Node 22+ and browsers), no Node-only APIs in the
core path. The package uses the platform WebSocket API directly; Node 22+ is
required for the Node runtime.

> **Pre-1.0, unaudited, not Byzantine-fault-tolerant.** This project has had no
> external security audit. Publishing this SDK does **not** constitute a
> security audit. Treat all signing, verification, and serialization code as
> unverified-by-third-parties.

## Local verification is the default — pin your config first

The gateway's answer is **never** trusted for the verdict. The local verifier
(`WitnessVerifier`) is the **default, trust-minimizing verification path**. It
pins a caller-supplied `NetworkVerificationConfig` and delegates every cryptographic check
to a WASM-compiled `witness-core` module (`crates/witness-core-wasm`) — the
single trust root (spec §4.3, Path A). No crypto is hand-ported to JS.

The verifier never silently fetches a config. Obtain a secret-free
`NetworkVerificationConfig` independently of the gateway you are querying, and
ship or load it as trusted application data (not the server's private
`network.json`). For example, in Node:

```ts
import { readFile } from 'node:fs/promises';
import { WitnessClient, parseWitnessJson, type NetworkVerificationConfig } from '@witness/sdk';
import { WitnessVerifier } from '@witness/sdk/verify';

const client = new WitnessClient({ gatewayUrl: 'https://gateway.example.com' });

// 1. Load the pinned public config from a trusted local file.
const pinnedNetwork = parseWitnessJson<NetworkVerificationConfig>(
  await readFile(new URL('./trusted-network.json', import.meta.url), 'utf8'),
);
const verifier = await WitnessVerifier.create(pinnedNetwork);

// 2. Submit a hash and wait for confirmation.
const content = new TextEncoder().encode('your content');
const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', content));
await client.createAttestation(hash);
const signed = await client.waitForConfirmation(hash);

// 3. Bind the receipt to your digest, then verify the signature threshold locally.
const count = verifier.verifyForHash(signed, hash);
```

`WitnessVerifier.create(network, peers?)` constructs a verifier from a pinned
config (peers required for cross-anchor / Federated verification).
`WitnessVerifier.fetch(client)` is an explicit **trust-the-gateway** choice:
it fetches the home config from `/v1/network` (and any peer configs), then
loads the WASM module. The gateway supplies the keys you will trust, and the
SDK does not persist this choice across calls. Both constructors are async so
the WASM module is ready before you call the synchronous `verify*` methods.

`publicConfig()` (`/v1/config`) is **informational only** (witness count,
scheme, threshold) and is **not** a trust anchor — it is insufficient for
verification.

### Network and federation configuration

`network()` / `networkFrom(url)` fetch `/v1/network` as a secret-free
`NetworkVerificationConfig`. The response contains the network ID, signature
scheme, threshold, witness IDs/public keys, and public federation peer
discovery; it does not expose witness endpoints, bearer tokens, or federation
authentication tokens. Fetching it from the gateway being verified explicitly
trusts the gateway to supply the right keys; it is not an independent trust
anchor.

Federation adds independent cross-anchors: a proof can reach `Federated` only
when the bundle has valid peer signatures and the verifier has the corresponding
pinned peer `NetworkVerificationConfig`s. The configured peer and
`cross_anchor_threshold` requirements must be met; unavailable or unconfigured
peers remain unverified. Federation is an additional durability/independence
layer, not Byzantine consensus or a guarantee against colluding operators.

## Client surface

`WitnessClient` is a thin, keyless HTTP client. It performs **no** URL
filtering — the gateway-side SSRF hardening protects server-initiated traffic,
not client endpoint choice.

| Area | Method |
|---|---|
| Write | `createAttestation(hash, opts?)` — idempotent on duplicate hash |
| Read | `getAttestation(hash)`, `waitForConfirmation(hash, poll?)`, `getBundle(hash)`, `getProof(hash)`, `getAnchors(hash)`, `health()` |
| Config | `publicConfig()` (informational), `network()`, `networkFrom(url)` (trust-the-gateway fetch) |
| Log | `sth()`, `sthAtSize(size)`, `consistency(first, second)`, `logProof(hash, size)` |
| Push | `subscribeEvents(opts?)` |
| Remote (non-authoritative) | `verifyRemote(signed)` — the gateway's opinion |

`waitForConfirmation` polls until the job reaches a terminal state, honoring
the server's `next_attempt_at` hint and clamped to the configured timeout.
Both `getAttestation` and `waitForConfirmation` throw `ResponseMismatchError`
if the job hash does not match the request or the signed attestation's hash,
timestamp, network ID, or sequence differs from the job's attestation. These
are binding checks, not signature verification.
`confirmed` without a `signed_attestation` is a protocol violation and throws
`DecodeError`; `failed` throws `JobFailedError`; timeout throws
`ConfirmationTimeoutError`; an `AbortSignal` stops polling.

`getAnchors` distinguishes an *unknown attestation* (404 → `NotFoundError`) from
a *known but unbatched* one (200 with `[]`); it does **not** normalize 404 to
empty.

All SDK protocol JSON goes through the exported lossless codec. Use
`parseWitnessJson` for raw gateway/WASM JSON and `stringifyWitnessJson` for
wire output; do not pre-parse protocol JSON with native `JSON.parse`, since it
can round large u64 values before verification.

Rust `u64` wire fields are generated as `U64 = number | bigint`. Safe integer
tokens remain ordinary `number`s; exact values above `Number.MAX_SAFE_INTEGER`
through `u64::MAX` decode as `bigint`. The codec emits bigints as unquoted
decimal JSON numbers, rejects unsafe JavaScript numbers, and exact query APIs
such as `sthAtSize`, `consistency`, and `logProof` accept either representation.
Hashes in request paths and echoed wire fields are canonical lowercase hex.

## WitnessVerifier — local verification (WASM, single trust root)

`WitnessVerifier` pins a caller-supplied `NetworkVerificationConfig` (and optional peer
configs) and delegates every cryptographic check to the WASM-compiled
`witness-core` module — the single trust root. No crypto is hand-ported to JS.

| Method | Verifies | Returns |
|---|---|---|
| `verifyForHash(signed, expectedHash)` | expected digest, then attestation signature threshold | number of valid signatures |
| `verifyAttestation(signed)` | attestation signature threshold only; does not bind to an expected digest | number of valid signatures |
| `verifyBundle(bundle)` | self-contained proof bundle (home network + batch + cross-anchors) | `ProofBundleVerification` (level: None/Basic/MerkleConsistent/Federated) |
| `verifySth(sth)` | signed tree head | number of valid signatures |
| `verifyConsistency(proof)` | RFC 9162 consistency between two STHs | `void` |
| `verifyLogInclusion(proof, leafHex)` | pinned-config authentication of the STH, matching tree sizes, and RFC 9162 inclusion of the caller's leaf | `void` |

The standalone `verifyForHash(signed, expectedHash, config)` uses an explicit
config and requires `await loadWitnessCore()` (or a `WitnessVerifier` already
initialized via `create`). The expected digest can be a 32-byte `Uint8Array`
or a 64-character hex string. Invalid expected digest inputs throw `TypeError`;
a digest mismatch throws `VerificationError` with reason `hash-mismatch`
before signature verification.

`verifyLogInclusion` takes the queried hash (`leafHex`) because
`LogInclusionProofResponse` deliberately omits the leaf — the caller supplies
the hash they asked the log to prove. The low-level WASM adapter's
`verifyInclusionPathOnly` (formerly `verifyInclusion`) only checks a Merkle
path against a supplied root. It does not authenticate that root or verify an
STH; do not use it instead of `verifyLogInclusion` on gateway responses.

Failures throw `VerificationError` with a machine-readable `reason`
(`sub-threshold`, `duplicate-signer`, `unknown-witness`, `bad-signature`,
`hash-mismatch`, `index-size-mismatch`, `ambiguous-signature-encoding`, etc.).

The barrel also exports the explicit `decodeAttestationSignatures`
discriminating decoder (spec §3.5) and `decodeHex`. Only the Ed25519
multi-signature shape (`signatures`) is accepted; legacy aggregate
(`signature`/`signers`), partial, missing, or ambiguous shapes are
`DecodeError`s rather than implicit JSON-schema union coercions.

## The `./verify` subpath

Import the verifier from `@witness/sdk/verify` (as in the examples above). This
subpath keeps the crypto/WASM code out of bundles that only talk HTTP — the
main `@witness/sdk` entry point re-exports it too, but bundlers can tree-shake
the crypto path when you import from the subpath.

## Error hierarchy

Every gateway failure mode a consumer must branch on is a typed error class
with a machine-readable `code` — consumers never string-match on messages:

| Class | `code` | Meaning |
|---|---|---|
| `TransportError` | `transport` | connect/TLS/timeout/abort |
| `TimeoutError` | `transport` | an individual HTTP operation exceeded its deadline |
| `AbortError` | `transport` | an operation was cancelled by an `AbortSignal` |
| `HttpStatusError` | `http` | non-2xx that is not a 404 on a read endpoint |
| `NotFoundError` | `not_found` | 404 on a read endpoint |
| `JobFailedError` | `job_failed` | job reached the terminal `failed` state |
| `ConfirmationTimeoutError` | `confirmation_timeout` | polling timed out |
| `DecodeError` | `decode` | undecodable response or protocol violation |
| `ResponseMismatchError` | `response_mismatch` | job hash or signed tuple does not match |
| `VerificationError` | `verification` | local verification failed (`reason` field) |
| `AuthRequiredError` | `auth_required` | WebSocket auth failed (close code 4001) |

All extend `WitnessError`, which carries the `code` and a human-readable
message.

## WebSocket events

`subscribeEvents(opts)` connects to `/ws/events` and performs the first-message
auth handshake (`{"type":"auth_required"}` → reply `{"token": ...}` within the
server's 5s window). A tokenless `auth_required`, or a close code of 4001, raises
`AuthRequiredError` and stops reconnecting. With a token, the client replies and
continues; if the server sends an event first, that event is delivered normally.
Reconnections re-run the handshake with exponential backoff + jitter, and
`close()`/abort cancels pending reconnect timers.

## Conformance gate (§4.2)

Every golden vector in `sdk/vectors/` is run against the TS implementation
(WASM verifier + decoder) and must pass **100%** — this is the release gate:

```sh
npm run test:conformance
```

## Type generation (schema from serde, never hand-maintained)

The TypeScript wire types are **generated**, never hand-written. The pipeline is:

1. **Rust** — `witness-core` wire types carry `#[derive(schemars::JsonSchema)]`.
   The generator binary `crates/witness-core/src/bin/gen_ts_types.rs` derives
   JSON Schema directly from those serde types and emits a single combined
   document to `sdk/ts/schema/schema.json`:

   ```sh
   cargo run -p witness-core --bin gen_ts_types
   ```

2. **Node** — `scripts/gen-types.mjs` runs `json-schema-to-typescript` over
   `schema.json` and emits `src/types.generated.ts`:

   ```sh
   npm run gen:types
   ```

The generated `src/types.generated.ts` is **checked in**. Field names keep
serde's `snake_case` wire names. Hex-encoded byte fields (`[u8; 32]`, `Vec<u8>`)
appear as `string` (they are lowercase hex strings on the wire). Auth/federation
tokens are excluded from the schema entirely.

## Drift CI gate

Regeneration must produce **zero diff**, otherwise CI fails. This — not a
hand-written YAML file — is what keeps the TS types synchronized with the serde
types:

```sh
npm run check:types   # npm run gen:types && git diff --exit-code src/types.generated.ts
```

The full gate also regenerates the schema from Rust and checks it for drift:

```sh
cargo run -p witness-core --bin gen_ts_types && git diff --exit-code sdk/ts/schema/schema.json
```

## Typecheck

```sh
npm run typecheck   # tsc --noEmit
```

## Security notes

- Never log WebSocket auth tokens.
- Verification with `/v1/network` from the same gateway trusts it to supply
  the verification keys; prefer an independently obtained, pinned public config.
- The SDK accepts a caller-supplied gateway URL and performs no URL filtering.

## Publishing

The package is intentionally publishable but remains pre-1.0. Breaking wire,
crypto, or public API changes bump the minor version; additive `/v1/*` routes
do not. Publishing does not constitute a security audit or Byzantine-fault
tolerance. From `sdk/ts/`, the publication gate is:

```sh
npm install
(cd ../.. && ./scripts/check-generated-drift.sh)
npm run build
npm test
npm run typecheck
npm pack --dry-run
npm publish --access public
```

`prepublishOnly` runs the build, tests, typecheck, generation-drift gate, and
pack dry-run again. The
published package targets Node 22+ and includes `dist/`, this README, and the
Apache-2.0 `LICENSE`.

## Status

Pre-1.0, unaudited, not Byzantine-fault-tolerant. Publishing this SDK does not
constitute a security audit.
