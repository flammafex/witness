# Witness vs. Alternatives

A survey of the closest alternatives to Witness, focused on self-hostable and/or
open-source systems. Maintained as reference material; update when the
landscape changes materially.

## Positioning

> A self-hosted timestamp service whose receipts must be signed by several
> separate signing servers — one gateway, no account, no content upload.

Receipts use Witness's own format and verify with the bundled CLI, the SDKs, or
`witness-core`; they do not verify with OpenSSL or other RFC 3161 tooling.

## TL;DR

**There is no like-for-like alternative, but not because Witness is unique in
kind.** Witness sits between two well-established families:

- **RFC 3161 timestamp authorities** (FreeTSA, Sigstore TSA, DigiStamp, Open
  TSA) — fast, standard, ubiquitous; each token carries one TSA's signature,
  though you can run your own TSA and collect tokens from several.
- **Transparency-log / blockchain anchoring** (OpenTimestamps, Sigstore Rekor,
  Trillian/Tessera) — strong append-only or trust-minimized evidence, but
  either slow (Bitcoin), single-operator (Rekor), or infrastructure rather than
  a service.

Witness's niche is narrow and specific: **self-hosted receipts that need a
minimum number of signatures from separate signing servers on one shared
record** — no account, no content upload, and verification against pinned keys
rather than the gateway's word. It is only useful if those signers are really
run by separate people. It does not try to be a PKI, a transparency log
network, or a consensus system.

---

## Landscape at a Glance

| Project | License | Self-Host? | Mechanism | Trust Model | Content-Private | Accountless | Per-receipt m-of-N | Active? |
|---|---|---|---|---|---|---|---|---|
| **Witness** | Apache-2.0 | Yes | Counted Ed25519 multi-signatures + RFC 9162 STH | m-of-N signing servers (operator-chosen) | Yes (hash only) | Yes | **Yes** | Yes (v0.8.6; v0.9 narrows scope) |
| **OpenTimestamps** | LGPL-3.0 | Yes | Bitcoin OP_RETURN + Merkle aggregation | Bitcoin PoW (trust-minimized) | Yes | Yes | No | Yes |
| **Sigstore Rekor** | Apache-2.0 | Yes | RFC 6962 Merkle transparency log | Single log operator | Yes | No (OIDC for signing) | No (checkpoint co-signing only) | Yes (GA, v2) |
| **Sigstore TSA** | Apache-2.0 | Yes | RFC 3161 (X.509/PKI) | Centralized TSA | Yes | Yes | No | Yes |
| **Trillian / Tessera** | Apache-2.0 | Yes | RFC 6962 / C2SP tlog-tiles Merkle log | Single log operator | Configurable | N/A (library) | Checkpoint co-signing (Tessera) | Yes |
| **Chainpoint/Tierion** | AGPL-3.0 | Yes | Tendermint calendar chain + Bitcoin anchoring | BFT consensus among Cores | Yes | Yes | Partial (calendar state, not per-timestamp) | **Stagnant** (~2022) |
| **OriginStamp** | Proprietary | Partial (client hashing only) | Bitcoin/Ethereum anchoring | Centralized SaaS | Yes | No (API key) | No | Yes (commercial) |
| **Proof of Existence** | MIT / unclear | Yes | Bitcoin OP_RETURN (1 tx/doc) | Bitcoin PoW | Yes | Yes | No | **Defunct** (last release 2019) |
| **Bloock** | MIT (SDKs only) | No | Multi-chain anchoring | Centralized SaaS | Yes | No (API key) | No | Yes (commercial) |
| **FreeTSA** | Not OSS | No | RFC 3161 | Centralized TSA | Yes | Yes | No | Yes |
| **Open TSA** | MIT | Yes | RFC 3161 | Centralized TSA | Yes | Yes | No | New (Apr 2026) |
| **DigiStamp** | Proprietary | Partial (HSM appliance) | RFC 3161 + RFC 6283 | Centralized TSA (HSM) | Yes | No (account) | No | Yes (20+ yrs) |

---

## The Closest Comparisons

### 1. OpenTimestamps — closest in *spirit*, different in *mechanism*

The most credible open-source alternative for trust-minimized timestamping.
Clients submit hashes to calendar servers, which aggregate them into Merkle
trees and anchor roots to Bitcoin via `OP_RETURN`. Verification is
trust-minimized (Bitcoin PoW).

**Where it beats Witness:** A completed proof does not depend on any calendar
operator's keys — it depends on Bitcoin's consensus. Mature, battle-tested,
multi-language clients.

**Where it differs fundamentally:**

- **Latency:** A calendar returns a pending receipt immediately, but the proof
  is only complete after the commitment reaches a Bitcoin block, typically
  hours. Block times are accurate to roughly hours, not seconds. Witness
  returns a signed receipt usually within a second or two.
- **Trust model:** Bitcoin consensus vs. a set of signing keys. OTS relies on
  the chain; Witness relies on fewer than the required number of signing keys
  being compromised or colluding.
- **No per-receipt multi-signature:** OTS has no multi-party signature over
  an individual timestamp. Calendar servers are trusted only for availability,
  not integrity.
- **Single anchor** (Bitcoin; Litecoin/Ethereum only for creation, not
  verification).

### 2. Sigstore (Rekor + TSA) — closest in *infrastructure quality*, different in *purpose*

Sigstore is the most mature open-source transparency-log and RFC 3161
ecosystem, backed by the Linux Foundation. Rekor provides RFC 6962 Merkle
logs with inclusion proofs; the TSA provides RFC 3161 tokens.

**Where it's strong:** Production-grade, audited, widely adopted in software
supply chains. Rekor v2 supports checkpoint co-signing by witnesses.
Self-hostable with Helm/Docker.

**Where it differs:**

- **Not accountless:** The signing workflow requires OIDC identity (GitHub,
  Google, etc.).
- **No per-entry m-of-N signing:** Rekor's witness protocol co-signs *log
  checkpoints* for consistency, not individual timestamps. A compromised log
  operator can still issue fraudulent entries before detection.
- **Single-operator trust per log instance** — no counted signature set over an
  individual attestation.
- **Designed for software signing**, not general-purpose content timestamping.

### 3. Chainpoint/Tierion — closest in *architecture*, but defunct

Chainpoint was architecturally the most similar: a distributed network of
Gateways and Cores, Merkle aggregation, Tendermint BFT consensus among Cores,
and Bitcoin/Ethereum anchoring.

**Why it's not a real alternative:** The project appears effectively dead (last
releases ~2020–2022). The Tendermint BFT consensus operated on the *Calendar
chain state*, not on individual timestamps — there was no per-attestation
multi-signature. AGPL-3.0 licensing may also be restrictive.

### 4. RFC 3161 TSAs (Sigstore TSA, Open TSA, FreeTSA, DigiStamp, dnl50/tsa)

The traditional standard for cryptographic timestamping, and the strongest
conventional alternative. Several are open-source and self-hostable (Sigstore
TSA in Go is the most mature; Open TSA and dnl50/tsa are simpler).

**Difference:** Each token carries one TSA signature, so a compromised TSA key
can forge timestamps. RFC 3161 permits in-house TSAs, and its security
considerations (§4) suggest getting tokens from two different TSAs to survive
one key compromise. Witness packages several signatures over *one* shared
record (same timestamp, same sequence) and checks the minimum count in one
step; with two TSA tokens you get two separate times and must define the
acceptance rule yourself.

**Where RFC 3161 wins:** it is a standard with interoperable tooling, it
requires the TSA to use a trustworthy time source and name the policy a token
was issued under, and its tokens are widely accepted by compliance regimes.
Witness does not yet publish a time-source or accuracy policy.

### 5. Trillian / Tessera — building blocks, not alternatives

Google's Merkle log infrastructure (Trillian v1, Tessera v2). These are
*substrates* — you build a "personality" on top. Witness also issues RFC 9162
signed tree heads and ships an independent auditor, so the log layer overlaps
without being the product. Tessera adds checkpoint co-signing, but at the log
level, not per receipt.

---

## What Each Option Actually Gives You

| Capability | Witness | RFC 3161 TSA | OpenTimestamps | Rekor |
|---|---|---|---|---|
| Several signatures on one receipt | ✅ Ed25519, minimum count | ❌ one per token (collect several tokens) | ❌ | ❌ (checkpoint only) |
| Receipt within seconds | ✅ | ✅ | ❌ (pending until a block, typically hours) | ✅ |
| Published time-source / accuracy policy | ❌ not yet | ✅ (required by RFC 3161) | ⚠️ block time, roughly hours | ❌ (separate TSA) |
| Self-hosted | ✅ | ✅ | ✅ | ✅ |
| No account | ✅ | ✅ (FreeTSA) | ✅ | ⚠️ OIDC for keyless signing |
| No content upload | ✅ | ✅ | ✅ | ⚠️ depends on artifact |
| Standard token format | ❌ own format | ✅ | ❌ own open format (`.ots`) | ⚠️ |
| Signed log checkpoints + monitor | ✅ (signers don't track checkpoint state) | ❌ | ❌ | ✅ |

---

## Honest Caveats

- **Witness is pre-1.0, unaudited, and not Byzantine-fault-tolerant.** Its
  m-of-N co-signing model mitigates (not eliminates) gateway compromise and
  signer collusion, and the project has had no external security audit.
  OpenTimestamps, by contrast, derives its security from Bitcoin's hash rate — a
  far more battle-tested trust model.
- **Trust model is different from OTS.** Witness trades "rely on Bitcoin's
  consensus and wait for a block" for "rely on fewer than the required number
  of signing keys being compromised or colluding, get a receipt in seconds."
  Which is better depends on your threat model and whether you can assemble
  genuinely separate signers.
- **Timestamps are gateway-assigned and tolerance-checked.** Signers accept a
  proposed time within ±300 s (default) of their own clocks; they do not
  independently measure it.
- **Self-hosting means self-blame.** Independent signers only help if they are
  actually independent: separate hosts, separate keys, separate administrators.
  A three-key deployment on one VPS is one signer with extra steps.
- **Sigstore is far more mature and audited** for software-supply-chain use
  cases. If your goal is signing artifacts rather than general content
  timestamping, Sigstore is the stronger choice.
- **RFC 3161 TSAs win on standards acceptance.** If a counterparty or regulator
  requires an RFC 3161 token today, Witness is not a replacement.

---

## Recommendations by Use Case

| If you need… | Use |
|---|---|
| Evidence that doesn't depend on any operator's keys, can wait hours | **OpenTimestamps** |
| A standard RFC 3161 token (one or more TSAs) | **Sigstore TSA** (Go), **Open TSA**, or a commercial TSA |
| Software supply-chain transparency logging | **Sigstore Rekor** |
| Merkle log infrastructure to build on | **Tessera** (modern) or **Trillian** (stable) |
| Self-hosted receipts signed by several separately run signers on one shared record, no account, no content upload | **Witness** |
