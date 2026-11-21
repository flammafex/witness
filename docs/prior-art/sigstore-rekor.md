# Sigstore Rekor

Rekor is the transparency log of the Sigstore software-signing ecosystem. It
records signing events (artifact digests, signatures, certificates) so anyone
can audit them.

## Status (checked 2026-11-21)

- **Rekor v2** reached GA in October 2025
  ([announcement](https://blog.sigstore.dev/rekor-v2-ga/)). It is a tile-based
  log built on [Tessera](https://github.com/transparency-dev/tessera), with
  rotating shard URLs that clients find through TUF signing configuration.
  The public instance has a 99.5% availability SLO
  ([rekor-tiles](https://github.com/sigstore/rekor-tiles)).
- v2 no longer returns signed entry timestamps. Time comes from a **separate
  RFC 3161 timestamp authority**
  ([Sigstore timestamps](https://docs.sigstore.dev/cosign/verifying/timestamps/)).
- **The public-good signing default remains Rekor v1 "for the foreseeable
  future"**. The reasons given are breaking client changes and an upcoming
  post-quantum transition. Rekor v2 runs in production and can be opted into
  ([2026 update](https://blog.sigstore.dev/rekor-evolution/)).
- Whether the public v2 instance currently collects witness cosignatures
  **could not be verified**; the GA post said witnessing would be "implemented
  soon".

## What it guarantees

- Append-only, auditable records of software signing events, with inclusion
  proofs, tied to signer identity in Sigstore's keyless flow.

## What it does not guarantee

- The log itself is not a time authority (v2 delegates time to a TSA).
- It does not say whether an artifact is safe or legitimate.
- Entries can expose identities and artifact metadata.

## Compared with Witness v0.10

Rekor answers "who signed this software artifact, and is that recorded
publicly". Witness answers "did a majority of these signers see this hash by
this time". Rekor's design choice to **separate the log from the time
authority** is worth noting. Witness puts both roles on the same signers, which
is simpler but means the same keys vouch for time and history.

## What Witness could borrow

- **Tiles** (via the C2SP `tlog-tiles` format) for scalable, cacheable log
  serving.
- **TUF-distributed configuration** as a model for distributing pinned key
  files and key histories to clients.
- **Treating the time source as a pluggable, separately verifiable
  component** (for example RFC 3161 or Roughtime evidence attached to
  receipts).

## When to use Rekor instead

For software supply-chain signing, provenance and identity-backed
verification.

## Sources

- [Rekor v2 GA](https://blog.sigstore.dev/rekor-v2-ga/), [Rekor evolution (2026)](https://blog.sigstore.dev/rekor-evolution/), [rekor-tiles](https://github.com/sigstore/rekor-tiles)
- [Sigstore timestamps](https://docs.sigstore.dev/cosign/verifying/timestamps/)
