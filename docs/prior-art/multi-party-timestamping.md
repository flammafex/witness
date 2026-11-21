# Multi-party timestamping

Several designs spread a timestamp's trust across more than one party. They are
the closest relatives of Witness.

## Status (checked 2026-11-21)

- **Several RFC 3161 tokens.** RFC 3161 §4 suggests obtaining "two time-stamp
  tokens from two different TSAs" to survive a single key compromise
  ([RFC 3161](https://www.rfc-editor.org/rfc/rfc3161)). Each token carries its
  own time; the relying party chooses the acceptance rule.
- **CoSi (collective signing), Syta et al. 2016.** A leader batches hashes into
  a Merkle tree, and a large witness group produces one aggregate Schnorr
  signature over a record containing the time and root. Clients get inclusion
  proofs. The prototype reports over 8,000 witnesses cosigning in under two
  seconds. Its consistency argument assumes at most `f` faulty witnesses out of
  at least `3f+1`, with verifiers requiring `2f+1` signatures
  ([paper §§III, V-A](https://arxiv.org/abs/1503.08768v4)). It is a research
  prototype, not a standard.
- **Sigstore** pairs its log with a separate RFC 3161 timestamp authority,
  because Rekor v1's `integratedTime` came from the log's own clock and was not
  part of the append-only structure
  ([Sigstore timestamps](https://docs.sigstore.dev/cosign/verifying/timestamps/)).

## What they guarantee

- Several tokens: no single TSA key compromise forges the full set.
- CoSi: one compact signature from many witnesses; Byzantine-style bounds
  (`3f+1` / `2f+1`).

## What they do not guarantee

- Several tokens give several times with no shared record and no log.
- CoSi requires an interactive aggregation round and a live witness group, and
  is not deployed as a timestamping standard.

## Compared with Witness v0.10

Witness collects **individual** Ed25519 signatures, each with the signer's own
clock reading, over **one** record, from a **majority** of `N`. That is simpler
than CoSi (no aggregation round, signatures attributable to a signer) and
stronger than a loose set of tokens (one shared record, one acceptance rule).
But Witness's threshold is a majority, not CoSi's `2f+1` of `3f+1`. The
split-view overlap is `2m − N`, so with 2 of 3 one dishonest signer suffices.

## What Witness could borrow

- **Byzantine-style thresholds as an option.** Allowing or recommending
  `m ≥ 2f+1` with `N ≥ 3f+1` would let operators state a fault bound `f`. The
  overlap would then be at least `f+1`, so a split view would need more signers
  than the assumed faulty number.
- **Large external witness groups** for checkpoints only, rather than for every
  receipt. This is what C2SP witnessing does in practice (see
  [transparency witnesses](transparency-witnesses.md)).

## Sources

- [RFC 3161 §4](https://www.rfc-editor.org/rfc/rfc3161)
- [Syta et al., Keeping Authorities "Honest or Bust"](https://arxiv.org/abs/1503.08768v4)
- [Sigstore: timestamps](https://docs.sigstore.dev/cosign/verifying/timestamps/)
