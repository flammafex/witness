# Transparency-log witnesses (C2SP, Sigsum, Witness Network)

A **witness** is an independent service that remembers the latest checkpoint
it has seen for a log. It cosigns a new checkpoint only with a valid
consistency proof from that one. Clients require cosignatures from a quorum of
witnesses they trust, so a log cannot show different histories to different
clients without getting the witnesses to sign both.

This is the prior art closest to the main open gap in Witness. Witness's own
signers already behave like witnesses, but the operator picks them all, and
with 2 of 3 one dishonest signer is enough for a split view.

## Status (checked 2026-11-21)

- **C2SP specifications** (tagged versions are immutable):
  [`tlog-witness@v1.1.0`](https://c2sp.org/tlog-witness@v1.1.0),
  [`tlog-checkpoint@v1.1.0`](https://c2sp.org/tlog-checkpoint@v1.1.0),
  [`tlog-cosignature@v1.1.0`](https://c2sp.org/tlog-cosignature@v1.1.0),
  [`signed-note@v1.1.0`](https://c2sp.org/signed-note@v1.1.0),
  [`tlog-tiles@v1.0.0`](https://c2sp.org/tlog-tiles@v1.0.0).
- **`tlog-witness` add-checkpoint** (from the spec):
    - The log sends `old <size>`, a consistency proof, and a signed checkpoint.
    - The witness returns **409** with its stored size if the old size is
      stale, and **422** for a bad proof or a same-size root mismatch.
    - It must **persist the new checkpoint atomically before responding**.
    - Witnesses "SHOULD use ML-DSA-44" for cosignatures.
    - A monitoring endpoint serves each witness's latest cosigned checkpoint,
      delayed by no more than an hour.
- **Witness Network** ([witness-network.org](https://witness-network.org/)):
  community-maintained log lists that participating witnesses apply
  automatically. The `testing` and `staging` lists exist; the `production`
  list is **"Not available yet"**
  ([participate](https://witness-network.org/participate)). Known
  implementations: [transparency-dev/witness](https://github.com/transparency-dev/witness)
  (OmniWitness) and
  [litewitness](https://github.com/FiloSottile/torchwood/blob/main/cmd/litewitness).
- **ArmoredWitness**: 15 deployed hardware witness devices, all operated by one
  organization (TrustFabric), so 15 devices are not 15 independent operators
  ([transparency.dev blog](https://blog.transparency.dev/can-i-get-a-witness-network)).
- **Sigsum**: signed-checksum logs with client policy files that name witnesses
  and a k-of-n quorum. The getting-started example uses 2 of 3
  ([getting started](https://www.sigsum.org/getting-started/),
  [policy format](https://github.com/sigsum/sigsum-go/blob/main/doc/policy.md)).
- **Tessera** (GA; the library under Rekor v2) supports C2SP witnessing and
  will not publish a checkpoint unless the configured witness policy is
  satisfied ([repository](https://github.com/transparency-dev/tessera)).
- A complete count of independent public witness operators **could not be
  verified**.

## What it guarantees

- With a client quorum of independent witnesses, a split view requires enough
  of those witnesses to cosign two inconsistent checkpoints.
- Cosignature timestamps let clients reject stale checkpoints.

## What it does not guarantee

- The log can still omit entries; witnesses check consistency, not
  completeness.
- Independence is social. Devices or keys are not operators.

## Compared with Witness v0.10

| | C2SP witness | Witness signer (checkpoint role) |
| --- | --- | --- |
| Stored state | Latest cosigned checkpoint per log | Latest signed checkpoint |
| Stale old size | 409 + stored size | 409 + stored state (JSON) |
| Bad proof / same-size fork | 422 | 422 |
| Persist before reply | Required, atomic | Yes (temp file, fsync, rename) |
| Checkpoint format | `signed-note` text | Own JSON `TreeHead` |
| Signature | Ed25519 or ML-DSA-44, timestamped | Ed25519 with `signed_at` |
| Chosen by | The client's policy | The operator's `network.json` |
| Public read of latest state | Monitoring endpoint | Public `GET /v1/checkpoint` (signed `SignerCheckpoint`) |

The state machines match almost exactly. The differences are the format, and
who chooses the witnesses.

## What Witness could borrow

1. ✅ **Done in v0.10:** each signer's latest checkpoint is publicly readable
   and `witness-auditor --signer` compares signers against the gateway's
   history. Honest signers on two sides of a split show inconsistent roots,
   so the split is detected after the fact.
2. **Speak C2SP**: emit checkpoints as `tlog-checkpoint` signed notes, send
   them to external `tlog-witness` witnesses, and let clients require a k-of-n
   witness policy (Sigsum-style) in addition to the signer threshold.
   Independent witnesses would then check the log without the operator choosing
   them. The Witness Network production list is not yet available, so early
   use means named witnesses or the staging list.
3. ✅ **Done in v0.10:** the gateway re-signs periodically
   (`WITNESS_CHECKPOINT_REFRESH_SECS`), and the auditor and
   `--max-checkpoint-age` reject stale checkpoints.
4. **ML-DSA** alongside Ed25519 for checkpoint signatures.

## When to use these instead

These complement Witness rather than replace it. If you already run a log
(any log), use C2SP witnesses for split-view defence instead of building your
own.

## Sources

- C2SP: [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0), [tlog-checkpoint](https://c2sp.org/tlog-checkpoint@v1.1.0), [tlog-cosignature](https://c2sp.org/tlog-cosignature@v1.1.0), [tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0)
- [Witness Network](https://witness-network.org/), [participate](https://witness-network.org/participate)
- [Sigsum](https://www.sigsum.org/getting-started/), [Tessera](https://github.com/transparency-dev/tessera)
