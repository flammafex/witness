# Comparison and candidate next steps

Checked 2026-11-21. Witness column describes v0.10 (protocol v2).

## Capability matrix

| Capability | Witness v0.10 | RFC 3161 TSA | Qualified TSA (eIDAS) | OpenTimestamps | Rekor v2 | CT (static) | C2SP / Sigsum witnesses |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Primary output | Multi-signer receipt + log proof | Signed token (one TSA) | Signed token with legal presumption | Bitcoin-anchored proof | Log entry + inclusion proof | SCT + log proofs | Cosigned checkpoints |
| Who must be trusted | Fewer than `m` of `N` operator-chosen signers dishonest | One TSA and its PKI | One supervised provider | Bitcoin consensus (after completion) | Log operator (+ separate TSA for time) | Log operators, monitors | Witness quorum chosen by client policy |
| Time claim | Latest counted signer clock (no traceability) | TSA `genTime`, policy-defined accuracy | UTC-traceable, ≤1 s declared accuracy (EN 319 421) | Block time, hours of slack | None from log (separate TSA) | Log timestamps | Cosignature timestamps |
| Standard format | No (own JSON) | Yes | Yes (EN 319 422 profile) | Own open format | Sigstore bundle | RFC 6962 / Static CT | C2SP signed-note |
| Independent parties check the log | Auditor compares signers' published checkpoints (detects, after the fact); signers still operator-chosen | n/a | n/a | n/a | Witnessing not confirmed on public instance | Monitors; gossip never deployed | **Yes, by design** |
| Split-view resistance | Needs `2m−N` signers to sign both; detected by the auditor, not prevented | n/a | n/a | Chain consensus | Depends on witnessing | Weak without gossip/witnesses | Client quorum of witnesses |
| Key rotation story | Signed transitions (old + new sets), compromise anchoring | Certificate revocation (CRL/OCSP) | Supervised revocation + trusted lists | n/a | TUF-distributed config | Log key in browser lists | Policy files |
| Long-term renewal | No | Via ERS / re-timestamping | Via ERS / preservation services | Chain persists | No | No | No |
| Post-quantum | No | Algorithm-dependent | Algorithm-dependent | No (Bitcoin ECDSA/Schnorr) | Planned (Sigstore PQC) | No | ML-DSA-44 recommended |
| Self-hostable | Yes | Yes | Only as a supervised provider | Yes (calendar) | Yes | Yes | Yes |
| Accountless | Yes | Usually | Usually contractual | Yes | No (OIDC for keyless signing) | n/a | n/a |

## Where Witness is genuinely different

- **Several signatures on one shared record**, with signer-attested times.
  Backdating requires every counted signer to collude. RFC 3161 permits several
  tokens from several TSAs, but each token carries its own time and you define
  the acceptance rule yourself.
- **Receipt signers are also stateful checkpoint signers.** That is the same
  state machine as a C2SP witness, applied to the issuing set itself.
- **Key transitions are part of the protocol**, including how to treat old
  receipts after a compromise. Most timestamp systems leave this to PKI
  revocation.

## Where Witness is behind

- **No outside check on the log.** C2SP/Sigsum witnesses, CT monitors and the
  KEYTRANS architecture all say the same thing: a log's consistency with your
  own past view is not enough; someone independent must compare views
  ([KEYTRANS architecture §3.4](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)).
  Witness signers are chosen by the operator and never compare state with
  each other. Since step 1 below, an auditor can compare their published
  checkpoints and detect a split after the fact. Nobody outside the signer set
  can *refuse* a split checkpoint up front.
- **No interoperable format.** Neither RFC 3161 tokens nor C2SP checkpoints.
- **No traceable time.** A receipt time is only as good as an honest signer's
  clock. Qualified TSAs must keep UTC traceability, record loss of sync, and
  stop issuing when out of bounds
  ([ETSI EN 319 421 §7.7.2](https://www.etsi.org/deliver/etsi_en/319400_319499/319421/01.03.01_60/en_319421v010301p.pdf)).
- **Log serving reads every leaf.** CT and Rekor moved to static tiles
  (`tlog-tiles`, Static CT API) for this reason.
- **No long-term evidence or post-quantum plan.** Ed25519 receipts have no
  renewal path, unlike RFC 4998 evidence records.

## Candidate next steps

The candidates are ranked by how much risk each removes for the effort.
Effort is a rough size for this codebase.

| # | Step | Removes / adds | Borrowed from | Effort |
| --- | --- | --- | --- | --- |
| 1 | ✅ **Done (v0.10).** Publish each signer's latest signed checkpoint (`GET /v1/checkpoint`) and have the auditor compare them (`--signer`) | Detects split views produced by the `2m−N` overlap: honest signers on the two sides would show different roots at comparable sizes | C2SP tlog-witness "monitor retrieval" endpoint; KEYTRANS §3.4 | Small |
| 2 | **Emit checkpoints as C2SP `tlog-checkpoint` signed notes** and accept cosignatures from external `tlog-witness` witnesses under a client k-of-n witness policy | Brings in independent parties without trusting the operator's choice of signers; interoperates with transparency-dev witness, litewitness, Witness Network (production list not yet available) | C2SP, Sigsum, Tessera witness policies | Medium |
| 3 | ✅ **Done (v0.10).** Freshness rule: re-sign the current tree every `WITNESS_CHECKPOINT_REFRESH_SECS`; auditor and `--max-checkpoint-age` reject stale checkpoints | Detects a frozen log or withheld checkpoints (not withheld *entries*) | C2SP cosignature timestamps; witness monitor endpoint ("SHOULD NOT delay more than an hour") | Small |
| 4 | **Tile-based log serving** (`tlog-tiles`) | Fixes the full-leaf scans; lets proofs be served from static storage/CDN | C2SP tlog-tiles, Static CT API, Rekor v2 | Medium |
| 5 | **Signer clock evidence**: signers check their clocks against several Roughtime servers and record the result. Optionally, the receipt includes the signer's claimed accuracy (radius) | Turns "honest signer's clock" into a measured bound; detects a shared bad NTP source | Roughtime ([RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html), Experimental) | Medium |
| 6 | **RFC 3161 output**: each signer, or the gateway as a TSA, issues RFC 3161 tokens alongside receipts | Standard tooling and counterparties that require TSA tokens. Does **not** by itself confer eIDAS qualified status | RFC 3161, RFC 5816 | Medium–large |
| 7 | **Optional public anchoring of checkpoint roots** (for example OpenTimestamps) | Evidence that does not depend on any operator's keys, with coarse (hours) time. v0.9 removed a broad anchoring framework; this would be one narrow anchor | OpenTimestamps | Small–medium |
| 8 | **Post-quantum and long-term renewal**: add ML-DSA signatures (as C2SP recommends for cosignatures) and an ERS-style renewal of old receipts or checkpoint roots | Survives Ed25519 weakening; matches long-retention needs | C2SP cosignature v1.1.0, RFC 4998, BSI TR-ESOR | Large |

Ordering rationale: 1 and 3 were cheap and closed the most specific known gaps
(split view now detectable, frozen log now visible) using parts Witness already
had. Step 2 is the
step that changes the trust model: it adds parties the operator does not
choose, and it reuses an ecosystem instead of inventing one. Step 4 is needed
before any serious volume. Steps 5–8 depend on which customers and
jurisdictions matter.

## When to use something else instead

| If you need… | Use |
| --- | --- |
| A token any PDF/code-signing/PKI tool accepts | An [RFC 3161 TSA](rfc-3161.md) |
| A legal presumption of time accuracy in the EU | A [qualified TSA](trusted-timestamping-authorities.md) |
| Evidence independent of any operator, hours of slack acceptable | [OpenTimestamps](opentimestamps.md) |
| Software supply-chain transparency | [Sigstore Rekor](sigstore-rekor.md) |
| Certificate issuance monitoring | [Certificate Transparency](certificate-transparency.md) |
| Witnessing for an existing log | [C2SP/Sigsum witnesses](transparency-witnesses.md) |
| Keeping evidence verifiable for decades | [ERS / TR-ESOR](long-term-evidence.md) |
| Several separately run signers on one shared receipt, self-hosted, no account | Witness |

Witness remains pre-1.0, unaudited, and not Byzantine-fault-tolerant. See the
[threat model](../threat-model.md).
