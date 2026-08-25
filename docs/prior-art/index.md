# Prior art

Witness sits among timestamp authorities, transparency logs, public blockchains,
and software-supply-chain systems. These pages provide cautious orientation,
not security rankings, endorsements, or a substitute for reviewing a specific
deployment.

## What this overview does well

It separates systems that are often grouped together even though they solve
different problems: timestamp-token interoperability, public-chain anchoring,
certificate or software transparency, and configured witness quorums.

## Trust, privacy, and operational model

The alternatives below range from single-operator services to public-ledger and
multi-party models. Hash-only input can reduce content exposure, but it does not
hide predictable values or network metadata. Every option still has operators,
keys, availability assumptions, and policy decisions to review.

## Difference from Witness

Witness combines accountless hash submission, configured per-attestation witness
thresholds, local verification, and optional log or external-anchor layers. The
systems below generally emphasize one part of that space instead. The
individual pages describe the distinction without treating it as a competition.

## When to use another system instead

Use the alternative whose trust anchor, interoperability requirements, privacy
model, latency, and operating responsibilities match the application. The
[comparison](comparison.md) page provides questions rather than a universal
recommendation.

## Systems and categories

- [RFC 3161](rfc-3161.md): an interoperable signed timestamp-token standard.
- [OpenTimestamps](opentimestamps.md): hash proofs anchored to Bitcoin.
- [Sigstore Rekor](sigstore-rekor.md): identity-oriented software transparency
  logging.
- [Certificate Transparency](certificate-transparency.md): public append-only
  logs for certificate issuance and consistency monitoring.
- [Blockchains](blockchains.md): a general category of public-ledger anchors.
- [Trusted timestamping authorities](trusted-timestamping-authorities.md): the
  traditional single-authority operational model.

The [comparison](comparison.md) page summarizes the distinctions. Projects,
protocols, and deployments change; verify current behavior, maintenance,
licensing, and operational requirements before choosing one.
