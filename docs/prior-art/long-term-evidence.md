# Long-term evidence (ERS, TR-ESOR)

Signatures and hash functions weaken with time and keys get compromised.
Long-term evidence systems keep old timestamps verifiable by **renewing** them
before the algorithms or keys they rely on become unsafe.

## Status (checked 2026-11-21)

- **RFC 4998 Evidence Record Syntax (ERS)**, 2007: evidence records built from
  Merkle trees and archive timestamps. Timestamp renewal (before a signing key
  or algorithm weakens) and hash-tree renewal (before a hash function weakens)
  are core procedures ([§§1–5](https://www.rfc-editor.org/rfc/rfc4998.html)).
  RFC 6283 defines an XML variant.
- **BSI TR-03125 (TR-ESOR) v1.3**: German preservation middleware guideline
  using evidence records and archive-timestamp chains; Annex E updated
  August 2026 ([BSI overview](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03125/BSITR03125.html)).

## What it guarantees

- A chain of renewals that keeps the original evidence verifiable after the
  original algorithm or key is no longer trusted.

## What it does not guarantee

- It does not create the original evidence or a trustworthy clock; it
  preserves evidence that already exists. Renewal must happen in time and needs
  ongoing operation.

## Compared with Witness

Witness handles **key** change (signed transitions; old receipts after a
compromise must be in the log at a trusted checkpoint). Since v0.11 a gateway
can also preserve receipts as RFC 4998
[evidence records](../architecture/evidence-records.md), and any custodian can
renew their timestamps before they expire. Hash-tree renewal (if SHA-256
weakens) and post-quantum signatures are not supported yet.

## What Witness could borrow

- **Checkpoint renewal**: periodically re-sign, under a newer algorithm, a
  record committing to an older checkpoint root. Every receipt in the log then
  inherits the renewal through its inclusion proof, in the same way ERS renews
  a hash tree rather than each document.
- **Algorithm agility in signed messages**: add ML-DSA signatures next to
  Ed25519, as C2SP now recommends for witness cosignatures.

## When to use these instead

When records must stay verifiable for decades: archives, healthcare, legal
retention. Use them alongside Witness, not instead of it.

## Sources

- [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998.html)
- [BSI TR-03125 (TR-ESOR)](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03125/BSITR03125.html)
