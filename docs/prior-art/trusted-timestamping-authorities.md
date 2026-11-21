# Qualified and regulated timestamping (eIDAS, ETSI)

A trusted timestamping authority is an RFC 3161 TSA operated under an audited
policy. In the EU, a provider can become a **qualified** trust service
provider, and its timestamps then carry a legal presumption of accuracy.

## Status (checked 2026-11-21)

- **eIDAS** (Regulation 910/2014, consolidated 2024-10-18):
  [Art. 41](https://eur-lex.europa.eu/eli/reg/2014/910/2024-10-18/eng) says
  electronic timestamps cannot be refused legal effect just for being
  electronic. **Qualified** electronic timestamps enjoy a presumption of the
  accuracy of the date and time and of data integrity. Art. 42 requires an
  accurate time source linked to UTC and a qualified provider's advanced
  signature or seal.
- [Implementing Regulation (EU) 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng)
  sets the reference standards for Art. 42.
- **ETSI EN 319 421 V1.3.1 (2025-07)**: timestamp providers declare accuracy of
  **1 second or better**, synchronize and calibrate to UTC, protect and monitor
  the clock, record loss-of-sync events, and stop issuing when out of bounds
  ([§§5.1, 7.7.2, 7.12](https://www.etsi.org/deliver/etsi_en/319400_319499/319421/01.03.01_60/en_319421v010301p.pdf)).
  EN 319 422 profiles the token.
- **United States**: NIST withdrew SP 800-102 (signature timeliness) in 2025
  ([notice](https://csrc.nist.gov/News/2025/nist-withdraws-sp-800-102)), pointing
  to ANSI X9.95 and ISO/IEC 18014. E-SIGN
  ([15 U.S.C. §7001](https://www.govinfo.gov/content/pkg/USCODE-2024-title15/html/USCODE-2024-title15-chap96-subchapI-sec7001.htm))
  gives electronic records legal effect but sets no timestamp-provider regime.
  Some sector rules require recording signing time, such as
  [21 CFR 11.50](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11/section-11.50).
  No nationwide equivalent of eIDAS qualified timestamps was found in these
  sources; this has not been verified as a complete negative.

## What it guarantees

- An audited, supervised provider asserting a UTC-traceable time with a
  declared accuracy. In the EU, a legal presumption of accuracy.

## What it does not guarantee

- It is still one provider and one key per token. The guarantee is
  organizational (audit, supervision, liability), not cryptographic diversity.

## Compared with Witness v0.10

Witness has no qualified status, no UTC-traceable clock requirement, no
loss-of-sync records, and no audit. Qualified status belongs to an organization
operating under supervision, so no software change can confer it. Witness's
signer-attested times and refusal on clock steps resemble the EN 319 421
controls in kind, but nothing measures or records them.

## What Witness could borrow

- **Clock controls from EN 319 421**: a declared accuracy, traceability to a
  named UTC source, a persistent loss-of-sync log, and refusing to sign when out
  of bounds. Witness already refuses on clock steps; recording and declaring are
  the missing parts.
- **A published timestamp policy** with an identifier carried in receipts.
- For EU legal weight, the practical route is to **pair** a Witness receipt
  with a qualified TSA token rather than try to qualify Witness itself.

## When to use a qualified TSA instead

When the evidence must carry an EU legal presumption of time accuracy, or a
regulation, auditor or contract names a qualified or accredited provider.

## Sources

- [eIDAS consolidated](https://eur-lex.europa.eu/eli/reg/2014/910/2024-10-18/eng), [Implementing Regulation 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng)
- [ETSI EN 319 421 V1.3.1](https://www.etsi.org/deliver/etsi_en/319400_319499/319421/01.03.01_60/en_319421v010301p.pdf)
- [NIST SP 800-102 withdrawal](https://csrc.nist.gov/News/2025/nist-withdraws-sp-800-102)
