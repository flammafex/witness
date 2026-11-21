# Certificate Transparency

Certificate Transparency (CT) makes TLS certificate issuance public: CAs submit
certificates to append-only logs, and browsers require proof of logging. Most
modern log techniques, including the Merkle hashing Witness uses, come from CT.

## Status (checked 2026-11-21)

- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html) (2013) is still what
  browsers mostly require. [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html)
  ("CT 2.0", 2021) obsoletes it on paper but is **Experimental** and is not the
  browsers' requirement.
- **Static CT API** ([C2SP v1.1.0](https://c2sp.org/static-ct-api@v1.1.0))
  keeps RFC 6962 submission but serves reads as static tiles. Chrome requires
  new logs to use it (RFC 6962 still accepted for applicants before
  2027-01-01) and dropped its RFC 6962 SCT requirement on 2026-04-15
  ([Chrome policy](https://googlechrome.github.io/CertificateTransparency/log_policy.html)).
  Apple still requires at least one RFC 6962 SCT
  ([Apple policy](https://support.apple.com/en-us/103214)).
  Let's Encrypt retired its RFC 6962 logs in 2026
  ([announcement](https://letsencrypt.org/2025/08/14/rfc-6962-logs-eol)).
- RFC 6962 said clients "should gossip" tree heads (§5). Gossip was never
  widely deployed. RFC 9162 §1 acknowledges that a log showing different views
  to different clients can evade auditing.

## What it guarantees

- Public, monitorable records of certificate issuance with inclusion and
  consistency proofs.

## What it does not guarantee

- It does not decide whether a certificate should have been issued.
- Consistency proofs alone do not stop split views; that needs gossip or
  witnesses.

## Compared with Witness v0.10

Witness uses RFC 9162 Merkle hashing and signed tree heads but is not a CT log.
Two lessons from CT apply directly. First, **static tiles** replaced dynamic
read APIs for scale and cost. Witness reads every leaf to build proofs.
Second, **gossip did not happen in practice**. Witnesses are what the ecosystem
adopted instead, which suggests Witness should rely on external witnesses
rather than plan for signer-to-signer gossip.

## What Witness could borrow

- `tlog-tiles` / Static CT-style serving.
- Monitors as a first-class role: the Witness auditor is one, but it only
  compares against its own history.

## When to use CT instead

Whenever the subject is TLS certificate issuance.

## Sources

- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html), [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html), [Static CT API](https://c2sp.org/static-ct-api@v1.1.0)
- [Chrome CT log policy](https://googlechrome.github.io/CertificateTransparency/log_policy.html), [Apple CT policy](https://support.apple.com/en-us/103214), [Let's Encrypt RFC 6962 EOL](https://letsencrypt.org/2025/08/14/rfc-6962-logs-eol)
