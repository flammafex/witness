# Key transparency

Key transparency systems publish users' public keys in an auditable structure
so clients can detect a server substituting keys. They are prior art for
Witness's key epochs and transitions, and they state the split-view problem
plainly.

## Status (checked 2026-11-21)

- **IETF KEYTRANS**: protocol draft `draft-ietf-keytrans-protocol-06`
  (2026-11-02, intended Standards Track). Architecture draft `-12` (2026-11-16)
  is in IESG evaluation. Neither is an RFC yet
  ([protocol](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/),
  [architecture](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)).
  The architecture draft says consistency with a client's own past view does
  not detect forks; detection needs a trusted third party, anonymous
  communication, or peer-to-peer communication. Deployments with none of these
  are insecure against forked views (§3.4).
- **WhatsApp** deploys key transparency using the open-source AKD library
  ([Meta](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/),
  [AKD](https://github.com/facebook/akd)).
- **Apple iMessage Contact Key Verification** uses a log-backed map with
  on-device consistency checks
  ([Apple](https://security.apple.com/blog/imessage-contact-key-verification/)).
  Its current third-party public auditing **could not be verified**.
- **Google APK transparency** runs a live log of package hashes; public witness
  integration is described as planned
  ([Google](https://developers.google.com/android/binary_transparency/google_apk/overview)).

## What it guarantees

- Clients can check that the key they are given is the one the directory
  committed to, and that the directory's history is append-only from their
  view.

## What it does not guarantee

- Fork detection without an outside party (per the KEYTRANS architecture
  draft).

## Compared with Witness v0.10

Witness's key history is a short chain of transitions, each signed by both the
old and new key sets and bound to the old set's digest. It is verified from
any pinned epoch. That handles authenticated rotation well. But the history is
served by the gateway. A client pinned at an epoch that is later compromised
must re-pin out of band: whoever holds the compromised keys can sign a
transition too. Key transparency would log the key history itself and have
outsiders check that log.

## What Witness could borrow

- **Log the key history** (each transition as a log entry) so it is covered
  by the same checkpoints and witnesses as receipts. Clients then detect a
  gateway serving different histories to different people.
- **Take the KEYTRANS §3.4 conclusion as a design rule**: plan for an outside
  party (external witnesses) rather than self-consistency alone.

## Sources

- [KEYTRANS protocol](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/), [KEYTRANS architecture](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)
- [WhatsApp](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/), [AKD](https://github.com/facebook/akd), [Apple CKV](https://security.apple.com/blog/imessage-contact-key-verification/), [Google APK transparency](https://developers.google.com/android/binary_transparency/google_apk/overview)
