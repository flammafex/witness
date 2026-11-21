# Roughtime

Roughtime is a protocol for authenticated, rough time synchronization. A client
sends a nonce; the server returns a signed time midpoint and radius covering
that nonce. By chaining requests across several servers, a client can produce
cryptographic proof that a server gave an inconsistent time.

## Status (checked 2026-11-21)

- Published as [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html)
  (October 2026), **Experimental**, not Standards Track. The spec covers the
  wire protocol, server-list format and malfeasance-report format. It leaves the
  ecosystem (who maintains server lists, who judges reports) out of scope (§1).
- Ed25519 only. The RFC notes it will not survive quantum computers (§9.5).

## What it guarantees

- A valid response proves the server signed the time after it received the
  client's nonce (§3.1). The server must ensure true time lies within
  `MIDP ± RADI` (§5.2.5).
- Multi-server mode: a client queries at least three servers not run by the
  same parties, chaining nonces. A server whose time is inconsistent with causal
  order is exposed by a portable malfeasance report (§§8.1–8.4).

## What it does not guarantee

- "Validity of a response does not prove that the timestamp's value in the
  response is correct" (§5.4). It only proves the server signed it in that
  window.
- It timestamps nothing durable about your data. It synchronizes clocks; it
  does not produce evidence that a document existed.

## Compared with Witness v0.10

Witness's time claim rests on "at least one counted signer's clock is right".
Signers detect wall-clock steps and, on Linux, an unsynchronized kernel clock.
But a signer that is steadily wrong because its upstream NTP is wrong, or that
shares a bad source with the other signers, is not detected. Roughtime is built
to catch exactly that, with evidence other people can check.

## What Witness could borrow

- **Signer clock checks via Roughtime**: each signer periodically queries
  several Roughtime servers run by different parties and refuses to sign if its
  clock falls outside the combined interval.
- **Signed accuracy**: include the signer's measured radius in its signature,
  so a receipt's time bound becomes "latest signed_at plus that signer's
  declared radius" instead of an unstated clock error.
- **Malfeasance-report style evidence**: the chaining technique could also
  let Witness signers show each other inconsistent checkpoint answers.

## When to use Roughtime instead

Roughtime does not replace Witness. Use it **under** Witness, or under any
system that needs a secure rough time without trusting one time server.

## Sources

- [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html)
