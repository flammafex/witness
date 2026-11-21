# Privacy model

Witness receives a SHA-256 hash, not the file or message itself. No account is
required by the core protocol, but a deployment can restrict access. Gateway
software, proxies, and hosting providers can still see IP addresses, request
times, and other network metadata.

Anyone who can guess the original bytes can hash their guess and compare it
to a receipt. Hashing does not hide public files, short messages, or other
predictable data. Repeated submissions of the same hash return the same job.
Sharing a receipt or bundle discloses the hash and timing information.

If a digest must resist guessing, consider hashing a documented encoding of
the content together with a cryptographically random secret. Keep that
secret with the original bytes so you can reproduce the digest later, and
share it only with people who need to check the content.

See [Privacy properties](../security/privacy-properties.md) and
[Timestamp a message](../guides/timestamp-a-message.md).
