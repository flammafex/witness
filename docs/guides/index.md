# Guides

These guides describe workflows that are currently present in the repository.
They are not a promise of API stability: Witness is pre-1.0, unaudited, and not
Byzantine-fault-tolerant. Read the [threat model](../threat-model.md)
before relying on an attestation for a high-stakes use case.

## Start here

- [Timestamp a file](timestamp-a-file.md)
- [Timestamp a message](timestamp-a-message.md)
- [Timestamp a release](timestamp-a-release.md)
- [Journalist workflow](journalist-workflow.md)
- [Research priority](research-priority.md)
- [Human-rights records](human-rights-records.md)
- [Software distribution](software-distribution.md)

The [documentation home](../index.md), [quick start](../quick-start.md), and
[operator documentation](../operators/index.md) provide the broader feature
set, local testing, and deployment references.

## General caveats

- Submit a SHA-256 hash, not the source content. Hashes can still be guessed for
  public or low-entropy content.
- A gateway response is not a substitute for local verification. Verify against
  the correct, independently reviewed network configuration when the trust
  decision matters.
- Witness does not hide request metadata such as IP address, timing, or proxy
  logs.
- Poll until the job is `confirmed`, then verify the receipt. Use the reported
  "existed no later than" bound rather than the gateway's timestamp.
- If you need evidence that the receipt is in the log, save a
  [verified bundle](../verification/verify-a-proof.md).
