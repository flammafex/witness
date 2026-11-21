# Enterprise audit logs

Cloud providers offer signed or immutable logs for audit and retention. They
are often what Witness gets compared against inside an organization.

## Status (checked 2026-11-21)

- **AWS CloudTrail log file integrity validation**: SHA-256 hashes of
  delivered log files, signed hourly digest files chained to previous digests.
  It detects whether log files were modified or deleted **after delivery**
  ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)).
- **Amazon QLDB** is discontinued; end of support was 2025-07-31
  ([AWS full-shutdown list](https://docs.aws.amazon.com/general/latest/gr/full_shutdown_services.html)).
- **Azure Confidential Ledger**: append-only ledger with receipts and Merkle
  proofs, running in hardware enclaves with CCF consensus
  ([Microsoft](https://learn.microsoft.com/en-us/azure/confidential-ledger/overview)).
- **Azure immutable blob storage**: WORM retention and legal holds that block
  overwrites and deletes for a period
  ([Microsoft](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview)).
  It is a retention control, not a cryptographic history.

## What they guarantee

- Integrity of logs after delivery (CloudTrail); tamper-resistant storage or
  enclave-backed receipts (Azure). They also keep the event context: who did
  what.

## What they do not guarantee

- Trust stays with the provider and its hardware or consensus. These are not
  separate parties checking each other.
- They timestamp provider events, not arbitrary documents for third parties.

## Compared with Witness v0.10

Use these to answer "who did what in this account, and was the log changed".
Use Witness to give a third party a receipt for a document hash that does not
depend on a single provider's keys. QLDB's shutdown is a reminder that
provider-hosted ledgers can disappear; Witness receipts verify offline with a
pinned key file.

## What Witness could borrow

- **Hourly digest chaining** (CloudTrail) is effectively a freshness heartbeat;
  compare with the periodic re-signing idea on the
  [comparison page](comparison.md).

## Sources

- [CloudTrail integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html), [AWS services in full shutdown](https://docs.aws.amazon.com/general/latest/gr/full_shutdown_services.html)
- [Azure Confidential Ledger](https://learn.microsoft.com/en-us/azure/confidential-ledger/overview), [Azure immutable storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview)
