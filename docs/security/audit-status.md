# Audit status

Witness is pre-1.0 and has not received an external security, cryptographic,
or protocol audit. Its release artifacts, configuration examples, signing
paths, gateway, signing servers, SDK, and verification paths should be treated
as unaudited.

The independent `witness-auditor` can verify an RFC 9162 signed-tree-head chain
and persist observations, but running that component is not an external audit
of Witness and does not make a gateway Byzantine-fault-tolerant.

## Current known gaps

- external cryptographic and protocol audit;
- signed release artifacts and image provenance;
- public API schemas and versioned test vectors;
- an operator-facing rule for choosing signer count and signer independence.

Continuous integration runs formatting, clippy, workspace tests, and a release
build on every change (`.forgejo/workflows/ci.yml`). That is a build-quality
gate, not a security control.

Operators should pin a reviewed commit or release, review changes before
upgrading, preserve backups, and validate attestations independently. A clean
build or passing test suite would not by itself constitute a security audit.
