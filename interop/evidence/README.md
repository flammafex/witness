# Evidence handoff test

`handoff.sh` runs the complete custody handoff described in
[Evidence records](../../docs/architecture/evidence-records.md), with real
binaries and two local **test-only** time-stamp authorities:

1. Operator A runs a three-signer network with a gateway that issues
   evidence through TSA1, whose certificate is valid for only
   `TSA1_VALIDITY_SECS` (default 150) seconds. Two documents are timestamped
   in one batch, and A exports both packages.
2. A's gateway, signers, and TSA1 stop.
3. Operator B imports the packages with its own trust settings and renews
   them through TSA2 before TSA1's certificate expires.
4. After TSA1's certificate expires, and with both TSAs offline, a third party
   validates both renewed records for each document with unmodified EU DSS
   (`interop/dss/`, run without network access) and checks the receipts with
   `witness verify`.
5. These must fail: an unrelated file, A's unrenewed record, a renewed record
   when either TSA is untrusted, an altered hash path, altered signed token
   content, a receipt check against the wrong file, and an import attempted
   after TSA1 expired.

```bash
interop/evidence/handoff.sh
```

Requires Cargo (`CARGO_TOOLCHAIN`, default `+1.99.1`), Docker, Python 3, `jq`,
and `curl`. The first run downloads the DSS dependencies; later runs reuse the
cache in `interop/dss/.m2`. A run takes about three minutes, most of it waiting
for TSA1's certificate to expire. Set `KEEP=1` to keep the work directory with
logs, exports, and DSS reports.

`der.py` is a minimal DER helper used to compare tokens and to make the altered
records. It is not a validator.

## What this shows and does not show

It shows that custody can move from A to B without A's cooperation, keys, or
the original files, and that the result validates in an independent
implementation after the first TSA's certificate expires. It does not test a
real TSA, OCSP status, intermediate CAs in the TSA path, or algorithm
renewal.
