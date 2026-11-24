# Preserve evidence

A Witness gateway can issue long-term [evidence records](../architecture/evidence-records.md)
for its receipts. Anyone holding the export can take over preserving them with
`witness-custodian`, including after the issuing gateway has shut down. This
page covers both sides. The format and checks are described in the
architecture page.

## On the gateway: issuing records

Evidence issuance is off by default. To turn it on, choose an RFC 3161
time-stamp authority (TSA) and give the gateway:

| Flag | Environment | Purpose |
| --- | --- | --- |
| `--tsa-url` | `WITNESS_TSA_URL` | The TSA's request URL. Turns issuance on. |
| `--tsa-trust-anchor` | `WITNESS_TSA_TRUST_ANCHORS` | PEM file with the TSA root certificate(s) you trust. Required. |
| `--tsa-intermediates` | `WITNESS_TSA_INTERMEDIATES` | Optional PEM file with intermediate certificates, if the TSA's tokens leave them out. |
| `--tsa-crl-url` | `WITNESS_TSA_CRL_URLS` | URL of a CRL covering the TSA's certificate path. Repeat the flag (or separate URLs with commas) for each CA. |
| `--evidence-period-secs` | `WITNESS_EVIDENCE_PERIOD_SECS` | Seconds between batches (default 600; `0` stops issuance). |
| `--evidence-max-receipts` | `WITNESS_EVIDENCE_MAX_RECEIPTS` | Receipts per batch (default 5000). |

Each batch timestamps two records for every new confirmed receipt (the
document hash and the signed receipt) with one TSA request. A batch is
published only after the gateway has a CRL issued after the token, so expect a
delay of up to the TSA's CRL publishing interval. Until then
`GET /v1/evidence/{hash}` returns `404`.

The gateway contacts only the URLs you configure; it does not follow URLs
found inside certificates, and it does not follow redirects. The TSA must
publish CRLs: TSAs that only offer OCSP status are not supported yet.

Clients download a package with:

```bash
witness evidence export --hash HASH --out ./evidence/HASH
```

The directory then contains `package.json`, `document.ers`, `receipt.json`,
`receipt.ers`, `key-history.json`, and `proof.json` if the receipt is in the
Witness log. Exporting does not verify anything; import or validate the files
to do that.

## As a custodian: importing and renewing

`witness-custodian` keeps records in its own SQLite database. Back it up like
any other evidence store.

**Import** each package using trust settings you obtained yourself, not from
the package:

```bash
witness-custodian --database custodian.db import \
  --package ./evidence/HASH/package.json \
  --tsa-trust tsa-root.pem \
  --network-config pinned-network.json
```

Import refuses the package unless both records validate under your TSA roots
with complete revocation evidence, the receipt verifies against your pinned
Witness key file, and the receipt is for the document's hash. Importing again
never replaces a newer chain with an older one.

**Check deadlines** with `witness-custodian --database custodian.db status`.
A record is due when the earliest certificate expiry behind its newest
timestamp is less than 90 days away (`--margin-days` on `renew` changes the
margin).

**Renew** due records through the TSA you choose:

```bash
witness-custodian --database custodian.db renew \
  --tsa-url https://tsa.example/ \
  --tsa-trust old-tsa-root.pem new-tsa-root.pem \
  --tsa-crl-url https://tsa.example/crl
```

`--tsa-trust` must include the roots for both the existing timestamps and the
renewal TSA. Records that share a timestamp are renewed together with one TSA
request, and each record's update happens only if nobody else renewed it
first. `renew` refuses a record whose newest timestamp is no longer valid:
that renewal would be too late, and the record cannot be repaired. Run it
regularly, for example daily, well ahead of the deadlines.

**Export** renewed records for someone else to check or take over:

```bash
witness-custodian --database custodian.db export --hash HASH --out ./renewed/HASH
```

## Checking records independently

A recipient can check an exported record with the European Commission's
open-source DSS library, without any Witness software:
`interop/dss/run.sh verify --ers document.ers --file ORIGINAL --trust tsa-root.pem`.
`interop/evidence/handoff.sh` runs the complete handoff between two operators
and a third party.

## Limits

- The TSA's clock and practices are only as trustworthy as the TSA. Witness
  does not make a TSA qualified.
- Renewal must happen before the newest timestamp expires. If no custodian
  renews in time, the record cannot be repaired.
- If SHA-256 itself weakens, records must be rebuilt from the original files.
  That is not supported yet.
