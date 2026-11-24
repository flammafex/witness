# Offline RFC 4998 verification with EU DSS 6.5.1

This tool lets an independent operator validate a standalone ASN.1 evidence
record (`.ers`) against the original file with the stock EU DSS 6.5.1 libraries.
It does not contact a Witness gateway or require its software, keys, or logs.

## Run

From the Witness repository root, with Docker running:

```sh
interop/dss/run.sh build
interop/dss/run.sh -o verify \
  --ers /path/to/archive.ers \
  --file /path/to/original \
  --trust /path/to/tsa-root.pem \
  --report-dir /path/to/new-report-directory
```

Use `--trust` once per trusted X.509 certificate (one PEM or DER certificate
per file). Obtain trust anchors independently; **each supplied certificate is
trusted**, not just available as an intermediate. Do not trust certificates
merely because they are included in an evidence record. `--validation-time
2025-01-20T13:00:00Z` sets DSS's validation instant; omit it to use the
current time. Absolute and relative paths are supported. Use a dedicated
report directory; the optional outputs are `simple-report.xml` and
`detailed-report.xml`, and neither file is overwritten if it already exists.

Docker supplies Java 21 and Maven; the host Java is not used. The first build
pulls the Maven image if necessary and fills `interop/dss/.m2/`. Running with
`-o` before `build` or `verify` passes Maven `-o`, forbids image pulls, and runs
the build container without networking. Use `-o` after the first successful
build. The cache can be deleted when no longer needed, but then the next build
must be online.

The verification container **always** uses `--network=none`, even if Maven
was allowed a network connection. The build container is not given input file
or report mounts. The verification container mounts the evidence record,
original file, and trust certificates read-only; only the optional reports
directory is a writable host mount. DSS is configured without online
certificate discovery (AIA), CRL, or OCSP sources, and does not use the JVM or
OS trust store or an EU Trusted List. It can still use material embedded in
the record according to DSS's default policy.

## Interpret the result

Once the verifier runs, stdout is one JSON object with the evidence record
`id`, `indication`, `subIndication`, and `timestamps`. Each archive timestamp
has its own `id`, `productionTime` (UTC ISO 8601), `indication`,
`subIndication`, and `signingCertificateSubject` (subject DN, or `null` if
unidentified). Both levels include `errors` and `warnings` from the DSS simple
report with `category`, `key`, and `value`. The top-level `error` describes a
tool failure, such as an unrecognized input format or a report write error; it
is otherwise `null`. Usage diagnostics and build logs are on stderr.

| Exit | Meaning |
| --- | --- |
| `0` | DSS reports the **evidence record** as `PASSED` or `TOTAL_PASSED`, and requested reports were written. |
| `1` | Any other indication (including `INDETERMINATE`), no usable validation result, or failure to write a requested report. |
| `2` | Invalid CLI arguments. |

If Docker cannot start or Maven cannot build the verifier, there may be no JSON
and the runner propagates the failing command's exit code.

A pass means DSS accepted the evidence linking the supplied bytes to the
archive timestamps using the supplied trust and its default validation policy
at the requested validation time. It is not a statement about the origin or
accuracy of the file, Witness signer participation, or EU qualified timestamp
status. Trust or revocation data that would normally be fetched can be missing
offline, leading to a non-pass even with the correct file. The CLI supplies one
original file, not a complete archive data-object group; records that require
other objects to validate cannot be completed by this CLI. This checks DSS
validation of ASN.1 evidence records, not XMLERS or separate DER
canonicalization.

## Reproduce the DSS 6.5.1 fixture check

This example uses `er-asn1-simple.ers` and the exact one-byte original (`1`,
with no newline) from the upstream
[DSS positive test](https://github.com/esig/dss/blob/6.5.1/dss-evidence-record-asn1/src/test/java/eu/europa/esig/dss/evidencerecord/asn1/validation/Asn1EvidenceRecordValidationTest.java).
It deliberately pins the known TSA leaf *for this public fixture only*.
In production, obtain the trust certificate and verify its fingerprint
through an independent channel, not by extracting it from the record.

Run from the repo root after `interop/dss/run.sh build`. `curl` and `openssl`
are only needed here to prepare the fixture:

```sh
fixture=$(mktemp -d)
base=https://raw.githubusercontent.com/esig/dss/6.5.1/dss-evidence-record-asn1/src/test/resources
curl -fsSL "$base/er-asn1-simple.ers" -o "$fixture/er-asn1-simple.ers"
printf '1' > "$fixture/original"
printf '0' > "$fixture/wrong"

# Byte offset 255 is the CMS TimeStampToken in this specific DER fixture.
openssl asn1parse -inform DER -in "$fixture/er-asn1-simple.ers" \
  -strparse 255 -out "$fixture/token.der" -noout
openssl pkcs7 -inform DER -in "$fixture/token.der" -print_certs \
  -out "$fixture/certs.pem"
awk '
  /-----BEGIN CERTIFICATE-----/ { ++n }
  n == 4 { print }
  n == 4 && /-----END CERTIFICATE-----/ { exit }
' "$fixture/certs.pem" > "$fixture/tsa.pem"
openssl x509 -in "$fixture/tsa.pem" -noout -subject -fingerprint -sha256
# Expected TSA CN: PN: Zeitstempel 2022
# Expected SHA-256: 07:E9:F9:CB:C0:0E:44:3B:3C:7E:AA:69:85:35:CD:34:D6:E3:A1:65:BC:2C:81:D9:B2:DE:1A:AE:0B:58:AB:C5

interop/dss/run.sh -o verify --ers "$fixture/er-asn1-simple.ers" \
  --file "$fixture/original" --trust "$fixture/tsa.pem" \
  --validation-time 2022-08-16T00:00:00Z --report-dir "$fixture/match-reports"
echo "$?"  # 0: PASSED

interop/dss/run.sh -o verify --ers "$fixture/er-asn1-simple.ers" \
  --file "$fixture/wrong" --trust "$fixture/tsa.pem" \
  --validation-time 2022-08-16T00:00:00Z --report-dir "$fixture/wrong-reports"
echo "$?"  # 1: INDETERMINATE / SIGNED_DATA_NOT_FOUND
```

In the negative run, the timestamp itself still reports `PASSED`: this
does not establish a binding to the supplied file. With only the embedded
CA root pinned, the matching file instead reports `INDETERMINATE` /
`CERTIFICATE_CHAIN_GENERAL_FAILURE` because the chain lacks revocation data
available to the offline verifier.
