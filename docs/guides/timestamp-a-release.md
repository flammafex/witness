# Timestamp a release

Use a release artifact's final bytes as the timestamp subject. This can provide
evidence that the archive or binary's hash existed no later than the
reported time. It does not replace software signing or a provenance system.

## Create the artifact and submit it

Do not timestamp a file that may still change. Then submit the final artifact:

```bash
witness attest --file product-1.2.3.tar.gz --save release-job.json
```

Set `HASH` to the SHA-256 hash printed by the command and poll:

```bash
witness status "$HASH"
```

Once confirmed, save and verify the job:

```bash
witness attest --hash "$HASH" --save release-confirmed.json
witness verify release-confirmed.json \
  --network-config pinned-network.json --data product-1.2.3.tar.gz
```

Obtain `pinned-network.json` independently of the gateway.

## Preserve the evidence

Keep the exact artifact, digest, receipt, public-key pin, and any needed key
history. If you need to prove log inclusion, retain a
[verified proof bundle](../verification/verify-a-proof.md).

## Caveats

Witness does not identify the publisher, sign the artifact, establish a build
provenance chain, or prove that an artifact is safe. Pair it with the signing
and distribution controls appropriate to your release. The gateway and proxy
can observe request metadata, and Witness remains pre-1.0 and unaudited.
