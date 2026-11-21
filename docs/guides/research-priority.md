# Research priority

An attestation can contribute to a research-priority record by preserving the
digest of a precisely defined artifact or dataset snapshot. It does not by
itself prove that the researcher authored the work, that no earlier copy
existed, or that the timestamp is globally authoritative.

## Record a snapshot

1. Freeze the exact bytes of the manuscript, dataset snapshot, code archive, or
   other research object.
2. Record its format, encoding, and any relevant manifest or version identifier.
3. Submit the frozen file:

   ```bash
   witness attest --file research-snapshot.zip --save priority-job.json
   ```

4. Poll with `witness status "$HASH"` using the hash printed by `attest`.
   After confirmation, [verify against the file](timestamp-a-file.md) and
   record the reported "existed no later than" bound.
5. Preserve the snapshot, digest, receipt, independent public-key pin, and
   any needed signed key history in the research record.

## Caveats

The hash commits to bytes only. It does not establish identity, authorship,
novelty, consent, scientific validity, or priority against systems you did not
query. A hash can confirm a guess about a predictable public dataset, and
gateway operators can see network metadata. Check institutional, publisher, and
funding requirements separately.
