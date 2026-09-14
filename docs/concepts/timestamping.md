# Timestamping

## Implemented behavior

An attestation contains:

- `hash`: a 32-byte SHA-256 digest supplied by the client;
- `timestamp`: Unix seconds captured when the gateway creates the attestation;
- `network_id`: the signing network identifier; and
- `sequence`: a monotonic gateway sequence used for ordering.

The canonical signing message is:

```text
hash (32) || timestamp (8 LE) || network_id_len (4 LE) || network_id || sequence (8 LE)
```

The length prefix makes the network identifier unambiguous. Witnesses sign this
exact byte sequence; clients verify it through `witness-core`.

Creation is a durable job workflow. `POST /v1/attestations` validates a hash,
deduplicates by hash, and atomically reserves the canonical tuple. A new or
unconfirmed job is accepted for asynchronous processing. Lease-based workers
retry witness calls with bounded backoff, and a confirmed response contains the
threshold-signed attestation. A failed job is terminal. A duplicate confirmed
job returns the existing attestation, and a duplicate expired job returns the
same failed snapshot instead of creating a replacement tuple.

The reservation timestamp is immutable; retries do not take a new timestamp.
`WITNESS_JOB_SIGNING_WINDOW_SECS` defines the exclusive signing deadline. When
it expires, the gateway records terminal `failed` with
`last_error: "signing_deadline_exceeded"`; it never refreshes the timestamp or
silently keeps retrying an expired tuple.

Each witness rejects a request whose timestamp is outside its configured clock
skew (300 seconds by default) or whose network ID is wrong. This is a sanity
check, not a distributed clock protocol.

For newly created jobs, the gateway also immediately broadcasts the lowercase
digest and reserved timestamp on `/ws/events`. This event is sent before witness
confirmation and is unauthenticated unless `WITNESS_WS_AUTH_TOKEN` is set.

## Assumptions

The statement supported by the signed object is that the configured witnesses
signed this hash, network, sequence, and timestamp. Clients must obtain and
trust the correct verification configuration; `/v1/network` is the public,
secret-free configuration endpoint, while `/v1/config` is informational and is
not itself a trust anchor.

## Non-goals

An attestation is not proof of the original content, authorship, ownership, or
the exact physical time at which content was created. It does not prove that a
gateway was honest beyond the signatures and data a verifier can check. A hash
also does not hide a low-entropy or publicly guessable document.

## TODO — maintainer review

Document the intended precision and legal meaning of `timestamp`, and decide
whether the API should expose the distinction between reservation time,
confirmation time, and batch-commit time more prominently.
