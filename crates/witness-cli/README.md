# Witness CLI verification

Use a verification config obtained independently of the gateway. The CLI accepts
both the secret-free verification JSON and the operator's `network.json`; prefer
the secret-free file so you don't distribute operational credentials.

```sh
witness verify receipt.json --network-config pinned-network.json --data document.pdf
witness verify receipt.json --network-config pinned-network.json --hash "$SHA256"
```

`--data` and `--hash` are optional and mutually exclusive. With neither, the
CLI verifies the signatures on the receipt's printed hash, but does not compare
that hash to your data. `--trust-gateway` is an alternative to
`--network-config` only if you trust the gateway to supply the right keys and
signature threshold. In JSON mode, `trust` is `pinned` or `gateway`; a
verification failure reports `valid: false` and exits nonzero.

```sh
witness verify-proof --bundle bundle.json --network-config pinned-network.json
witness verify-proof --hash "$SHA256" --network-config pinned-network.json --require-log-inclusion
```

A bundle's inclusion proof, if present, is verified locally and commits to the
entire receipt record, not just the hash. `--require-log-inclusion` requires such
evidence; if absent, the CLI fetches a proof at the gateway's latest checkpoint.
Inclusion does not by itself establish freshness or consistency with a prior
head. Use `--max-checkpoint-age SECS` to require inclusion under a verified
STH no older than that limit. The CLI fetches inclusion evidence if missing.
This age policy cannot be satisfied by a proof anchored solely by a key
transition, which authenticates the root but not the embedded STH's timestamp.

Unless you supply `--key-history FILE`, verification fetches and authenticates
`/v1/key-history` even when every epoch matches the pin. If the gateway is
unreachable or returns 404, the CLI may use the pin alone, but only if all
evidence is from the pinned epoch. Text mode warns that retirement was not
checked; JSON reports `key_history: "unchecked"` instead of `"verified"`.
Invalid fetched history is rejected. For offline verification, supply the
history as a file. After a compromise, re-pin the new config out of band.
`verify` rejects receipts from epochs known to have been compromised; use
`verify-proof` with inclusion at the final checkpoint named by the transition
(the CLI can fetch it if absent).

The text output reports “Existed no later than” using the latest counted signer
clock, assuming at least one was honest, or the transition's effective time for
a compromise-anchored receipt. JSON reports Unix seconds under `signed_at_latest`
and `existed_no_later_than`, plus `key_epoch` and `anchored_by_key_transition`.
`verify-proof` additionally reports `log_inclusion_verified`, `log_tree_size`
and `log_leaf_index` on success. Text output shows the checkpoint age if an
authenticated STH was used for inclusion; JSON reports `checkpoint_age_secs`
(or `null` if there was no authenticated STH).

```sh
witness log sth --verify --network-config pinned-network.json --max-checkpoint-age 3600
witness log consistency --first 10 --second 20 --verify --network-config pinned-network.json
witness keys verify --network-config pinned-network.json --key-history history.json
witness keys digest --network-config pinned-network.json
```

For both `log` commands, `--verify` requires `--network-config` or an explicit
`--trust-gateway`. `log sth` prints the checkpoint age (`checkpoint_age_secs`
in JSON); with `--verify`, `--max-checkpoint-age SECS` optionally rejects an
older checkpoint. `keys verify` prints the epochs and current epoch of the
authenticated history; omit `--key-history` to fetch it from the gateway.
`keys digest` prints the key-set digest for drafting transitions.
`attest` and `status` display what the gateway reports; they do not verify
signatures locally.
