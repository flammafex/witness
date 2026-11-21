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

An invalid supplied batch path or cross-anchor makes the bundle invalid. A
matching batch path alone does not prove publication. `--require-log-inclusion`
contacts the gateway and requires an authenticated inclusion proof for the
receipt hash under its latest returned signed tree head; the command fails if
that proof is missing or invalid. This check does not establish freshness or
consistency with a prior tree head. Without a pinned config, `--online`
explicitly uses the gateway's verification config. JSON output reports
`log_inclusion_verified` and `tree_size`; a check not attempted or a size not
available is represented by `null`.

```sh
witness log sth --verify --network-config pinned-network.json
witness log consistency --first 10 --second 20 --verify --network-config pinned-network.json
```

For both `log` commands, `--verify` requires `--network-config` or an explicit
`--trust-gateway`. `attest` and `status` display what the gateway reports; they
do not verify signatures locally.
