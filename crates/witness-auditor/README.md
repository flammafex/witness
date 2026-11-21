# Witness auditor

Use an independently obtained verification config to check the gateway's
signed checkpoints and RFC 9162 consistency history. To watch continuously,
replace `check` with `watch`.

```sh
witness-auditor --gateway https://gateway.example check \
    --network-config pinned-network.json \
    --signer w1=https://signer1.example \
    --signer w2=https://signer2.example \
    --max-checkpoint-age 3600
```

Repeat `--signer ID=URL` for the public signer endpoints you want to compare
with each other and the gateway. A conflicting or unauthenticated signer
checkpoint is recorded as `split_view` and causes `check` to exit nonzero.
An unavailable signer, a signer that hasn't published a checkpoint, or an old
signer checkpoint is a warning. If the gateway cannot supply a proof needed
for comparison, the warning is recorded as `unverifiable_signer_checkpoint`.
Use `status` to inspect persisted anomalies and their JSON evidence.

`--max-checkpoint-age SECS` defaults to 3600; use 0 to disable the age limit.
An older gateway checkpoint is recorded as `stale_checkpoint` and causes
`check` to exit nonzero. Choose a limit that allows for the gateway's checkpoint
refresh cadence and differences between the gateway and auditor clocks.
