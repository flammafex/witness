# examples/

Local Witness networks for development and demos. Run scripts from the
workspace root. Configuration and runtime state stay under `examples/`.
Do not use the generated keys or tokens in production.

## Standard network

- `setup.sh` uses `setup-network.sh` to generate a log seed, three signing keys, bearer tokens, signer configs,
  and `network.json` with threshold two and key epoch one. Each signer has
  a separate checkpoint state path. The network allows 300 seconds of skew.
  The log seed is mode 0600 under `witness-log-private/` (0700).
  Setup refuses existing state; stop and archive/reset explicitly. No v0.10
  compatibility. Signers receive only the log origin and public key.
- `start.sh` launches signers on ports 3001–3003 and the gateway on 8080.
  Every start variant passes its own network's seed via `--log-key`.
  It sets `WITNESS_JOB_SIGNING_WINDOW_SECS` to 300 unless overridden.
- `demo.sh` checks service health, submits a file hash, polls the job,
  verifies the receipt and log inclusion with a public pin including `log`.
- `stop.sh` stops the local signer and gateway processes.

## Independent local networks

`setup-gateway.sh` and `start-gateway.sh` run two separate networks with
gateways on 5001 and 5002. `setup-triple.sh` and `start-triple.sh` also
start a third on 5003. Each network has its own signer set, configuration,
and SQLite database under `examples/gatewayN/`.

See the [quick start](../docs/quick-start.md) and
[testing guide](../TESTING.md).
