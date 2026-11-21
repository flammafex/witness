# examples/

Local Witness networks for development and demos. Run scripts from the
workspace root. Configuration and runtime state stay under `examples/`.
Do not use the generated keys or tokens in production.

## Standard network

- `setup.sh` generates three signing keys, bearer tokens, signer configs,
  and `network.json` with threshold two and key epoch one. Each signer has
  a separate checkpoint state path. The network allows 300 seconds of skew.
- `start.sh` launches signers on ports 3001–3003 and the gateway on 8080.
  It sets `WITNESS_JOB_SIGNING_WINDOW_SECS` to 300 unless overridden.
- `demo.sh` checks service health, submits a file hash, polls the job,
  verifies the receipt, and displays the public gateway summary.
- `stop.sh` stops the local signer and gateway processes.

## Independent local networks

`setup-gateway.sh` and `start-gateway.sh` run two separate networks with
gateways on 5001 and 5002. `setup-triple.sh` and `start-triple.sh` also
start a third on 5003. Each network has its own signer set, configuration,
and SQLite database under `examples/gatewayN/`.

See the [quick start](../docs/quick-start.md) and
[testing guide](../TESTING.md).
