# scripts/

## Responsibility

Validation scripts for the Witness workspace. `check-generated-drift.sh` is the
fail-closed repository-root gate that regenerates and compares the generated
schema/types, golden vectors, and OpenAPI output.

## Design

Bash, `set -euo pipefail`. Configurable entirely via environment variables:

The generation-drift gate is intentionally environment-independent: it derives
the repository root from its own path, runs all generators using repository-
relative paths, and compares every expected output to `HEAD`.

| Env var | Default | Purpose |
|---|---|---|
| `WITNESS_GATEWAY_PORT` | `18080` | gateway port |
| `WITNESS_BASE_PORT` | `18100` | witness-1 base (witnesses on 18101–18103) |

Runs entirely in a `mktemp -d` scratch dir; a `trap cleanup EXIT` kills all spawned PIDs and either removes the temp dir (success) or preserves it and dumps the last 80 lines of every log (failure). Readiness is polled via `wait_for_url` (up to 120 one-second attempts).

Pipeline of helper functions mirroring the example-network pattern (`generate_witness_configs` reuses `witness-node --generate-key` + random auth tokens, writing `witness{1..3}.json` and `network.json` with threshold 2 and network id `smoke-network`):

1. `main` builds the whole workspace release (`cargo build --release --workspace`).
2. The deployment smoke path starts three witnesses and a gateway with an
   explicit `WITNESS_JOB_SIGNING_WINDOW_SECS`.

## Flow

1. Build Witness release binaries.
2. Start 3 witnesses + a gateway with a required signing window.
3. Timestamp a fixed SHA-256 hash and save the attestation JSON.
4. **Assertion:** the attestation contains `"network_id": "smoke-network"`.

## Integration

- Its config-generation pattern (keygen, auth tokens, `network.json` threshold 2) is the same one used by `examples/setup.sh` and the compose `setup` service.
- Deployment examples also exercise bounded worker and active-job settings.
