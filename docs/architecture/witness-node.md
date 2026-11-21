# Witness node

`witness-node` holds one Ed25519 private key. The gateway calls it for
receipt and checkpoint signatures. For a signed key change, the operator
can run `witness-node sign-key-transition --body body.json` with a
signer's config to print a signature as JSON.

## HTTP surface

| Endpoint | Behavior |
| --- | --- |
| `POST /v1/sign` | Check the receipt's network, epoch, and timestamp and return `witness_id`, `signed_at`, and `signature`. |
| `POST /v1/checkpoint` | Check the tree head and proof from `from_tree_size`. Return the signer's state on `409`; reject a rollback, fork, or invalid consistency proof with `422`. |
| `GET /v1/checkpoint/state` | Read the last saved `network_id`, `tree_size`, and `root_hash`. A node with no saved checkpoint reports size zero and a zero root. |
| `GET /health` | Report clock health as `clock: "ok"` or `"unhealthy"`; return `503` when unhealthy. |
| `GET /v1/info` | Report the signer ID, public key, and network ID. |

Both signing endpoints and the checkpoint state read require a bearer
token. The signing endpoints share a rate limit applied after
authentication. Keep them and the state endpoint accessible only to
trusted gateways.

## Clock and checkpoint state

Receipt and checkpoint timestamps must be within `max_clock_skew` of a
healthy local clock. Each signature binds the signer's own clock reading.
A detected wall-clock jump stops signing for `clock_recovery_secs`;
`require_clock_sync` additionally checks the kernel clock on Linux.

The signer saves an accepted checkpoint extension to
`checkpoint_state_path` before signing it. Keep that file on persistent
storage, including across key changes. A signer with missing state accepts
its first checkpoint without a prior tree to check against. See
[Protocol v2](protocol-v2.md) and [Run a witness](../operators/run-a-witness.md).
