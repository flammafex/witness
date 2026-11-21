# Architecture

Witness has a gateway, separate signing servers, and clients that verify
receipts locally. The gateway saves jobs and assembles receipts and log
checkpoints; each signer holds its own key and checkpoint state. Clients
decide which keys to trust.

| Page | What it covers |
| --- | --- |
| [System overview](system-overview.md) | Component and trust boundaries. |
| [Protocol flow](protocol-flow.md) | From hash submission to verification. |
| [Gateway](gateway.md) | Admission, signing requests, and public routes. |
| [Witness node](witness-node.md) | Signer requests, state, and clock checks. |
| [Workers](workers.md) | Job leases, retries, and batch timing. |
| [Storage model](storage-model.md) | SQLite, signer state, and local storage. |
| [Verification model](verification-model.md) | Trusted keys, evidence, and independent monitoring. |
| [Deployment modes](deployment-modes.md) | Proxy, containers, and local examples. |
| [Protocol v2](protocol-v2.md) | Wire formats, signing messages, and verification rules. |

This project is pre-1.0 and unaudited. It does not provide consensus or
Byzantine fault tolerance. See the [threat model](../threat-model.md).
