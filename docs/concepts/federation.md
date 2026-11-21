# Federation (historical, removed in v0.9)

> **Status: removed in v0.9.** Federation cross-anchoring is not part of the
> product. This page is kept so older deployments, pinned tags, and historical
> changelog entries remain understandable. `/v1/federation/*` routes are gone
> and `federation` keys in `network.json` are inert but tolerated. See the
> [v0.9 migration note](../migration-0.9.md).

## What it did

Federation connected independently configured Witness networks. On batch
closure, the home gateway could send the `AttestationBatch` to configured peers
through `POST /v1/federation/anchor`. A peer signed an attestation whose hash
was the batch's Merkle root and whose network ID was the peer's own network ID.
The resulting `CrossAnchor` was independently verifiable against the peer's
secret-free verification configuration.

The home configuration specified peer network IDs and gateway URLs, a
`min_witnesses` minimum required from each peer, and `cross_anchor_threshold`,
the number of distinct peer networks required to reach a `Federated`
verification level. Peer requests used federation bearer tokens; peer gateway
URLs required HTTPS except for explicit loopback development URLs, and outbound
calls were SSRF-filtered.

## Why it was removed

Cross-anchoring made verification depend on a second network's continued
existence and on distributing peer configurations to every verifier. It added
operational surface (peer auth tokens, retries, retention questions) without
strengthening the actual guarantee, which is that a defined set of signers
countersigned the tuple. Independent durability is better obtained by running
several independent signing servers than by multiplying networks.

## Historical non-goals (still true)

Federation never provided Byzantine-fault-tolerant consensus, a global order
across networks, or protection from collusion by enough signers or operators. It
did not make peers a consensus committee; it added independent signed
commitments to a batch root.

## TODO — maintainer review

Confirm that no remaining page, example, or script instructs operators to
configure federation, and decide whether the `CrossAnchor` wire types should be
dropped or kept as decode-only compatibility types.
