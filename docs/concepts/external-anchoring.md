# External anchoring (historical, removed in v0.9)

> **Status: removed in v0.9.** The Internet Archive, Trillian, DNS TXT, and
> Ethereum anchor providers are gone, along with `external_anchors` config keys
> (inert but tolerated). This page is kept as the historical description of what
> the feature did. See the [v0.9 migration note](../migration-0.9.md).

## What it did

External anchoring was optional. When enabled, the gateway's background anchor
manager submitted a closed batch and its Merkle root to configured providers.
`minimum_required` controlled how many provider successes were required for the
anchor operation. Anchoring was asynchronous and provider outages did not alter
the already-confirmed home attestation.

The historical provider implementations were:

| Provider | Operation |
| --- | --- |
| Internet Archive | Sent a deterministic data URL containing network, batch, root, period, and count to the Save API. |
| Trillian/Tessera | Added a JSON batch entry to the configured log and recorded returned tree/index/inclusion data. |
| DNS TXT | Requested a TXT record named `_witness-<batch>.<domain>` containing the batch ID, root, network, period, and count. |
| Ethereum/blockchain | Sent a zero-value transaction to itself with the raw 32-byte Merkle root as input data and waited for a receipt. |

Each successful provider produced an `ExternalAnchorProof` containing a provider
type, local creation timestamp, provider-specific JSON, and sometimes the
anchored bytes. The gateway persisted proofs and exposed them through
`/v1/anchors/:hash` and proof bundles.

## Why it was removed

Every provider imported its own trust model, credentials, retention story, and
failure mode: an Ethereum wallet and gas budget, a Trillian deployment, DNS
zone control, or a third-party Save API. None of them strengthened the actual
guarantee — a receipt co-signed by the configured signers — and two of the
provider paths never used the hardened SSRF-filtered client. The honest product
is the receipt, not a chain of "present" anchor records that no verifier checked
cryptographically.

## Historical assumptions

The external service's own availability, retention, DNS semantics, log policy,
or blockchain finality were trusted according to the operator's threat model. An
Ethereum receipt was evidence of a mined successful transaction, not a universal
finality guarantee.

## Historical non-goals (still true)

Anchoring never turned Witness into a blockchain consensus system, never
replaced the home signer set, never revealed document content, and never proved
authorship. It also never made every returned provider record independently
verified by the offline proof-bundle verifier.

## TODO — maintainer review

Confirm that no remaining page, guide, or operator document tells anyone to
enable anchor providers, and decide the fate of `ExternalAnchorProof` types and
the `/v1/anchors/:hash` read surface (retained for historical rows or dropped).
