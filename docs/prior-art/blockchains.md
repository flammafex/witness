# Public blockchains as timestamp anchors

Writing a hash or Merkle root into a public chain gives a commitment ordered by
that chain's consensus, independent of any timestamping service. This page
covers the category; [OpenTimestamps](opentimestamps.md) is the most widely
used Bitcoin-based design.

## Status (checked 2026-11-21)

- **Bitcoin**: block times can be off by hours
  ([block headers](https://developer.bitcoin.org/reference/block_chain.html)).
- **Ethereum** (proof of stake): 12-second slots, which can be missed. Slots
  give ordered protocol time, not a calibrated UTC statement
  ([ethereum.org](https://ethereum.org/developers/docs/consensus-mechanisms/pos/block-proposal/)).
- **Chainpoint** (Merkle aggregation + Bitcoin) remains available as protocol
  and tooling ([repository](https://github.com/chainpoint/chainpoint-start)).
  Current public-network availability **could not be verified**.

## What they guarantee

- Public ordering and durability under the chain's consensus assumptions.
- A commitment can be anchored without revealing content.

## What they do not guarantee

- Precise time. Bitcoin gives hours of slack; Ethereum gives slot-level
  ordering.
- Meaning. The chain does not know what was hashed or why; a separate protocol
  must define that.
- Privacy of the hash itself. Predictable content can be guessed, and
  transaction metadata is public.
- Operations are on you: keys, fees, confirmations, reorganizations.

## Compared with Witness v0.10

Witness removed its Ethereum and other anchor providers in v0.9 because they
added keys, fees, provider credentials and outbound-HTTP risk for a weaker
guarantee than the receipt itself. A chain anchor answers a different question
("was this committed to a public ledger by time X") than a Witness receipt
("did a majority of these signers see it by time Y").

## What Witness could borrow

- If public anchoring returns, anchor **checkpoint roots, not individual
  receipts**, and prefer an aggregator such as OpenTimestamps over running
  wallets.

## When to use a chain directly instead

When chain-level public ordering is the requirement and the cost, latency,
metadata exposure and operations are acceptable.

## Sources

- [Bitcoin block headers](https://developer.bitcoin.org/reference/block_chain.html), [Ethereum block proposal](https://ethereum.org/developers/docs/consensus-mechanisms/pos/block-proposal/), [Chainpoint](https://github.com/chainpoint/chainpoint-start)
