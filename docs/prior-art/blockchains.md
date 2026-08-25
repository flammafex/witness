# Public blockchains as timestamp anchors

Public blockchains can anchor a commitment in a replicated ledger with a
consensus process independent of a timestamping service. This page describes a
category rather than a single chain or product.

## What they do well

- They provide widely verifiable public ordering and durable ledger evidence
  under the chosen chain's consensus assumptions.
- A commitment can be anchored without publishing the underlying content.
- They can serve as an independent durability layer for another timestamping or
  transparency system.

## Trust, privacy, and operational model

Trust depends on the chain's consensus, validator or miner set, finality model,
client software, and continued availability. Public ledgers normally expose the
commitment and transaction metadata; a hash is still guessable for predictable
content. Operators must manage keys, fees, transaction submission, confirmation
tracking, and chain-specific outages or reorganizations.

The chain does not automatically validate the meaning of an application
commitment. A separate protocol must define what was hashed, who submitted it,
and how clients verify the resulting evidence.

## Difference from Witness

Witness uses threshold signatures for a fast attestation and can optionally
anchor batch Merkle roots to external systems, including blockchain providers.
A chain anchor and a Witness quorum answer different questions: one relies on a
public ledger's consensus, while the other relies on configured independent
witnesses. Witness does not turn an external blockchain into a Byzantine-proof
or globally ordered Witness federation.

## When to use it instead

Use a public blockchain directly when chain-level public ordering and its
consensus assumptions are the primary requirement, and the transaction cost,
latency, metadata exposure, and chain-specific operations are acceptable.
