# OpenTimestamps

OpenTimestamps (OTS) aggregates submitted hashes on calendar servers and
commits the aggregate root to Bitcoin. A completed proof is a hash path from
your digest to a Bitcoin block header.

## Status (checked 2026-11-21)

- Calendar server and client are open source and maintained on GitHub
  ([server](https://github.com/opentimestamps/opentimestamps-server),
  [client](https://github.com/opentimestamps/opentimestamps-client)).
- A calendar returns a **pending** receipt immediately. It becomes a Bitcoin
  proof only after the commitment is mined and the receipt is upgraded.
- The client displays Bitcoin times rounded to the day because miners can set
  block times inaccurately by hours or more
  ([release notes](https://github.com/opentimestamps/opentimestamps-client/blob/master/release-notes.md)).
  Consensus only requires a block time above the median of the previous 11
  blocks and no more than two hours ahead of a node's clock
  ([Bitcoin block headers](https://developer.bitcoin.org/reference/block_chain.html)).

## What it guarantees

- A completed proof can be checked with Bitcoin block headers alone, without
  trusting the calendar.
- The hash existed before the block was mined. The usable time bound is
  coarse: hours, not seconds.

## What it does not guarantee

- A pending receipt is not yet evidence independent of the calendar.
- No precise time, no statement about who submitted the hash, no ordering
  finer than blocks.

## Compared with Witness v0.10

| | OpenTimestamps | Witness |
| --- | --- | --- |
| Trust | Bitcoin consensus (once complete) | Fewer than `m` of `N` chosen signers dishonest |
| Time | Hours of slack | Seconds, if an honest signer's clock is right |
| Latency to final evidence | Typically hours | Seconds (receipt); one batch period (log inclusion) |
| Depends on operator keys | No (after completion) | Yes |

## What Witness could borrow

- **Narrow public anchoring**: periodically submit Witness checkpoint roots to
  OTS calendars. Every receipt in the log then gains a second, operator-independent
  existence bound (coarse) through its inclusion proof. v0.9 removed a broad
  anchoring framework with four providers; a single OTS anchor of checkpoint
  roots is a much smaller surface.
- **Pending vs complete as explicit states**: if anchoring returns, keep the
  pending/complete distinction visible in verification output.

## When to use OpenTimestamps instead

When evidence must not depend on any operator's keys and hours of time
slack and delay are acceptable.

## Sources

- [OpenTimestamps server](https://github.com/opentimestamps/opentimestamps-server), [client](https://github.com/opentimestamps/opentimestamps-client), [client release notes](https://github.com/opentimestamps/opentimestamps-client/blob/master/release-notes.md)
- [Bitcoin developer reference: block headers](https://developer.bitcoin.org/reference/block_chain.html)
