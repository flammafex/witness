# Threshold

The `threshold` is the minimum number of distinct valid signatures needed
for a receipt or a log checkpoint. It must be more than half the configured
signers: for example, 2 of 3 or 3 of 5. Two of four is not a valid threshold.

Two groups large enough to meet a majority threshold must share at least one
signer. A signer that keeps its checkpoint state will not sign two
incompatible log histories. This protects against conflicting checkpoints
when the two signing groups share at least one honest signer with intact
state. A majority threshold guarantees an overlap, not its honesty.

A higher threshold makes it harder for compromised signers to produce a
valid receipt, but fewer outages can be tolerated. Below the threshold, the
gateway cannot confirm new receipts or publish new checkpoints. Older
receipts can still be verified with the appropriate keys and evidence.

This is not consensus or Byzantine fault tolerance. The gateway can still
withhold a receipt, and keys controlled by one party are not independent.
See [Receipt signatures](threshold-signatures.md) and the
[threat model](../threat-model.md).
