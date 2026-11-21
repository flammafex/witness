# Signing servers

A signing server, also called a witness, holds one Ed25519 private key. The
gateway sends a receipt record with a hash, a gateway timestamp, a network ID,
a sequence number, and a key epoch. The signer checks the network, epoch, and
timestamp against its configuration and healthy clock before signing the
record together with its own clock reading (`signed_at`).

The same servers sign log checkpoints. Each remembers the last checkpoint it
signed and refuses a rollback, a different root at the same size, or an
extension without a valid consistency proof. Losing the state file means
the server treats its next checkpoint as a fresh start.

Separate keys alone do not make signers independent. Use separate hosts,
administrators, credentials, and time sources where possible. Clock checks do
not catch a wrong time source shared by all signers. A signer sees only the
submitted hash and the associated receipt fields, not the original content.

See [Run a signing server](../operators/run-a-witness.md) and
[Key management](../operators/key-management.md).
