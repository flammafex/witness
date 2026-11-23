# crates/witness-core/

The shared trust root for Witness protocol v2
([protocol spec](../../docs/architecture/protocol-v2.md)). This crate defines
the wire types and verifies receipts, log checkpoints, key history, and proof
bundles. It performs no network I/O and holds no private keys.

- **Receipts:** `Attestation` identifies a network and key epoch. Each
  Ed25519 signature binds the receipt record and the signer's own `signed_at`.
  Verification validates the config, rejects duplicate and unknown signers,
  and counts only strict, in-skew signatures toward the majority threshold.
- **Log:** `receipt_leaf` commits to the complete receipt record. The RFC 9162
  tree uses those leaf inputs. `note.rs` parses C2SP notes and vkeys;
  `checkpoint.rs` verifies the log signature, signer quorum, and any optional
  witness policy ([checkpoint spec](../../docs/architecture/checkpoints.md)).
  `log.rs` verifies inclusion and consistency paths against those checkpoints,
  including across key epochs.
- **Key history:** Both departing and arriving key sets sign each transition.
  The signed body commits to the departing config's digest and the incoming
  log key, letting an exact pin at any epoch authenticate the connected history.
- **Compromise:** A receipt from a compromise-retired epoch needs inclusion
  at the exact checkpoint committed by the transition. Its trusted existence
  bound comes from the transition's effective time, not the compromised
  signers' clocks.

Node and gateway use the signing primitives and wire DTOs; CLI, auditor and
SDKs use the crate-root verification API. The generator binaries emit SDK
golden vectors and a JSON schema directly from the core implementation.
