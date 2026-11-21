# Required signer count

Older pages call this "quorum". In Witness it is simpler than that: a number in
the network configuration. Each network configures `threshold` and a list of
signing servers (`witnesses` in the frozen config shape). The value must be
between 1 and the number of configured signers.

## Implemented behavior

A confirmed attestation requires at least that many verified, distinct signers
under the trust assumptions of the selected signature scheme. See
[Co-signatures and the required signer count](threshold-signatures.md) for the
canonical signature model; this page covers the policy number.

For Ed25519, every signer is checked individually. Duplicate signer IDs,
unknown IDs, invalid signatures, and fewer than the required count of valid
signatures are rejected. The gateway performs verification before persistence
and the shared verifier repeats the check for clients. Legacy BLS
configurations and aggregate receipts are unsupported and rejected.

The same configured count is used for signed tree heads.

There is no fixed value built into Witness. A common example is 2-of-3; the
README recommends more than 50% (for example, 4-of-7) for production, but the
operator chooses the actual value.

## Assumptions

The security interpretation is "fewer than the required number of signing keys
will not collude or be compromised," and the configured signers are meaningfully
independent. Availability additionally assumes at least that many signers can be
reached; an outage below the count causes retries or failure, not a weakened
attestation.

## Non-goals

The signer count is not consensus, finality, or Byzantine fault tolerance. It
does not guarantee that honest signers agree on a single global history, prevent
a colluding set from signing misleading data, or make a compromised gateway
harmless.

## TODO — maintainer review

Publish an operator-facing signer-selection rule that distinguishes safety,
availability, and independence assumptions, and confirm that no remaining
documentation describes this number as a consensus threshold.
