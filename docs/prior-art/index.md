# Prior art

These pages compare Witness with the systems it overlaps, so they can be used
to decide **what Witness should do next**. Each page states what the system
guarantees, what it does not, how it compares with Witness **v0.10 (protocol
v2)**, and what Witness could borrow from it.

Facts about other systems were checked against their own specifications,
repositories, or announcements on **2026-11-21** and are linked on each page.
Projects change; recheck a source before relying on it.

## Witness v0.10 in one paragraph

A self-hosted gateway collects ordinary Ed25519 signatures from a **majority**
of operator-configured signing servers over a receipt record (hash, gateway
timestamp, sequence, network, key epoch). Each signer also signs **its own
clock reading**, so a receipt shows the hash existed no later than the latest
counted signer time, assuming one honest signer. Receipts go into a Merkle log
(RFC 9162 hashing). Signers sign a new checkpoint only if it **extends the one
they last signed**. Key changes are signed transitions that clients verify from
a pinned key file. See [Protocol v2](../architecture/protocol-v2.md).

What it does **not** have today:

- independent parties outside the signer set checking checkpoints;
- a standard token format (RFC 3161) or regulatory status (eIDAS qualified);
- a traceable time source;
- long-term evidence renewal;
- post-quantum signatures;
- a log design that scales to large sizes.

With threshold `m` of `N`, a split view needs only `2m − N` signers to sign
both histories: **one signer for 2 of 3**.

## How to read these pages

- **[Comparison and candidate next steps](comparison.md)**: start here. A
  capability matrix and a ranked list of what Witness could adopt, with the
  evidence behind each item.
- Time and timestamp evidence:
    - [RFC 3161 timestamp authorities](rfc-3161.md)
    - [Qualified and regulated timestamping (eIDAS, ETSI)](trusted-timestamping-authorities.md)
    - [Roughtime](roughtime.md)
    - [OpenTimestamps](opentimestamps.md)
    - [Public blockchains](blockchains.md)
    - [Multi-party timestamping](multi-party-timestamping.md)
    - [Long-term evidence (ERS, TR-ESOR)](long-term-evidence.md)
- Logs and split-view defence:
    - [Certificate Transparency](certificate-transparency.md)
    - [Sigstore Rekor](sigstore-rekor.md)
    - [Transparency-log witnesses (C2SP, Sigsum, Witness Network)](transparency-witnesses.md)
    - [Key transparency](key-transparency.md)
    - [Enterprise audit logs](audit-logs.md)

Nothing here is a security ranking or endorsement. The comparisons only
describe the differences between systems.
