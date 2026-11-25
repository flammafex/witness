# Operational risks

- **Keys and tokens:** protect signer private keys, gateway configuration,
  and operational tokens. After compromise follow the key-change procedure
  and distribute a new pin outside the gateway.
- **Shared failure:** separate signer hosts, administration, credentials,
  and time sources. Clock checks cannot detect a consistently wrong
  shared source.
- **Lost state:** protect signer checkpoint files and do not roll them back
  to old snapshots. Use local persistent SQLite storage for the gateway and
  monitor checkpoints from a separate host.
- **Public routes:** use TLS, trust only authoritative proxy CIDRs for
  forwarded IPs, and restrict signing and operational routes. Require
  authentication for WebSocket subscribers and keep subscriber tokens
  private.
- **Outbound requests:** the gateway only contacts the signer, witness, TSA
  and CRL URLs in its configuration. Review those URLs, because the gateway
  trusts them and sends signer bearer tokens to them.
- **Availability and abuse:** apply gateway limits and edge controls. The
  gateway cannot confirm jobs or publish checkpoints below threshold. It can
  omit receipts even when healthy; clients needing logging must verify it.

See [Operator documentation](../operators/index.md) and
[Key management](../operators/key-management.md).
