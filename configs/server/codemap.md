# configs/server/

## Responsibility

Holds `nginx.conf`, a reverse-proxy template that terminates TLS and applies
per-route IP allowlists for the gateway and signers. The gateway's CORS
setting is not a network access control.

## Design

### Placeholders (substituted before deploy)

| Placeholder | Meaning |
|---|---|
| `{{SERVER_NAME}}` | Public domain, e.g. `witness1.example.org` (used for `server_name` and Let's Encrypt paths) |
| `{{ADMIN_IP}}` | Operator/admin source IP |
| `{{INTERNAL_CIDR}}` | Internal network CIDR (e.g. `10.0.0.0/8`) |
| `{{CLIENT_IP}}` | Trusted client IP |
| `{{PEER_GATEWAY_1}}` / `{{PEER_GATEWAY_2}}` | Trusted gateway IPs for signer access |

### Upstreams

- `gateway_backend` → `127.0.0.1:8080`
- `witness_a1` → `127.0.0.1:3001`, `witness_b3` → `127.0.0.1:3002`, `witness_c2` → `127.0.0.1:3003`

TLS: port 80 redirects to HTTPS; port 443 uses TLS 1.2/1.3 with a restrained ECDHE cipher set.

## Flow — route inventory and allowlists

### Gateway endpoints

| Route | Match | Access | Notes |
|---|---|---|---|
| `/health` | exact | **public** | |
| `/checkpoint`, `/v1/log/checkpoint[/{size}]` | exact/regex | **public GET** | C2SP checkpoints |
| `/tile/{level}/{index}[.p/{width}]` | regex | **public GET** | C2SP hash tiles only |
| `/metrics` | exact | `{{ADMIN_IP}}` only | |
| `/admin` | prefix | `{{ADMIN_IP}}`, `{{INTERNAL_CIDR}}` | admin panel |
| `/v1/config` | exact | **public** | client discovery of witnesses/threshold |
| `/v1/verify` | exact | **public** | read-only verification |
| `/v1/bundle/{hash}`, `/v1/log/*`, `/v1/network`, `/v1/key-history` | regex | **public** | configured verification reads |
| `/ws/events` | exact | `{{ADMIN_IP}}`, `{{CLIENT_IP}}` | WebSocket; sets `Upgrade`/`Connection` headers, `proxy_read_timeout 86400` |
| `/v1/` (catch-all) | prefix | `{{ADMIN_IP}}`, `{{CLIENT_IP}}` | unknown v1 routes default to trusted clients |
| `/` (catch-all) | prefix | `{{ADMIN_IP}}` only | everything else |

### Witness endpoints (three witness upstreams, same pattern each)

| Route | Access | Notes |
|---|---|---|
| `/witness-{a1,b3,c2}/health` | **public** | signer clock health |
| `/witness-{a1,b3,c2}/v1/info` | **public** | public key discovery |
| `/witness-{a1,b3,c2}/v1/sign` | `127.0.0.1`, `{{PEER_GATEWAY_1}}`, `{{PEER_GATEWAY_2}}` only | threshold-signing call — **gateway peers only** |
| `/witness-{a1,b3,c2}/add-checkpoint` | same trusted gateways, POST only | C2SP log signature auth (no bearer) |
| `/witness-{a1,b3,c2}/{origin-sha256}/checkpoint` | **public GET** | lowercase 64-hex origin hash |

Gateway routes forward `Host`, `X-Real-IP`, and a replacement `X-Forwarded-For`
value based on nginx's resolved peer; they do not append an untrusted client
XFF chain. The gateway separately requires nginx's CIDR in
`WITNESS_TRUSTED_PROXIES`/`--trusted-proxy` before using the header.

### Security posture

- Every `location` that is not explicitly public ends in `deny all;` — default-deny per route.
- Signer receipt signing and checkpoint submission are restricted to localhost
  and configured gateway IPs. Receipt signing checks bearer tokens;
  checkpoint submission checks the log signature.
- Public verification reads are distinct from attestation submission and
  polling, which fall under the trusted-client `/v1/` rule in this template.

## Integration

- Reverse-proxies `crates/witness-gateway` (the `gateway_backend` upstream) and `crates/witness-node` (three witness upstreams).
- Route paths must match handlers in `crates/witness-gateway/src/server/routes.rs`; the nginx allowlist model is the compensating control for the `CorsLayer::permissive()` default in that server.
- Consumed as a deployment template by operators (substitute placeholders, point Let's Encrypt paths at the real domain); it is the bare-metal/VM counterpart to the Docker networking in `docker-compose.yaml`.
