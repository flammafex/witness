# configs/

## Responsibility

Deployment and operational configuration for a production Witness deployment. This folder holds the only checked-in runtime config artifact — `server/nginx.conf`, a templated reverse-proxy config that fronts the gateway and witness nodes with per-route IP allowlists — and thematically is the home for the root-level container/Compose deployment assets (`Dockerfile`, `docker-compose.yaml`, `docker-compose.build.yaml`, `docker-entrypoint-gateway.sh`). Network-level access control is enforced *here* (nginx `allow`/`deny`), because the application layer itself is not the security boundary: see the `CorsLayer::permissive()` note below.

## Design

### `server/nginx.conf` — TLS-terminating reverse proxy with per-route IP allowlists

A single templated nginx server block (see `configs/server/codemap.md` for the full route/allowlist inventory). Placeholders `{{SERVER_NAME}}`, `{{ADMIN_IP}}`, `{{INTERNAL_CIDR}}`, `{{CLIENT_IP}}`, `{{PEER_GATEWAY_1}}`, `{{PEER_GATEWAY_2}}` are substituted at deploy time. Upstreams are all localhost: `gateway_backend` (`127.0.0.1:8080`) plus three named witnesses `witness_a1`/`witness_b3`/`witness_c2` (`127.0.0.1:3001/3002/3003`).

The allowlist model is *route-by-route* (not one blanket rule), split into tiers:
- **Public verification and health**: `/health`, `/v1/config`, `/v1/verify`, the bundle and log reads, `/v1/network`, `/v1/key-history`, and signer `/health` and `/v1/info`.
- **Admin-only**: `/metrics` (`{{ADMIN_IP}}`); `/admin` (`{{ADMIN_IP}}` + `{{INTERNAL_CIDR}}`); catch-all `/` (`{{ADMIN_IP}}`).
- **Trusted clients**: `POST /v1/attestations`, `/ws/events`, and the `/v1/` prefix catch-all (`{{ADMIN_IP}}` + `{{CLIENT_IP}}`).
- **Trusted gateways only**: each signer's `/v1/sign` and `POST /add-checkpoint` (`127.0.0.1` + the two `{{PEER_GATEWAY_*}}` IPs). Signer `/<origin-sha256>/checkpoint` and gateway `/checkpoint` and `/v1/log/checkpoint[/:size]` are public GET.

**CorsLayer::permissive() context:** the gateway's axum router applies `tower_http::cors::CorsLayer::permissive()` (`crates/witness-gateway/src/server/mod.rs` lines 264, 502, 531), so any origin can issue browser requests at the HTTP layer. This is called out in AGENTS.md as a flagged item ("confirm intent before tightening"). The nginx allowlists are the compensating network-level control that keeps permissive CORS from being a hole — tightening CORS *and* the nginx allowlists together is the defense-in-depth posture.

**Operational caveat:** protect the plaintext bearer tokens in `network.json`. Signer IP restrictions supplement the node's bearer-token checks.

### Root deployment files (covered here thematically)

- **C2SP bootstrap**: `docker-entrypoint-log.sh` (`log-setup`) creates a
  mode-0600 log seed in the mode-0700 `log-private` volume and exports only
  its public key to `log-public`. Only bootstrap and the gateway mount the
  private volume (gateway read-only). Nodes and config assembly see only the
  public volume. This first stage has no dependency on nodes or setup.
  Legacy configs are rejected, not replaced: stop and archive/reset old
  volumes explicitly, or use a fresh Compose project. No automatic deletion.
- **`Dockerfile`** — three-stage build:
  - *Builder*: `rust:1.91` (pins the toolchain), `apt` installs `pkg-config`, copies the whole workspace, then `cargo build --release`. Critically it sets `CARGO_PROFILE_RELEASE_LTO=off` and `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` to reduce build memory/time in containers — this **overrides** the root `[profile.release]` (`opt-level = 3`, `lto = true`, `codegen-units = 1`, see root `Cargo.toml`), so Docker artifacts are not the same as locally-built release binaries.
  - *`witness-node` runtime*: `debian:bookworm-slim`, non-root `witness` user, `/data` volume, `EXPOSE 3000`, default `CMD` `witness-node --config /data/node-config.json`.
  - *`witness-gateway` runtime*: additionally copies the `witness` CLI and `witness-auditor` binaries, installs `sqlite3` + `gosu`, uses `docker-entrypoint-gateway.sh` as `ENTRYPOINT`, `EXPOSE 8080`, default `CMD` `witness-gateway --config /data/network.json --database /data/gateway.db`.
  - *`witness-custodian` runtime*: `debian:bookworm-slim` with CA certificates only, runs as the non-root `witness` user, `/data` volume (`WITNESS_CUSTODIAN_DATABASE=/data/custodian.db`), `ENTRYPOINT ["witness-custodian"]`, default `CMD ["watch"]`.
- **`docker-compose.yaml`** — pulls prebuilt images from the Forgejo registry (`git.carpocratian.org/sibyl/witness-node:latest`, `witness-gateway:latest`). Each `witness-1..3` generates its own key in a private volume and writes only its public key and bearer token to a separate per-signer registration volume. The ephemeral `setup` service reads these registrations and assembles `network.json` (threshold 2, network `docker-net`) without mounting any signer seed. The `gateway` publishes `8080:8080`, mounts `gateway-config` read-only, and persists SQLite on `gateway-data`. The gateway and signers use the `witness-net` bridge; `setup` has no network access. An optional `custodian` service (`--profile custodian`, image `witness-custodian:latest`) runs `witness-custodian watch` with its database on `custodian-data`, reads trust roots and the pinned network config from `./custodian` (read-only, gitignored), and is configured through `WITNESS_CUSTODIAN_*` variables.
- **`docker-compose.build.yaml`** — Compose override to build locally instead of pulling: maps each service to the matching Dockerfile stage (`target: witness-node` / `target: witness-gateway` / `target: witness-custodian`). Used as `docker compose -f docker-compose.yaml -f docker-compose.build.yaml up --build`.
- **`docker-entrypoint-node.sh`** and **`docker-entrypoint-setup.sh`** — Compose bootstrap scripts. The node entrypoint prepares the volume directories as root, drops to `witness`, and writes mode-0600 credentials. The setup entrypoint writes mode-0600 `network.json` and rejects unexpected replacement of existing config.
- **`docker-entrypoint-gateway.sh`** — if started as root, prepares `/data` and drops privileges using `gosu witness`; it does not change config permissions. Operators mounting their own config must make it readable by the gateway runtime user without widening access to its bearer tokens.

## Flow

1. Operator deploys `configs/server/nginx.conf` with placeholders substituted (TLS certs from Let's Encrypt paths), or brings up the container stack via `docker compose` (`log-setup` → witnesses → ephemeral `setup` → gateway).
2. Client TLS terminates at nginx. Requests are matched to a route's `allow`/`deny` list; if the source IP passes, the request is reverse-proxied to `gateway_backend` (public API) or the named witness upstream.
3. Submission, polling, and `/ws/events` pass only for allowlisted clients. Receipt signing requires gateway IPs and a bearer token; checkpoint submission requires gateway IPs and a log signature, not bearer auth.
4. In the Docker path, the entrypoint fixes volume permissions, drops to the non-root `witness` user, and the gateway persists attestations to the SQLite volume.

## Integration

- `configs/server/nginx.conf` → reverse-proxies `crates/witness-gateway` (ports 8080 + API routes) and `crates/witness-node` (ports 3001–3003, sign/info routes). Route paths must stay in sync with `crates/witness-gateway/src/server/routes.rs` handlers.
- The nginx template replaces, rather than appends, `X-Forwarded-For` with the
  address nginx has resolved. The gateway must independently trust only nginx's
  upstream CIDR via `WITNESS_TRUSTED_PROXIES`/`--trusted-proxy`.
- The nginx routes must stay in sync with the [gateway API](../docs/api/http-api.md) and the [signer routes](../docs/architecture/witness-node.md).
- `Dockerfile` + `docker-compose*.yaml` → build/run the same `witness-node` and `witness-gateway` binaries. Unlike Compose's separate signer volumes, `examples/setup.sh` co-locates signer keys for the local demo.
- Workspace release profile (`Cargo.toml [profile.release]`) is referenced by `Dockerfile` builds (which deliberately override LTO/codegen-units).
