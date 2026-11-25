# ==============================================================================
# Stage 1: Builder
# ==============================================================================
FROM rust:1.91 as builder

WORKDIR /app

# Install build dependencies
# Build dependencies for the workspace
RUN apt-get update && apt-get install -y \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Copy the entire workspace
COPY . .

# Disable LTO for Docker builds to reduce memory usage and build time
ENV CARGO_PROFILE_RELEASE_LTO=off
ENV CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16

# Build all binaries in release mode
RUN cargo build --release

# ==============================================================================
# Stage 2: Witness Node Runtime
# ==============================================================================
FROM debian:bookworm-slim as witness-node

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user
RUN groupadd -r witness && useradd -r -g witness witness

# Create directory for config/keys
RUN mkdir -p /data && chown -R witness:witness /data

# Copy binary from builder
COPY --from=builder /app/target/release/witness-node /usr/local/bin/witness-node

# Set environment defaults
ENV RUST_LOG=info

# Switch to non-root user
USER witness
VOLUME ["/data"]
EXPOSE 3000

# Expects a config file to be mounted or generated at /data/node-config.json
CMD ["witness-node", "--config", "/data/node-config.json"]

# ==============================================================================
# Stage 3: Witness Gateway Runtime
# ==============================================================================
FROM debian:bookworm-slim as witness-gateway

WORKDIR /app

# Install runtime dependencies (sqlite3 lib might be needed if dynamically linked)
RUN apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    sqlite3 \
    gosu \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r witness && useradd -r -g witness witness

# Create directory for database and config
RUN mkdir -p /data && chown -R witness:witness /data

# Copy binaries from builder
COPY --from=builder /app/target/release/witness-gateway /usr/local/bin/witness-gateway
COPY --from=builder /app/target/release/witness /usr/local/bin/witness
COPY --from=builder /app/target/release/witness-auditor /usr/local/bin/witness-auditor

# Copy entrypoint script
COPY docker-entrypoint-gateway.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint-gateway.sh

# Set environment defaults
ENV RUST_LOG=info

VOLUME ["/data"]
EXPOSE 8080

# Use entrypoint to fix permissions before running as witness user
ENTRYPOINT ["/usr/local/bin/docker-entrypoint-gateway.sh"]

# Default command points to data volume
CMD ["witness-gateway", "--config", "/data/network.json", "--database", "/data/gateway.db"]

# ==============================================================================
# Stage 4: Evidence Custodian Runtime
# ==============================================================================
FROM debian:bookworm-slim as witness-custodian

WORKDIR /app

RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r witness && useradd -r -g witness witness

# The custodian database lives on /data. Trust roots and the pinned network
# config are expected read-only under /config.
RUN mkdir -p /data && chown -R witness:witness /data

COPY --from=builder /app/target/release/witness-custodian /usr/local/bin/witness-custodian

ENV RUST_LOG=info
ENV WITNESS_CUSTODIAN_DATABASE=/data/custodian.db

USER witness
VOLUME ["/data"]

# Renews due records every WITNESS_CUSTODIAN_INTERVAL_SECS until stopped.
ENTRYPOINT ["witness-custodian"]
CMD ["watch"]
