#!/bin/bash

# Setup script for triple-gateway example
# Creates 3 independent networks with 3 witnesses each

set -e
umask 077

write_config() {
    local dest=$1 tmp
    tmp=$(mktemp "${dest}.XXXXXX")
    cat > "$tmp"
    mv -f "$tmp" "$dest"
}

echo "╔═══════════════════════════════════════════════╗"
echo "║  Triple-Gateway Setup (3 Networks)              ║"
echo "╚═══════════════════════════════════════════════╝"
echo

# Create directories
mkdir -p examples/gateway1
mkdir -p examples/gateway2
mkdir -p examples/gateway3

# Build binaries first
echo "Building binaries..."
cargo build --release -p witness-node -p witness-gateway

echo
echo "Generating keys for 3 networks × 3 witnesses each..."
echo

# Generate keys for Gateway 1
echo "=== Gateway 1 ==="
for i in 1 2 3; do
    echo "  Witness $i"

    OUTPUT=$(cargo run --release -p witness-node -- --generate-key 2>&1)
    PUBKEY=$(echo "$OUTPUT" | grep "Public key:" | awk '{print $3}')
    PRIVKEY=$(echo "$OUTPUT" | grep "Private key:" | awk '{print $3}')
    AUTH_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')

    # Store keys
    eval "G1_W${i}_PUBKEY=$PUBKEY"
    eval "G1_W${i}_PRIVKEY=$PRIVKEY"
    eval "G1_W${i}_AUTH_TOKEN=$AUTH_TOKEN"
    PORT=$((4000 + i))
    eval "G1_W${i}_PORT=$PORT"

    # Create witness config
    install -d -m 0700 "examples/gateway1/witness$i-private"
    write_config "examples/gateway1/witness$i.json" <<EOF
{
  "id": "gateway1-witness-$i",
  "private_key": "$PRIVKEY",
  "port": $PORT,
  "host": "127.0.0.1",
  "network_id": "gateway1-network",
  "key_epoch": 1,
  "checkpoint_state_path": "witness$i-private/checkpoint.json",
  "max_clock_skew": 300,
  "signing_auth_token": "$AUTH_TOKEN"
}
EOF
done
echo

# Generate keys for Gateway 2
echo "=== Gateway 2 ==="
for i in 1 2 3; do
    echo "  Witness $i"

    OUTPUT=$(cargo run --release -p witness-node -- --generate-key 2>&1)
    PUBKEY=$(echo "$OUTPUT" | grep "Public key:" | awk '{print $3}')
    PRIVKEY=$(echo "$OUTPUT" | grep "Private key:" | awk '{print $3}')
    AUTH_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')

    # Store keys
    eval "G2_W${i}_PUBKEY=$PUBKEY"
    eval "G2_W${i}_PRIVKEY=$PRIVKEY"
    eval "G2_W${i}_AUTH_TOKEN=$AUTH_TOKEN"
    PORT=$((4003 + i))
    eval "G2_W${i}_PORT=$PORT"

    # Create witness config
    install -d -m 0700 "examples/gateway2/witness$i-private"
    write_config "examples/gateway2/witness$i.json" <<EOF
{
  "id": "gateway2-witness-$i",
  "private_key": "$PRIVKEY",
  "port": $PORT,
  "host": "127.0.0.1",
  "network_id": "gateway2-network",
  "key_epoch": 1,
  "checkpoint_state_path": "witness$i-private/checkpoint.json",
  "max_clock_skew": 300,
  "signing_auth_token": "$AUTH_TOKEN"
}
EOF
done
echo

# Generate keys for Gateway 3
echo "=== Gateway 3 ==="
for i in 1 2 3; do
    echo "  Witness $i"

    OUTPUT=$(cargo run --release -p witness-node -- --generate-key 2>&1)
    PUBKEY=$(echo "$OUTPUT" | grep "Public key:" | awk '{print $3}')
    PRIVKEY=$(echo "$OUTPUT" | grep "Private key:" | awk '{print $3}')
    AUTH_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')

    # Store keys
    eval "G3_W${i}_PUBKEY=$PUBKEY"
    eval "G3_W${i}_PRIVKEY=$PRIVKEY"
    eval "G3_W${i}_AUTH_TOKEN=$AUTH_TOKEN"
    PORT=$((4006 + i))
    eval "G3_W${i}_PORT=$PORT"

    # Create witness config
    install -d -m 0700 "examples/gateway3/witness$i-private"
    write_config "examples/gateway3/witness$i.json" <<EOF
{
  "id": "gateway3-witness-$i",
  "private_key": "$PRIVKEY",
  "port": $PORT,
  "host": "127.0.0.1",
  "network_id": "gateway3-network",
  "key_epoch": 1,
  "checkpoint_state_path": "witness$i-private/checkpoint.json",
  "max_clock_skew": 300,
  "signing_auth_token": "$AUTH_TOKEN"
}
EOF
done
echo

echo "Creating network configurations..."

# Gateway 1 network config
write_config "examples/gateway1/network.json" <<EOF
{
  "id": "gateway1-network",
  "key_epoch": 1,
  "time_policy": {"max_skew_secs": 300},
  "threshold": 2,
  "witnesses": [
    {
      "id": "gateway1-witness-1",
      "pubkey": "$G1_W1_PUBKEY",
      "endpoint": "http://127.0.0.1:$G1_W1_PORT",
      "auth_token": "$G1_W1_AUTH_TOKEN"
    },
    {
      "id": "gateway1-witness-2",
      "pubkey": "$G1_W2_PUBKEY",
      "endpoint": "http://127.0.0.1:$G1_W2_PORT",
      "auth_token": "$G1_W2_AUTH_TOKEN"
    },
    {
      "id": "gateway1-witness-3",
      "pubkey": "$G1_W3_PUBKEY",
      "endpoint": "http://127.0.0.1:$G1_W3_PORT",
      "auth_token": "$G1_W3_AUTH_TOKEN"
    }
  ]
}
EOF

# Gateway 2 network config
write_config "examples/gateway2/network.json" <<EOF
{
  "id": "gateway2-network",
  "key_epoch": 1,
  "time_policy": {"max_skew_secs": 300},
  "threshold": 2,
  "witnesses": [
    {
      "id": "gateway2-witness-1",
      "pubkey": "$G2_W1_PUBKEY",
      "endpoint": "http://127.0.0.1:$G2_W1_PORT",
      "auth_token": "$G2_W1_AUTH_TOKEN"
    },
    {
      "id": "gateway2-witness-2",
      "pubkey": "$G2_W2_PUBKEY",
      "endpoint": "http://127.0.0.1:$G2_W2_PORT",
      "auth_token": "$G2_W2_AUTH_TOKEN"
    },
    {
      "id": "gateway2-witness-3",
      "pubkey": "$G2_W3_PUBKEY",
      "endpoint": "http://127.0.0.1:$G2_W3_PORT",
      "auth_token": "$G2_W3_AUTH_TOKEN"
    }
  ]
}
EOF

# Gateway 3 network config
write_config "examples/gateway3/network.json" <<EOF
{
  "id": "gateway3-network",
  "key_epoch": 1,
  "time_policy": {"max_skew_secs": 300},
  "threshold": 2,
  "witnesses": [
    {
      "id": "gateway3-witness-1",
      "pubkey": "$G3_W1_PUBKEY",
      "endpoint": "http://127.0.0.1:$G3_W1_PORT",
      "auth_token": "$G3_W1_AUTH_TOKEN"
    },
    {
      "id": "gateway3-witness-2",
      "pubkey": "$G3_W2_PUBKEY",
      "endpoint": "http://127.0.0.1:$G3_W2_PORT",
      "auth_token": "$G3_W2_AUTH_TOKEN"
    },
    {
      "id": "gateway3-witness-3",
      "pubkey": "$G3_W3_PUBKEY",
      "endpoint": "http://127.0.0.1:$G3_W3_PORT",
      "auth_token": "$G3_W3_AUTH_TOKEN"
    }
  ]
}
EOF

echo "✓ Dual-gateway setup complete!"
echo
echo "Configuration created:"
echo "  - 3 independent networks"
echo "  - 3 witnesses per network (9 total)"
echo "  - Threshold: 2 of 3 witnesses per network"
echo
echo "Ports:"
echo "  Gateway 1: Port 5001, Witnesses 4001-4003"
echo "  Gateway 2: Port 5002, Witnesses 4004-4006"
echo "  Gateway 3: Port 5003, Witnesses 4007-4009"
echo
echo "Files created:"
echo "  examples/gateway1/network.json"
echo "  examples/gateway1/witness1.json"
echo "  examples/gateway1/witness2.json"
echo "  examples/gateway1/witness3.json"
echo "  examples/gateway2/network.json"
echo "  examples/gateway2/witness1.json"
echo "  examples/gateway2/witness2.json"
echo "  examples/gateway2/witness3.json"
echo "  examples/gateway3/network.json"
echo "  examples/gateway3/witness1.json"
echo "  examples/gateway3/witness2.json"
echo "  examples/gateway3/witness3.json"
echo
echo "Next: Run './examples/start-triple.sh' to start all three networks"
