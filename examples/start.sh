#!/bin/bash

# Start the Witness network
# Runs 3 witness nodes and 1 gateway

set -e

# The gateway requires an explicit immutable-job signing window.
export WITNESS_JOB_SIGNING_WINDOW_SECS="${WITNESS_JOB_SIGNING_WINDOW_SECS:-300}"

wait_for_health() {
    local name="$1"
    local url="$2"
    local pid="$3"
    local log_file="$4"
    local max_attempts=30

    echo "Waiting for $name to become ready..."
    for ((attempt = 1; attempt <= max_attempts; attempt++)); do
        if curl --fail --silent "$url" > /dev/null 2>&1; then
            echo "  $name is ready."
            return 0
        fi

        if ! kill -0 "$pid" 2>/dev/null; then
            echo "❌ $name exited before becoming ready. Log output:"
            if [ -f "$log_file" ]; then
                cat "$log_file"
            else
                echo "  Log file not found: $log_file"
            fi
            return 1
        fi
        sleep 1
    done

    echo "❌ Timed out waiting for $name at $url. Log output:"
    if [ -f "$log_file" ]; then
        cat "$log_file"
    else
        echo "  Log file not found: $log_file"
    fi
    return 1
}

echo "Starting Witness network..."
echo

# Check if configs exist
if [ ! -f "examples/network.json" ]; then
    echo "Configuration files not found. Run './examples/setup.sh' first."
    exit 1
fi

# Build if needed
echo "Building binaries..."
cargo build --release

echo
echo "Starting witness nodes..."

# Get absolute path to project root
PROJECT_ROOT="$(pwd)"

# Start witness nodes in background
for i in 1 2 3; do
    echo "Starting witness-$i on port $((3000 + i))..."
    "$PROJECT_ROOT/target/release/witness-node" \
        --config "$PROJECT_ROOT/examples/witness$i.json" \
        > "examples/witness$i.log" 2>&1 &

    WITNESS_PID=$!
    echo $WITNESS_PID > "examples/witness$i.pid"
    echo "  PID: $WITNESS_PID"
done

# Wait for witnesses to start
echo
for i in 1 2 3; do
    wait_for_health \
        "witness-$i" \
        "http://127.0.0.1:$((3000 + i))/health" \
        "$(cat "examples/witness$i.pid")" \
        "examples/witness$i.log"
done

# Start gateway
echo
echo "Starting gateway on port 8080..."

# Create database file if it doesn't exist
touch "$PROJECT_ROOT/examples/gateway.db"

# Close batches quickly in the demo unless the caller overrides the period.
WITNESS_BATCH_PERIOD_SECS="${WITNESS_BATCH_PERIOD_SECS:-10}" \
"$PROJECT_ROOT/target/release/witness-gateway" \
    --config "$PROJECT_ROOT/examples/network.json" \
    --log-key "$PROJECT_ROOT/examples/witness-log-private/log.key" \
    --port 8080 \
    --database "$PROJECT_ROOT/examples/gateway.db" \
    > "examples/gateway.log" 2>&1 &

GATEWAY_PID=$!
echo $GATEWAY_PID > "examples/gateway.pid"
echo "  PID: $GATEWAY_PID"

# Wait for gateway to start
wait_for_health \
    "gateway" \
    "http://127.0.0.1:8080/health" \
    "$GATEWAY_PID" \
    "examples/gateway.log"

echo
echo "✓ Witness network is running!"
echo
echo "Gateway:  http://localhost:8080"
echo "Witness 1: http://localhost:3001"
echo "Witness 2: http://localhost:3002"
echo "Witness 3: http://localhost:3003"
echo
echo "Logs:"
echo "  examples/witness1.log"
echo "  examples/witness2.log"
echo "  examples/witness3.log"
echo "  examples/gateway.log"
echo
echo "Try it out:"
echo "  cargo run -p witness-cli -- attest --file README.md"
echo
echo "Stop with: ./examples/stop.sh"
