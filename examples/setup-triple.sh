#!/bin/bash
set -euo pipefail
cargo build --release -p witness-node -p witness-gateway
for n in 1 2 3; do
    bash examples/setup-network.sh "examples/gateway$n" "gateway$n-network" "$((4000 + (n - 1) * 3))"
done
echo "Run ./examples/start-triple.sh"
