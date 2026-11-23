#!/bin/bash
set -euo pipefail
cargo build --release -p witness-node
bash examples/setup-network.sh examples example-network 3000
echo "Run ./examples/start.sh"
