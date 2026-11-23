#!/bin/bash

# Demo script showing Witness capabilities

set -euo pipefail

GATEWAY=${WITNESS_GATEWAY:-http://localhost:8080}

witness() {
    cargo run --quiet --release -p witness-cli -- --gateway "$GATEWAY" "$@"
}

echo "╔════════════════════════════════════════════╗"
echo "║   Witness Timestamping Demo               ║"
echo "╚════════════════════════════════════════════╝"
echo

# Check if network is running
if ! curl -fsS --max-time 5 "$GATEWAY/health" > /dev/null 2>&1; then
    echo "❌ Gateway is not running. Start with ./examples/start.sh"
    exit 1
fi

echo "✓ Network is running"
echo

# Create a test file
ARTIFACTS=$(mktemp -d "${TMPDIR:-/tmp}/witness-demo.XXXXXX")
TEST_FILE="$ARTIFACTS/test-file.txt"
NETWORK_CONFIG="$ARTIFACTS/network-verification.json"
JOB="$ARTIFACTS/job.json"
RECEIPT="$ARTIFACTS/attestation-signed.json"

echo "1. Creating test file..."
echo "Hello, Witness! Demo run ${ARTIFACTS##*/}" > "$TEST_FILE"
echo "   File: $TEST_FILE"
echo

# Pin public keys from local setup rather than trusting the gateway's response.
echo "2. Saving the demo's public verification config..."
jq '{id, key_epoch, log, threshold, signature_scheme: (.signature_scheme // "ed25519"),
     time_policy, witnesses: [.witnesses[] | {id, pubkey}]}' \
    examples/network.json > "$NETWORK_CONFIG"
echo "   Config: $NETWORK_CONFIG"
echo

# Timestamp the file and wait for the job to be confirmed.
echo "3. Timestamping file and waiting for confirmation..."
if command -v sha256sum > /dev/null 2>&1; then
    HASH=$(sha256sum < "$TEST_FILE" | awk '{print $1}')
else
    HASH=$(shasum -a 256 < "$TEST_FILE" | awk '{print $1}')
fi
witness attest --hash "$HASH"
deadline=$((SECONDS + 30))
while :; do
    witness status "$HASH" --output json > "$JOB"
    status=$(jq -r '.status' "$JOB")
    if [[ $status == confirmed ]]; then
        echo "✓ Confirmed"
        break
    fi
    if [[ $status == failed ]] || (( SECONDS >= deadline )); then
        echo "❌ Attestation did not confirm (status: $status). See $JOB" >&2
        exit 1
    fi
    sleep 1
done
echo

# Save the signed attestation and verify it
echo "4. Saving and verifying attestation..."
jq -e '.signed_attestation' "$JOB" > "$RECEIPT"
witness verify "$RECEIPT" --network-config "$NETWORK_CONFIG" --hash "$HASH"
echo

# Receipt confirmation can precede batch closure and the next signed tree head.
echo "5. Waiting for signed log inclusion..."
deadline=$((SECONDS + 90))
proof_log="$ARTIFACTS/log-inclusion.txt"
until witness verify-proof --hash "$HASH" --network-config "$NETWORK_CONFIG" \
    --require-log-inclusion > "$proof_log" 2>&1; do
    if (( SECONDS >= deadline )); then
        echo "❌ Signed log inclusion did not verify:" >&2
        cat "$proof_log" >&2
        exit 1
    fi
    sleep 2
done
cat "$proof_log"
echo

echo "╔════════════════════════════════════════════╗"
echo "║   Demo Complete!                           ║"
echo "╚════════════════════════════════════════════╝"
echo
echo "Signed receipt: $RECEIPT"
echo "Verification artifacts: $ARTIFACTS"
echo
echo "Try modifying the file and timestamping again:"
printf "  echo 'Modified!' >> %q\n" "$TEST_FILE"
printf '  cargo run --release -p witness-cli -- --gateway %q attest --file %q\n' "$GATEWAY" "$TEST_FILE"
