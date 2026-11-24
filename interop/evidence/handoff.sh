#!/usr/bin/env bash
# End-to-end evidence handoff: operator A issues, disappears, operator B takes
# custody and renews with a different TSA, and an offline third party C
# validates with unmodified EU DSS after A's TSA certificate expires.
#
# Run from anywhere: interop/evidence/handoff.sh
# Requirements: cargo, docker (for interop/dss), python3, jq, curl.
# Environment: CARGO_TOOLCHAIN (default +1.99.1), TSA1_VALIDITY_SECS (default
# 150), KEEP=1 to keep the work directory.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
toolchain=${CARGO_TOOLCHAIN-+1.99.1}
tsa1_validity=${TSA1_VALIDITY_SECS:-150}
der=(python3 "$root/interop/evidence/der.py")
dss=("$root/interop/dss/run.sh" -o verify)
bin="$root/target/debug"

step() { printf '\n==> %s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
now() { date +%s; }

negatives=0
expect_failure() {
    local label=$1
    shift
    negatives=$((negatives + 1))
    local log="$work/negative-$negatives.log"
    if "$@" > "$log" 2>&1; then
        cat "$log" >&2
        fail "$label unexpectedly succeeded"
    fi
    # Show DSS's verdict when the command was the DSS verifier.
    local verdict
    verdict=$(grep -h '^{' "$log" | jq -r '"\(.indication)/\(.subIndication)"' 2>/dev/null || true)
    pass "$label is rejected${verdict:+ (DSS: $verdict)}"
}

free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

signer_base() {
    python3 - <<'PY'
import random, socket
for _ in range(200):
    base = random.randint(20000, 60000)
    try:
        sockets = []
        for offset in (1, 2, 3):
            s = socket.socket(); s.bind(("127.0.0.1", base + offset)); sockets.append(s)
        print(base)
        break
    except OSError:
        pass
    finally:
        for s in sockets:
            s.close()
PY
}

wait_for() {
    local label=$1 url=$2
    for _ in $(seq 1 60); do
        curl -fsS -o /dev/null "$url" 2>/dev/null && return 0
        sleep 0.5
    done
    fail "$label did not become ready at $url"
}

pids=()
start() {
    local log=$1
    shift
    "$@" > "$log" 2>&1 &
    pids+=("$!")
}

stop_all() {
    # ${pids[@]+...} keeps `set -u` happy with an empty array on bash 3.2.
    for pid in ${pids[@]+"${pids[@]}"}; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in ${pids[@]+"${pids[@]}"}; do
        wait "$pid" 2>/dev/null || true
    done
    pids=()
}

work=$(mktemp -d "${TMPDIR:-/tmp}/witness-handoff.XXXXXX")
chmod 700 "$work"
cleanup() {
    stop_all
    if [[ ${KEEP:-} == 1 ]]; then
        echo "Work directory kept: $work"
    else
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT

step "Building binaries and the DSS verifier"
cargo $toolchain build --manifest-path "$root/Cargo.toml" \
    -p witness-gateway -p witness-node -p witness-cli -p witness-custodian
cargo $toolchain build --manifest-path "$root/Cargo.toml" \
    -p witness-evidence --features test-tsa --bin witness-test-tsa
if [[ -d $root/interop/dss/.m2/repository ]]; then
    "$root/interop/dss/run.sh" -o build
else
    "$root/interop/dss/run.sh" build
fi

step "Starting two test time-stamp authorities"
tsa1_port=$(free_port)
tsa2_port=$(free_port)
tsa1_not_after=$(( $(now) + tsa1_validity ))
start "$work/tsa1.log" "$bin/witness-test-tsa" --listen "127.0.0.1:$tsa1_port" \
    --state-dir "$work/tsa1" --tsa-validity-secs "$tsa1_validity"
start "$work/tsa2.log" "$bin/witness-test-tsa" --listen "127.0.0.1:$tsa2_port" \
    --state-dir "$work/tsa2"
wait_for "TSA1" "http://127.0.0.1:$tsa1_port/root.pem"
wait_for "TSA2" "http://127.0.0.1:$tsa2_port/root.pem"
mkdir -p "$work/trust"
cp "$work/tsa1/root.pem" "$work/trust/tsa1.pem"
cp "$work/tsa2/root.pem" "$work/trust/tsa2.pem"

step "Operator A: starting a three-signer network with evidence issuance"
mkdir -p "$work/a/target"
ln -s "$bin" "$work/a/target/release"
base=$(signer_base)
gateway_port=$(free_port)
gateway="http://127.0.0.1:$gateway_port"
(cd "$work/a" && bash "$root/examples/setup-network.sh" net handoff-network "$base")
jq '{id, key_epoch, log, threshold, signature_scheme: (.signature_scheme // "ed25519"),
     time_policy, witnesses: [.witnesses[] | {id, pubkey}]}' \
    "$work/a/net/network.json" > "$work/pin.json"
for i in 1 2 3; do
    start "$work/signer$i.log" "$bin/witness-node" --config "$work/a/net/witness$i.json"
done
for i in 1 2 3; do
    wait_for "signer $i" "http://127.0.0.1:$((base + i))/health"
done
(
    cd "$work/a"
    export WITNESS_JOB_SIGNING_WINDOW_SECS=300 WITNESS_BATCH_PERIOD_SECS=2 \
        WITNESS_EVIDENCE_PERIOD_SECS=8 \
        WITNESS_TSA_URL="http://127.0.0.1:$tsa1_port/" \
        WITNESS_TSA_TRUST_ANCHORS="$work/trust/tsa1.pem" \
        WITNESS_TSA_CRL_URLS="http://127.0.0.1:$tsa1_port/crl"
    exec "$bin/witness-gateway" --config net/network.json \
        --log-key net/witness-log-private/log.key --port "$gateway_port" \
        --database net/gateway.db
) > "$work/gateway.log" 2>&1 &
pids+=("$!")
wait_for "gateway" "$gateway/health"

step "Operator A: timestamping two documents"
witness=("$bin/witness" --gateway "$gateway")
hashes=()
for name in doc1 doc2; do
    head -c 256 /dev/urandom > "$work/$name.bin"
    hash=$(shasum -a 256 "$work/$name.bin" | awk '{print $1}')
    hashes+=("$hash")
    "${witness[@]}" attest --hash "$hash" > /dev/null
done
for hash in "${hashes[@]}"; do
    for _ in $(seq 1 60); do
        [[ $("${witness[@]}" status "$hash" --output json | jq -r .status) == confirmed ]] && break
        sleep 0.5
    done
    for _ in $(seq 1 120); do
        curl -fsS -o /dev/null "$gateway/v1/evidence/$hash" 2>/dev/null && break
        sleep 0.5
    done
done
for index in 0 1; do
    name=doc$((index + 1))
    "${witness[@]}" evidence export --hash "${hashes[$index]}" --out "$work/from-a/$name"
done
pass "A exported both packages"
[[ $("${der[@]}" tokens "$work/from-a/doc1/document.ers") == \
   $("${der[@]}" tokens "$work/from-a/doc2/document.ers") ]] ||
    fail "the two documents were not timestamped by one token"
[[ $("${der[@]}" tokens "$work/from-a/doc1/document.ers") == \
   $("${der[@]}" tokens "$work/from-a/doc1/receipt.ers") ]] ||
    fail "the document and receipt records do not share a token"
pass "one TSA1 token covers both documents and their receipts"

step "Operator A disappears (gateway, signers, and TSA1 stop)"
stop_all
start "$work/tsa2.log" "$bin/witness-test-tsa" --listen "127.0.0.1:$tsa2_port" \
    --state-dir "$work/tsa2"
wait_for "TSA2" "http://127.0.0.1:$tsa2_port/root.pem"
if curl -fsS -o /dev/null "$gateway/health" 2>/dev/null; then
    fail "gateway is still reachable"
fi
pass "A is offline"

step "Operator B: importing with its own trust settings"
custodian=("$bin/witness-custodian" --database "$work/b/custodian.db")
mkdir -p "$work/b"
for name in doc1 doc2; do
    "${custodian[@]}" import --package "$work/from-a/$name/package.json" \
        --tsa-trust "$work/trust/tsa1.pem" --network-config "$work/pin.json"
done
"${custodian[@]}" status
[[ $(( $(now) )) -lt $tsa1_not_after ]] || fail "TSA1 expired before renewal; raise TSA1_VALIDITY_SECS"

step "Operator B: renewing through TSA2 before TSA1's certificate expires"
"${custodian[@]}" renew --tsa-url "http://127.0.0.1:$tsa2_port/" \
    --tsa-trust "$work/trust/tsa1.pem" "$work/trust/tsa2.pem" \
    --tsa-crl-url "http://127.0.0.1:$tsa2_port/crl"
for index in 0 1; do
    name=doc$((index + 1))
    "${custodian[@]}" export --hash "${hashes[$index]}" --out "$work/from-b/$name"
    [[ $("${der[@]}" tokens "$work/from-b/$name/document.ers" | wc -l | tr -d ' ') == 2 ]] ||
        fail "$name was not renewed"
done
pass "B renewed both records"

step "Waiting for TSA1's certificate to expire"
while [[ $(now) -le $((tsa1_not_after + 2)) ]]; do sleep 2; done
stop_all
pass "TSA1 certificate has expired; TSA2 is offline too"

step "Third party C: offline validation with unmodified EU DSS"
both=(--trust "$work/trust/tsa1.pem" --trust "$work/trust/tsa2.pem")
for name in doc1 doc2; do
    "${dss[@]}" --ers "$work/from-b/$name/document.ers" --file "$work/$name.bin" "${both[@]}" \
        > "$work/dss-$name-document.json"
    pass "DSS validates the renewed $name document record"
    "${dss[@]}" --ers "$work/from-b/$name/receipt.ers" --file "$work/from-b/$name/receipt.json" \
        "${both[@]}" > "$work/dss-$name-receipt.json"
    pass "DSS validates the renewed $name receipt record"
    "$bin/witness" verify "$work/from-b/$name/receipt.json" --network-config "$work/pin.json" \
        --key-history "$work/from-b/$name/key-history.json" --data "$work/$name.bin" > /dev/null
    pass "witness verify accepts the $name receipt offline"
done

step "Third party C: controls that must fail"
d1="$work/from-b/doc1"
head -c 256 /dev/urandom > "$work/unrelated.bin"
expect_failure "an unrelated file" \
    "${dss[@]}" --ers "$d1/document.ers" --file "$work/unrelated.bin" "${both[@]}"
expect_failure "the unrenewed record from A" \
    "${dss[@]}" --ers "$work/from-a/doc1/document.ers" --file "$work/doc1.bin" "${both[@]}"
expect_failure "the renewed record when TSA1 is untrusted" \
    "${dss[@]}" --ers "$d1/document.ers" --file "$work/doc1.bin" --trust "$work/trust/tsa2.pem"
expect_failure "the renewed record when TSA2 is untrusted" \
    "${dss[@]}" --ers "$d1/document.ers" --file "$work/doc1.bin" --trust "$work/trust/tsa1.pem"
"${der[@]}" flip-bytes "$d1/document.ers" "${hashes[0]}" "$work/altered-path.ers"
expect_failure "a record with an altered hash path" \
    "${dss[@]}" --ers "$work/altered-path.ers" --file "$work/doc1.bin" "${both[@]}"
"${der[@]}" flip-gentime "$d1/document.ers" "$work/altered-token.ers"
expect_failure "a record with altered signed token content" \
    "${dss[@]}" --ers "$work/altered-token.ers" --file "$work/doc1.bin" "${both[@]}"
expect_failure "a receipt check against the wrong file" \
    "$bin/witness" verify "$d1/receipt.json" --network-config "$work/pin.json" \
    --key-history "$d1/key-history.json" --data "$work/unrelated.bin"
expect_failure "a late import after TSA1 expired" \
    "$bin/witness-custodian" --database "$work/late.db" import \
    --package "$work/from-a/doc1/package.json" --tsa-trust "$work/trust/tsa1.pem" \
    --network-config "$work/pin.json"

printf '\nHandoff complete: A issued, B renewed with A offline, and C validated offline after TSA1 expired.\n'
