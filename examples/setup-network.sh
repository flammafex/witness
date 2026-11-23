#!/bin/bash
# Shared local-only bootstrap; never replace an existing network or database.
set -euo pipefail
umask 077
dir=$1 network=$2 base_port=$3
for artifact in network.json gateway.db gateway.db-wal gateway.db-shm \
    witness-log-private witness1.json witness2.json witness3.json \
    witness1-private witness2-private witness3-private; do
    if [[ -e "$dir/$artifact" || -L "$dir/$artifact" ]]; then
        echo "Existing state at $dir/$artifact; stop and archive/reset it explicitly before setup (no v0.10 compatibility)." >&2
        exit 1
    fi
done
mkdir -p "$dir"
install -d -m 0700 "$dir/witness-log-private"
keypair=$(target/release/witness-node --generate-key)
log_public=$(awk '/^Public key:/ {print $3}' <<< "$keypair")
log_seed=$(awk '/^Private key:/ {print $3}' <<< "$keypair")
[[ $log_public =~ ^[0-9a-f]{64}$ && $log_seed =~ ^[0-9a-f]{64}$ ]]
printf '%s\n' "$log_seed" > "$dir/witness-log-private/log.key"
unset log_seed keypair
origin="localhost/witness/$network"
entries=
for i in 1 2 3; do
    keypair=$(target/release/witness-node --generate-key)
    public=$(awk '/^Public key:/ {print $3}' <<< "$keypair")
    seed=$(awk '/^Private key:/ {print $3}' <<< "$keypair")
    [[ $public =~ ^[0-9a-f]{64}$ && $seed =~ ^[0-9a-f]{64}$ ]]
    token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    id="localhost/witness/$network/signer-$i"
    install -d -m 0700 "$dir/witness$i-private"
    cat > "$dir/witness$i.json" <<EOF
{
  "id": "$id",
  "private_key": "$seed",
  "port": $((base_port + i)),
  "host": "127.0.0.1",
  "network_id": "$network",
  "key_epoch": 1,
  "log_origin": "$origin",
  "log_public_key": "$log_public",
  "checkpoint_state_path": "witness$i-private/checkpoint.json",
  "max_clock_skew": 300,
  "signing_auth_token": "$token"
}
EOF
    [[ $i == 1 ]] || entries+=,
    entries+="{\"id\":\"$id\",\"pubkey\":\"$public\",\"endpoint\":\"http://127.0.0.1:$((base_port + i))\",\"auth_token\":\"$token\"}"
done
cat > "$dir/network.json" <<EOF
{
  "id": "$network",
  "key_epoch": 1,
  "log": {"origin": "$origin", "public_key": "$log_public"},
  "time_policy": {"max_skew_secs": 300},
  "threshold": 2,
  "witnesses": [$entries]
}
EOF
echo "Created $network in $dir (private local demo keys; do not deploy)."
