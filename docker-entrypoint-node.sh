#!/bin/bash
set -euo pipefail

if (( EUID == 0 )); then
    install -d -o witness -g witness -m 0700 /data /registration
    exec setpriv --reuid=witness --regid=witness --init-groups /bin/bash "$0" "$@"
fi

id=${1:-}
if [[ ! $id =~ ^witness-[123]$ ]]; then
    echo "Expected a Compose signer ID (witness-1 through witness-3)." >&2
    exit 1
fi

umask 077
config=/data/node-config.json
tmp=
trap 'if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi' EXIT
hex_key='^[0-9a-f]{64}$'
log_public=$(cat /log-public/public.key)
[[ $log_public =~ $hex_key ]]
if [[ -e $config ]] && ! grep -q '"log_origin": "localhost/witness/docker-net"' "$config"; then
    echo "Legacy signer state: stop and explicitly reset/archive old deployment volumes; no v0.10 compatibility." >&2
    exit 1
fi

if [[ ! -e $config ]]; then
    keypair=$(witness-node --generate-key)
    private_key=$(awk '/^Private key:/ { print $3 }' <<< "$keypair")
    public_key=$(awk '/^Public key:/ { print $3 }' <<< "$keypair")
    token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    if [[ ! $private_key =~ $hex_key || ! $public_key =~ $hex_key || ! $token =~ $hex_key ]]; then
        echo "Could not generate signing credentials for $id." >&2
        exit 1
    fi

    tmp=$(mktemp /data/.node-config.XXXXXX)
    # The node ignores the public_key field; Compose keeps it with the
    # seed so it can recreate the registration without regenerating keys.
    cat > "$tmp" <<EOF
{
  "id": "$id",
  "private_key": "$private_key",
  "public_key": "$public_key",
  "port": 3000,
  "host": "0.0.0.0",
  "network_id": "docker-net",
  "key_epoch": 1,
  "log_origin": "localhost/witness/docker-net",
  "log_public_key": "$log_public",
  "checkpoint_state_path": "/data/checkpoint.json",
  "max_clock_skew": 300,
  "signing_auth_token": "$token"
}
EOF
    mv -- "$tmp" "$config"
    tmp=
    unset keypair private_key
fi
chmod 0600 "$config"
stored_log=$(awk -F'"' '$2 == "log_public_key" {print $4}' "$config")
if [[ $stored_log != "$log_public" ]]; then
    echo "Signer log key mismatch; refusing to replace existing identity." >&2
    exit 1
fi

# Only these two fields leave this signer's private volume. Read the
# Compose-generated fields (one per line), never copy the node config.
public_key=$(awk -F'"' '$2 == "public_key" { print $4 }' "$config")
token=$(awk -F'"' '$2 == "signing_auth_token" { print $4 }' "$config")
if [[ ! $public_key =~ $hex_key || ! $token =~ $hex_key ]]; then
    echo "Missing or invalid public_key or signing_auth_token in $id's Compose config." >&2
    exit 1
fi

tmp=$(mktemp /registration/.credentials.XXXXXX)
printf '%s\n' "$public_key" "$token" > "$tmp"
mv -- "$tmp" /registration/credentials
tmp=

exec witness-node --config "$config"
