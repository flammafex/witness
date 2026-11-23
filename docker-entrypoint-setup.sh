#!/bin/bash
set -euo pipefail
umask 077

config=/data/network.json
log_public=$(cat /log-public/public.key)
[[ $log_public =~ ^[0-9a-f]{64}$ ]]
if [[ ! -f $config && -s /gateway-data/gateway.db ]]; then
    echo "Existing gateway database without its network.json; migrate the existing signer identities and gateway config before starting." >&2
    exit 1
fi

tmp=$(mktemp /data/.network.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT

{
    printf '{\n  "id": "docker-net",\n  "key_epoch": 1,\n  "log": {"origin": "localhost/witness/docker-net", "public_key": "%s"},\n  "time_policy": {"max_skew_secs": 300},\n  "threshold": 2,\n  "witnesses": [\n' "$log_public"
    for n in 1 2 3; do
        id=witness-$n
        unset credentials
        mapfile -t credentials < "/registration/$id/credentials"
        if [[ ${#credentials[@]} != 2 || ! ${credentials[0]} =~ ^[0-9a-f]{64}$ || ! ${credentials[1]} =~ ^[0-9a-f]{64}$ ]]; then
            echo "Invalid registration for $id." >&2
            exit 1
        fi
        if [[ $n != 1 ]]; then
            printf ',\n'
        fi
        printf '    { "id": "%s", "pubkey": "%s", "endpoint": "http://%s:3000", "auth_token": "%s" }' \
            "$id" "${credentials[0]}" "$id" "${credentials[1]}"
    done
    printf '\n  ]\n}\n'
} > "$tmp"

if [[ -e $config ]]; then
    if ! cmp -s "$config" "$tmp"; then
        echo "Signer registrations do not match the existing gateway config; refusing to overwrite it." >&2
        exit 1
    fi
    chmod 0600 "$config"
else
    mv -- "$tmp" "$config"
fi
