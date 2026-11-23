#!/bin/bash
set -euo pipefail
if (( EUID == 0 )); then
    install -d -o witness -g witness -m 0700 /log-private /log-public
    exec setpriv --reuid=witness --regid=witness --init-groups /bin/bash "$0"
fi
umask 077
if [[ ! -e /log-private/log.key && ! -e /log-public/public.key ]]; then
    pair=$(witness-node --generate-key)
    seed=$(awk '/^Private key:/ {print $3}' <<< "$pair")
    public=$(awk '/^Public key:/ {print $3}' <<< "$pair")
    [[ $seed =~ ^[0-9a-f]{64}$ && $public =~ ^[0-9a-f]{64}$ ]]
    printf '%s\n' "$seed" > /log-private/log.key
    printf '%s\n' "$public" > /log-public/public.key
elif [[ ! -s /log-private/log.key || ! -s /log-public/public.key ]]; then
    echo "Incomplete log identity; refusing to regenerate. Restore or explicitly reset the deployment." >&2
    exit 1
fi
chmod 0600 /log-private/log.key /log-public/public.key
