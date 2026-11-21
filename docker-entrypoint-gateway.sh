#!/bin/bash
set -e

# Fix permissions on volumes if running as root
# This is needed because Docker volumes are owned by root by default
if [ "$(id -u)" = "0" ]; then
    # Ensure the data directory exists and has correct permissions for writing
    mkdir -p /data
    chown -R witness:witness /data

    # Config containing bearer tokens must be provisioned for the witness
    # user; it can be mounted read-only. Do not widen its permissions.
    exec gosu witness "$@"
else
    # Already running as witness user
    exec "$@"
fi
