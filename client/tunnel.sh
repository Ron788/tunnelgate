#!/bin/sh
# Reverse SSH tunnel to the Tunnelgate server.
set -eu

. /etc/tunnelgate/config

[ -x "$SSH_BIN" ] || {
    echo "tunnelgate: SSH client not found: $SSH_BIN" >&2
    exit 1
}

exec "$SSH_BIN" -NT -F /dev/null \
    -i /etc/tunnelgate/id_ed25519 \
    -o BatchMode=yes \
    -o IdentitiesOnly=yes \
    -o PreferredAuthentications=publickey \
    -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=/etc/tunnelgate/known_hosts \
    -o ServerAliveInterval=20 \
    -o ServerAliveCountMax=3 \
    -o ConnectTimeout=15 \
    -o ExitOnForwardFailure=yes \
    -R "127.0.0.1:$REMOTE_SSH_PORT:127.0.0.1:22" \
    -R "127.0.0.1:$REMOTE_LUCI_PORT:127.0.0.1:80" \
    -p "$SERVER_PORT" "$SERVER_USER@$SERVER_HOST"
