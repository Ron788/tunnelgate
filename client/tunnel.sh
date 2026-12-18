#!/bin/sh
# Reverse SSH tunnel to the Tunnelgate server via the stock dropbear client.
set -eu

CONFIG_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$CONFIG_DIR/config"

# procd starts services with HOME=/, while dbclient looks up the pinned
# host key in $HOME/.ssh/known_hosts. The installer pins it under /root.
HOME=/root
export HOME

[ -x "$SSH_BIN" ] || {
    echo "tunnelgate: SSH client not found: $SSH_BIN" >&2
    exit 1
}

# dbclient from OpenWrt 25.12 understands these -o options. It has no
# ConnectTimeout: procd respawns the service until the server answers.
exec "$SSH_BIN" -N -T \
    -i "$CONFIG_DIR/id_ed25519" \
    -o BatchMode=yes \
    -o StrictHostKeyChecking=yes \
    -o ServerAliveInterval=20 \
    -o ExitOnForwardFailure=yes \
    -R "127.0.0.1:$REMOTE_SSH_PORT:127.0.0.1:22" \
    -R "127.0.0.1:$REMOTE_LUCI_PORT:127.0.0.1:80" \
    -p "$SERVER_PORT" "$SERVER_USER@$SERVER_HOST"
