#!/bin/sh
set -eu
. /etc/router-manager/config
exec /usr/bin/ssh -NT -F /dev/null \
 -i /etc/router-manager/id_ed25519 \
 -o BatchMode=yes -o IdentitiesOnly=yes \
 -o StrictHostKeyChecking=yes \
 -o UserKnownHostsFile=/etc/router-manager/known_hosts \
 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 \
 -o ConnectTimeout=15 -o ExitOnForwardFailure=yes \
 -R "127.0.0.1:$SSH_PORT:127.0.0.1:22" \
 -R "127.0.0.1:$LUCI_PORT:127.0.0.1:80" \
 -p "$PORT" "$USER@$HOST"
