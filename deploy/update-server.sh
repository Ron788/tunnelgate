#!/bin/sh
# Update a Tunnelgate instance on the server from the local checkout: ship
# the current sources over SSH, read the parameters the installer saved in
# /etc/tunnelgate-instances/<INSTANCE>.env and rerun deploy/install.sh with
# them. The installer refreshes /opt/<INSTANCE> and restarts the instance
# services and the TLS gate; active tunnels reconnect.
#
# INSTANCE selects the instance to update (default: tunnelgate). SSH_OPTS
# is passed to ssh. The SSH account needs root on the server: log in as
# root, or use an account with sudo rights (a sudo password prompt needs a
# terminal, which this script allocates).
set -eu

die() {
    echo "update-server: $*" >&2
    exit 1
}

usage() {
    die "Usage: [INSTANCE=name] [SSH_OPTS='-i /path/key'] sh deploy/update-server.sh admin@panel.example.com"
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

[ "$#" = 1 ] || usage

DEST=$1
case "$DEST" in
    ''|-*) usage ;;
esac

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/server/main.py" ] || die "server/main.py not found"
[ -f "$ROOT/deploy/install.sh" ] || die "deploy/install.sh not found"
[ -d "$ROOT/deploy/files" ] || die "deploy/files not found"

INSTANCE=${INSTANCE:-tunnelgate}
case "$INSTANCE" in
    ''|*[!a-z0-9-]*|-*|[0-9]*)
        die "Invalid INSTANCE (lowercase letters, digits, hyphens; start with a letter)"
        ;;
esac

UPDATE_DIR=/tmp/tunnelgate-update
REGISTRY_PATH=/etc/tunnelgate-instances/$INSTANCE.env

# Root login needs no sudo; a regular account updates through sudo.
# shellcheck disable=SC2086
REMOTE_UID=$(ssh ${SSH_OPTS:-} "$DEST" 'id -u') || die "Cannot reach $DEST"
if [ "$REMOTE_UID" = 0 ]; then
    SUDO=
    ALLOC_TTY=
else
    SUDO='sudo '
    ALLOC_TTY='-t'
fi

# Ship the sources and read the instance registry in one connection. The
# registry file is world-readable; the sentinel marks an instance that was
# never installed (or was installed before the registry existed).
# shellcheck disable=SC2086
REGISTRY=$(tar -C "$ROOT" --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='server/test_main.py' -czf - server deploy |
    ssh ${SSH_OPTS:-} "$DEST" \
    "rm -rf $UPDATE_DIR && mkdir -p $UPDATE_DIR && cd $UPDATE_DIR && tar -xzf - && { cat $REGISTRY_PATH 2>/dev/null || echo __NOT_INSTALLED__; }")

case "$REGISTRY" in
    *__NOT_INSTALLED__*)
        die "Instance $INSTANCE is not registered on the server; run deploy/install.sh first"
        ;;
esac

DOMAIN=$(printf '%s\n' "$REGISTRY" | sed -n 's/^DOMAIN=//p' | head -n 1)
PANEL_PORT=$(printf '%s\n' "$REGISTRY" | sed -n 's/^PORT=//p' | head -n 1)
SSH_PORT=$(printf '%s\n' "$REGISTRY" | sed -n 's/^SSH_PORT=//p' | head -n 1)
SSH_USER=$(printf '%s\n' "$REGISTRY" | sed -n 's/^SSH_USER=//p' | head -n 1)
TUNNEL_PORT_FIRST=$(printf '%s\n' "$REGISTRY" |
    sed -n 's/^TUNNEL_PORT_FIRST=//p' | head -n 1)
TUNNEL_PORT_LAST=$(printf '%s\n' "$REGISTRY" |
    sed -n 's/^TUNNEL_PORT_LAST=//p' | head -n 1)

# Validate before interpolating into the remote command.
case "$DOMAIN" in
    ''|*[!a-z0-9.-]*) die "Invalid DOMAIN in $REGISTRY_PATH" ;;
esac
case "$SSH_USER" in
    ''|*[!a-z0-9_-]*) die "Invalid SSH_USER in $REGISTRY_PATH" ;;
esac
for value in "$PANEL_PORT" "$SSH_PORT" "$TUNNEL_PORT_FIRST" "$TUNNEL_PORT_LAST"; do
    is_uint "$value" || die "Invalid port in $REGISTRY_PATH: $value"
done

if REV=$(git -C "$ROOT" describe --always --dirty 2>/dev/null); then
    echo "Updating $INSTANCE ($DOMAIN) on $DEST (git $REV)"
else
    echo "Updating $INSTANCE ($DOMAIN) on $DEST"
fi

REMOTE_INSTALL="${SUDO}env INSTANCE=$INSTANCE PANEL_PORT=$PANEL_PORT SSH_PORT=$SSH_PORT SSH_USER=$SSH_USER TUNNEL_PORT_FIRST=$TUNNEL_PORT_FIRST TUNNEL_PORT_LAST=$TUNNEL_PORT_LAST sh $UPDATE_DIR/deploy/install.sh $DOMAIN"

# shellcheck disable=SC2086
if ssh ${ALLOC_TTY:-} ${SSH_OPTS:-} "$DEST" "$REMOTE_INSTALL"; then
    echo "Instance $INSTANCE updated; services restarted, tunnels reconnected."
else
    die "Update failed; the shipped sources remain in $UPDATE_DIR on the server"
fi
