#!/bin/sh
# Push the Tunnelgate client to an OpenWrt device and run its installer
# there. The client directory is streamed as a tar.gz over one SSH
# connection and unpacked on the device; scp is not involved, so the
# dropbear scp protocol difference (scp -O on old devices) does not apply.
#
# A panel URL with a fresh enrollment token enrolls the device. Without
# them the on-device installer runs in update mode and requires an already
# enrolled device. INSTANCE selects the client instance on the device;
# SSH_OPTS is passed to ssh (port, identity file, and so on).
set -eu

die() {
    echo "push-client: $*" >&2
    exit 1
}

usage() {
    die "Usage: [INSTANCE=name] [SSH_OPTS='-p 2222 -i /path/key'] sh deploy/push-client.sh root@192.168.1.1 [https://panel.example.com TOKEN]"
}

case "$#" in
    1|3) ;;
    *) usage ;;
esac

DEST=$1
case "$DEST" in
    ''|-*) usage ;;
esac
shift

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/client/install.sh" ] || die "client/install.sh not found"
[ -f "$ROOT/client/tunnel.sh" ] || die "client/tunnel.sh not found"
[ -f "$ROOT/client/tunnelgate.init" ] || die "client/tunnelgate.init not found"

INSTANCE=${INSTANCE:-tunnelgate}
case "$INSTANCE" in
    ''|*[!a-z0-9-]*|-*|[0-9]*)
        die "Invalid INSTANCE (lowercase letters, digits, hyphens; start with a letter)"
        ;;
esac

# Values are validated here so they can be safely interpolated into the
# remote command; the on-device installer validates them again.
if [ "$#" = 2 ]; then
    case "$1" in
        https://?*) ;;
        *) die "HTTPS panel URL required" ;;
    esac
    case "$1" in
        *[!A-Za-z0-9._~:/-]*) die "Invalid character in panel URL" ;;
    esac
    case "$2" in
        ''|*[!A-Za-z0-9_-]*) die "Invalid enrollment token" ;;
    esac
    REMOTE_INSTALL="sh install.sh '$1' '$2'"
else
    REMOTE_INSTALL="sh install.sh"
fi

# The tar stream carries the *contents* of client/ and replaces
# /tmp/tunnelgate on the device (the same path the panel suggests for a
# manual copy); the installer copies what it needs into /etc and restarts
# the service.
REMOTE_DIR=/tmp/tunnelgate
REMOTE_CMD="rm -rf $REMOTE_DIR && mkdir -p $REMOTE_DIR && cd $REMOTE_DIR && tar -xzf - && INSTANCE=$INSTANCE $REMOTE_INSTALL"

if REV=$(git -C "$ROOT" describe --always --dirty 2>/dev/null); then
    echo "Pushing client/ (git $REV) to $DEST"
else
    echo "Pushing client/ to $DEST"
fi

# shellcheck disable=SC2086  # SSH_OPTS is a word list on purpose
tar -C "$ROOT/client" -czf - . | ssh ${SSH_OPTS:-} "$DEST" "$REMOTE_CMD"
