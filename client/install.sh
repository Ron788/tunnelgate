#!/bin/sh
# Enroll an OpenWrt 25.12+ device with Tunnelgate and install the tunnel
# service. The tunnel runs on the stock dropbear client (dbclient); no
# OpenSSH packages are needed.
set -eu

die() {
    echo "tunnelgate: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || die "Run as root"
[ "$#" = 2 ] || die "Usage: sh install.sh https://panel.example.com TOKEN"

BASE_URL=$1
TOKEN=$2
ENROLLMENT_CACHE=/etc/tunnelgate/enrollment.json
case "$BASE_URL" in
    https://*) ;;
    *) die "HTTPS panel URL required" ;;
esac
BASE_URL=${BASE_URL%/}
case "$BASE_URL" in
    https://?*) ;;
    *) die "HTTPS panel URL required" ;;
esac
case "$BASE_URL" in
    *[!A-Za-z0-9._~:/-]*) die "Invalid character in panel URL" ;;
esac
case "$TOKEN" in
    ''|*[!A-Za-z0-9_-]*) die "Invalid enrollment token" ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
[ -f "$SCRIPT_DIR/tunnelgate.init" ] || die "Copy the entire client directory"
[ -f "$SCRIPT_DIR/tunnel.sh" ] || die "Copy the entire client directory"

install_service_files() {
    cp "$SCRIPT_DIR/tunnel.sh" /etc/tunnelgate/tunnel.sh
    chmod 700 /etc/tunnelgate/tunnel.sh
    cp "$SCRIPT_DIR/tunnelgate.init" /etc/init.d/tunnelgate
    chmod 755 /etc/init.d/tunnelgate
}

finish_installation() {
    /etc/init.d/tunnelgate enable
    # "restart" on a service unknown to procd prints
    # "Command failed: ubus call service delete ... (Not found)" while
    # still succeeding; start cleanly on the first run instead.
    if ubus call service list '{ "name": "tunnelgate" }' 2>/dev/null | \
        grep -q '"tunnelgate"'; then
        /etc/init.d/tunnelgate restart
    else
        /etc/init.d/tunnelgate start
    fi
    rm -f "$ENROLLMENT_CACHE"
    echo "Installed. Check logread -e tunnelgate"
}

# Devices enrolled by the previous OpenSSH-based installer keep their
# known_hosts inside /etc/tunnelgate; dbclient reads only
# /root/.ssh/known_hosts, so move the entry once.
migrate_known_hosts() {
    [ -f /etc/tunnelgate/known_hosts ] || return 0
    [ -s /root/.ssh/known_hosts ] && return 0
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    cp /etc/tunnelgate/known_hosts /root/.ssh/known_hosts
    chmod 600 /root/.ssh/known_hosts
}

if [ -e /etc/tunnelgate/config ]; then
    [ -s /etc/tunnelgate/config ] && [ -s /etc/tunnelgate/id_ed25519 ] || \
        die "Incomplete installation; remove /etc/tunnelgate and retry"
    echo "Already enrolled; skipping enrollment and restarting the service."
    install_service_files
    migrate_known_hosts
    [ -s /root/.ssh/known_hosts ] || \
        die "No pinned host key; remove /etc/tunnelgate and retry"
    finish_installation
    exit 0
fi

install_packages() {
    command -v apk >/dev/null 2>&1 || \
        die "apk not found; OpenWrt 25.12+ is required"
    if command -v curl >/dev/null 2>&1 && [ -f /usr/share/libubox/jshn.sh ] && \
        [ -s /etc/ssl/certs/ca-certificates.crt ]; then
        echo "curl, ca-bundle and jshn are already installed."
        return 0
    fi
    echo "Installing packages with apk..."
    apk update
    apk add curl ca-bundle jshn
}

install_packages
[ -f /usr/share/libubox/jshn.sh ] || die "jshn is not installed"

SSH_BIN=$(command -v dbclient) || die "dbclient (dropbear) is not installed"
case "$SSH_BIN" in
    *[!A-Za-z0-9._/-]*) die "Unexpected SSH client path" ;;
esac
# dbclient silently ignores unknown -o options. Without ExitOnForwardFailure
# it would keep a session alive even when the remote forwards failed, so
# refuse a dropbear older than the one shipped with OpenWrt 25.12 instead of
# guessing whether the raised tunnel actually works.
"$SSH_BIN" -o help 2>&1 | grep -q ExitOnForwardFailure || \
    die "dbclient lacks ExitOnForwardFailure; OpenWrt 25.12+ is required"

SSH_KEYGEN=$(command -v dropbearkey) || die "dropbearkey is not installed"
case "$SSH_KEYGEN" in
    *[!A-Za-z0-9._/-]*) die "Unexpected key generator path" ;;
esac

umask 077
mkdir -p /etc/tunnelgate
chmod 700 /etc/tunnelgate

KEY=/etc/tunnelgate/id_ed25519
# dropbearkey has no passphrase option, so the key stays unencrypted;
# directory permissions keep it private.
[ -f "$KEY" ] || "$SSH_KEYGEN" -t ed25519 -f "$KEY" >/dev/null
# dropbearkey prints a header and a fingerprint around the key line;
# extract only the public key itself.
PUB=$("$SSH_KEYGEN" -y -f "$KEY" 2>/dev/null | grep '^ssh-ed25519 ' || true)
case "$PUB" in
    ssh-ed25519\ *) ;;
    *) die "Unexpected public key format; remove /etc/tunnelgate and retry" ;;
esac

# The stock OpenWrt jshn.sh reads unset variables during json_init.
# Keep nounset disabled for all jshn calls, then restore strict checking.
set +u
. /usr/share/libubox/jshn.sh
json_init
json_add_string token "$TOKEN"
json_add_string public_key "$PUB"
if [ -s "$ENROLLMENT_CACHE" ]; then
    echo "Using the saved enrollment response."
    RESPONSE=$(cat "$ENROLLMENT_CACHE")
else
    RESPONSE=$(json_dump | curl --fail --silent --show-error \
        --connect-timeout 15 --max-time 60 \
        -H 'Content-Type: application/json' \
        --data-binary @- "$BASE_URL/api/enroll") || die "Enrollment request failed"
fi

# Stock json_load can lose the parser status when eval receives no output.
jshn -r "$RESPONSE" >/dev/null 2>&1 || die "Invalid response from panel"
json_load "$RESPONSE" 2>/dev/null || die "Invalid response from panel"
json_get_var HOST host ""
json_get_var PORT port ""
json_get_var USER user ""
json_get_var SSH_PORT ssh_port ""
json_get_var LUCI_PORT luci_port ""
json_get_var HOST_KEY host_key ""
set -u

case "$HOST" in
    ''|*[!A-Za-z0-9.-]*) die "Invalid SSH hostname from panel" ;;
esac
case "$USER" in
    ''|*[!A-Za-z0-9_-]*) die "Invalid SSH user from panel" ;;
esac
for value in "$PORT" "$SSH_PORT" "$LUCI_PORT"; do
    case "$value" in
        ''|*[!0-9]*) die "Invalid port from panel" ;;
    esac
    [ "$value" -ge 1 ] && [ "$value" -le 65535 ] || die "Port out of range"
done
case "$HOST_KEY" in
    ssh-ed25519\ *|ecdsa-sha2-nistp*\ *|ssh-rsa\ *) ;;
    *) die "Invalid SSH host key from panel" ;;
esac
case "$HOST_KEY" in
    *[!A-Za-z0-9+/=._@\ -]*) die "Invalid SSH host key from panel" ;;
esac

if [ ! -s "$ENROLLMENT_CACHE" ]; then
    printf '%s\n' "$RESPONSE" > "$ENROLLMENT_CACHE.tmp"
    chmod 600 "$ENROLLMENT_CACHE.tmp"
    mv -f "$ENROLLMENT_CACHE.tmp" "$ENROLLMENT_CACHE"
fi

# dbclient supports neither UserKnownHostsFile nor any other way to point it
# at a service-specific file, so the pinned host key lives in
# /root/.ssh/known_hosts.
mkdir -p /root/.ssh
chmod 700 /root/.ssh
KNOWN=/root/.ssh/known_hosts
if [ "$PORT" = 22 ]; then
    HOST_TAG=$HOST
else
    HOST_TAG="[$HOST]:$PORT"
fi
# Drop a stale entry for this host:port first: a re-enrollment after a
# server reinstall must replace the old key instead of conflicting with it.
if [ -f "$KNOWN" ]; then
    awk -v pre="$HOST_TAG" '$1 != pre' "$KNOWN" > "$KNOWN.tmp"
else
    : > "$KNOWN.tmp"
fi
printf '%s\n' "$HOST_TAG $HOST_KEY" >> "$KNOWN.tmp"
chmod 600 "$KNOWN.tmp"
mv -f "$KNOWN.tmp" "$KNOWN"

install_service_files

printf 'SERVER_HOST=%s\nSERVER_PORT=%s\nSERVER_USER=%s\nREMOTE_SSH_PORT=%s\nREMOTE_LUCI_PORT=%s\nSSH_BIN=%s\n' \
    "$HOST" "$PORT" "$USER" "$SSH_PORT" "$LUCI_PORT" "$SSH_BIN" \
    > /etc/tunnelgate/config.tmp
chmod 600 /etc/tunnelgate/config.tmp
mv -f /etc/tunnelgate/config.tmp /etc/tunnelgate/config

finish_installation
