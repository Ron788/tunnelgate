#!/bin/sh
# Enroll an OpenWrt device with Tunnelgate and install the tunnel service.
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
    /etc/init.d/tunnelgate restart
    rm -f "$ENROLLMENT_CACHE"
    echo "Installed. Check logread -e tunnelgate"
}

if [ -e /etc/tunnelgate/config ]; then
    [ -s /etc/tunnelgate/config ] && \
        [ -s /etc/tunnelgate/id_ed25519 ] && \
        [ -s /etc/tunnelgate/known_hosts ] || \
        die "Incomplete installation; remove /etc/tunnelgate and retry"
    echo "Already enrolled; skipping enrollment and restarting the service."
    install_service_files
    finish_installation
    exit 0
fi

install_packages() {
    if command -v apk >/dev/null 2>&1; then
        echo "Installing packages with apk..."
        apk update
        # OpenWrt 25.12+: ssh-keygen is a separate package and both packages
        # provide dropbear alternatives.
        apk add openssh-client openssh-keygen curl ca-bundle jshn
    elif command -v opkg >/dev/null 2>&1; then
        echo "Installing packages with opkg..."
        opkg update
        opkg install openssh-client curl ca-bundle jshn
        # Some layouts include ssh-keygen in openssh-client instead.
        opkg install openssh-keygen >/dev/null 2>&1 || true
    else
        die "Neither apk nor opkg is available"
    fi
}

find_openssh() {
    for candidate in /usr/libexec/ssh-openssh /usr/bin/ssh; do
        if [ -x "$candidate" ] && "$candidate" -V 2>&1 | grep -q OpenSSH; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

install_packages
[ -f /usr/share/libubox/jshn.sh ] || die "jshn is not installed"

SSH_BIN=$(find_openssh) || die "OpenSSH client is not installed"
case "$SSH_BIN" in
    *[!A-Za-z0-9._/-]*) die "Unexpected SSH client path" ;;
esac
if [ -x /usr/libexec/ssh-keygen-openssh ]; then
    SSH_KEYGEN=/usr/libexec/ssh-keygen-openssh
elif command -v ssh-keygen >/dev/null 2>&1; then
    SSH_KEYGEN=ssh-keygen
else
    die "ssh-keygen is not installed"
fi

umask 077
mkdir -p /etc/tunnelgate
chmod 700 /etc/tunnelgate

KEY=/etc/tunnelgate/id_ed25519
[ -f "$KEY" ] || "$SSH_KEYGEN" -t ed25519 -N "" -f "$KEY"
[ -f "$KEY.pub" ] || "$SSH_KEYGEN" -y -f "$KEY" > "$KEY.pub"
PUB=$(cat "$KEY.pub")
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

if [ "$PORT" = 22 ]; then
    printf '%s %s\n' "$HOST" "$HOST_KEY" > /etc/tunnelgate/known_hosts.tmp
else
    printf '[%s]:%s %s\n' "$HOST" "$PORT" "$HOST_KEY" > /etc/tunnelgate/known_hosts.tmp
fi
chmod 600 /etc/tunnelgate/known_hosts.tmp
mv -f /etc/tunnelgate/known_hosts.tmp /etc/tunnelgate/known_hosts

install_service_files

printf 'SERVER_HOST=%s\nSERVER_PORT=%s\nSERVER_USER=%s\nREMOTE_SSH_PORT=%s\nREMOTE_LUCI_PORT=%s\nSSH_BIN=%s\n' \
    "$HOST" "$PORT" "$USER" "$SSH_PORT" "$LUCI_PORT" "$SSH_BIN" \
    > /etc/tunnelgate/config.tmp
chmod 600 /etc/tunnelgate/config.tmp
mv -f /etc/tunnelgate/config.tmp /etc/tunnelgate/config

finish_installation
