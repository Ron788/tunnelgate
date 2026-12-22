#!/bin/sh
# Enroll an OpenWrt 25.12+ device with Tunnelgate and install the tunnel
# service. The tunnel runs on the stock dropbear client (dbclient); no
# OpenSSH packages are needed.
#
# INSTANCE selects the local installation and init service name, so several
# tunnels to different servers can coexist. The default stays "tunnelgate".
#
# With a panel URL and an enrollment token the device is enrolled. Without
# arguments an already enrolled device is updated in place (or a previously
# saved enrollment response is completed); a fresh device requires both.
set -eu

VERSION=0.1.0
if [ "$#" = 1 ] && [ "$1" = --version ]; then
    printf 'Tunnelgate client %s\n' "$VERSION"
    exit 0
fi

die() {
    echo "tunnelgate: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || die "Run as root"

INSTANCE=${INSTANCE:-tunnelgate}
case "$INSTANCE" in
    ''|*[!a-z0-9-]*|-*|[0-9]*)
        die "Invalid INSTANCE (lowercase letters, digits, hyphens; start with a letter)"
        ;;
esac
CONFIG_DIR=/etc/$INSTANCE
SERVICE_FILE=/etc/init.d/$INSTANCE
ENROLLMENT_CACHE=$CONFIG_DIR/enrollment.json

usage() {
    die "Usage: [INSTANCE=name] sh install.sh https://panel.example.com TOKEN (or no arguments to update an installed client)"
}

# Two arguments enroll the device; no arguments only update an already
# enrolled one (or finish an enrollment whose response was saved). A fresh
# device cannot be enrolled without a URL and token.
if [ "$#" = 0 ]; then
    if [ ! -e "$CONFIG_DIR/config" ] && [ ! -s "$ENROLLMENT_CACHE" ]; then
        usage
    fi
    BASE_URL=
    TOKEN=
elif [ "$#" = 2 ]; then
    BASE_URL=$1
    TOKEN=$2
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
else
    usage
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
[ -f "$SCRIPT_DIR/tunnelgate.init" ] || die "Copy the entire client directory"
[ -f "$SCRIPT_DIR/tunnel.sh" ] || die "Copy the entire client directory"

install_service_files() {
    cp "$SCRIPT_DIR/tunnel.sh" "$CONFIG_DIR/tunnel.sh"
    chmod 700 "$CONFIG_DIR/tunnel.sh"
    sed -e "s|@INSTANCE@|$INSTANCE|g" \
        -e "s|@CONFIG_DIR@|$CONFIG_DIR|g" \
        "$SCRIPT_DIR/tunnelgate.init" > "$SERVICE_FILE"
    chmod 755 "$SERVICE_FILE"
}

finish_installation() {
    "$SERVICE_FILE" enable
    # "restart" on a service unknown to procd prints
    # "Command failed: ubus call service delete ... (Not found)" while
    # still succeeding; start cleanly on the first run instead.
    if ubus call service list "{ \"name\": \"$INSTANCE\" }" 2>/dev/null | \
        grep -q "\"$INSTANCE\""; then
        "$SERVICE_FILE" restart
    else
        "$SERVICE_FILE" start
    fi
    rm -f "$ENROLLMENT_CACHE"
    if [ "$INSTANCE" = tunnelgate ]; then
        echo "Installed. Check logread -e tunnelgate"
    else
        echo "Installed ($INSTANCE). Check logread -e $INSTANCE"
    fi
}

# Devices enrolled by the previous OpenSSH-based installer keep their
# known_hosts inside $CONFIG_DIR; dbclient reads only
# /root/.ssh/known_hosts, so move the entry once.
migrate_known_hosts() {
    [ -f "$CONFIG_DIR/known_hosts" ] || return 0
    [ -s /root/.ssh/known_hosts ] && return 0
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    cp "$CONFIG_DIR/known_hosts" /root/.ssh/known_hosts
    chmod 600 /root/.ssh/known_hosts
}

# Dropbear compares known_hosts entries with the bare hostname and ignores
# the port; the OpenSSH [host]:port spelling never matches. Keep one
# bare-host entry and drop old bracketed or port-qualified variants.
pin_known_hosts() {
    pin_host=$1
    pin_key=$2
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    KNOWN=/root/.ssh/known_hosts
    if [ -f "$KNOWN" ]; then
        awk -v host="$pin_host" '
            $1 == host { next }
            index($1, "[" host "]:") == 1 { next }
            index($1, host ":") == 1 { next }
            { print }
        ' "$KNOWN" > "$KNOWN.tmp"
    else
        : > "$KNOWN.tmp"
    fi
    printf '%s\n' "$pin_host $pin_key" >> "$KNOWN.tmp"
    chmod 600 "$KNOWN.tmp"
    mv -f "$KNOWN.tmp" "$KNOWN"
}

# Convert an entry written by an older installer in [host]:port form.
repair_known_hosts() {
    [ -f "$CONFIG_DIR/config" ] || return 0
    [ -f /root/.ssh/known_hosts ] || return 0
    repair_host=$(sed -n 's/^SERVER_HOST=//p' "$CONFIG_DIR/config" | head -n 1)
    repair_port=$(sed -n 's/^SERVER_PORT=//p' "$CONFIG_DIR/config" | head -n 1)
    case "$repair_host" in
        ''|*[!A-Za-z0-9.-]*) return 0 ;;
    esac
    case "$repair_port" in
        ''|*[!0-9]*) return 0 ;;
    esac
    repair_key=$(awk -v tag="[$repair_host]:$repair_port" \
        '$1 == tag { $1=""; sub(/^ /, ""); print; exit }' \
        /root/.ssh/known_hosts)
    [ -n "$repair_key" ] || return 0
    pin_known_hosts "$repair_host" "$repair_key"
}

if [ -e "$CONFIG_DIR/config" ]; then
    [ -s "$CONFIG_DIR/config" ] && [ -s "$CONFIG_DIR/id_ed25519" ] || \
        die "Incomplete installation in $CONFIG_DIR; remove it and retry"
    echo "Already enrolled ($INSTANCE); skipping enrollment and restarting the service."
    install_service_files
    migrate_known_hosts
    repair_known_hosts
    [ -s /root/.ssh/known_hosts ] || \
        die "No pinned host key; remove $CONFIG_DIR and retry"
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
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

KEY=$CONFIG_DIR/id_ed25519
# dropbearkey has no passphrase option, so the key stays unencrypted;
# directory permissions keep it private.
[ -f "$KEY" ] || "$SSH_KEYGEN" -t ed25519 -f "$KEY" >/dev/null
# dropbearkey prints a header and a fingerprint around the key line;
# extract only the public key itself.
PUB=$("$SSH_KEYGEN" -y -f "$KEY" 2>/dev/null | grep '^ssh-ed25519 ' || true)
case "$PUB" in
    ssh-ed25519\ *) ;;
    *) die "Unexpected public key format; remove $CONFIG_DIR and retry" ;;
esac

# The stock OpenWrt jshn.sh reads unset variables during json_init.
# Keep nounset disabled for all jshn calls, then restore strict checking.
set +u
. /usr/share/libubox/jshn.sh
json_init
json_add_string token "$TOKEN"
json_add_string public_key "$PUB"
json_add_string client_version "$VERSION"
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
# /root/.ssh/known_hosts and is shared by all local instances. Its service
# sets HOME=/root for exactly this lookup.
pin_known_hosts "$HOST" "$HOST_KEY"

install_service_files

printf 'SERVER_HOST=%s\nSERVER_PORT=%s\nSERVER_USER=%s\nREMOTE_SSH_PORT=%s\nREMOTE_LUCI_PORT=%s\nSSH_BIN=%s\n' \
    "$HOST" "$PORT" "$USER" "$SSH_PORT" "$LUCI_PORT" "$SSH_BIN" \
    > "$CONFIG_DIR/config.tmp"
chmod 600 "$CONFIG_DIR/config.tmp"
mv -f "$CONFIG_DIR/config.tmp" "$CONFIG_DIR/config"

finish_installation
