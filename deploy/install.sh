#!/bin/sh
# Install Tunnelgate on Debian/Ubuntu with systemd and Caddy.
#
# Defaults match the original single-instance installation. Override
# INSTANCE, PANEL_PORT, SSH_PORT, TUNNEL_PORT_FIRST and TUNNEL_PORT_LAST
# (and optionally SSH_USER) to run another independent panel next to it.
# With --import ARCHIVE the instance is restored from a migration export
# (docs/server.md): the domain, instance name, user, ports, device
# database, admin key and SSH host key all come from the archive, so
# devices reconnect without being reconfigured.
set -eu

die() {
    echo "deploy: $*" >&2
    exit 1
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

port_in_range() {
    [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}

[ "$(id -u)" = 0 ] || die "Run as root"

# Normal mode installs a fresh instance for a DOMAIN argument. Import
# mode restores an instance from a migration archive: its manifest
# provides the domain and every other parameter.
IMPORT_ARCHIVE=
if [ "${1:-}" = "--import" ]; then
    [ "$#" = 2 ] || die "Usage: sh deploy/install.sh --import archive.tar.gz"
    IMPORT_ARCHIVE=$2
else
    [ "$#" = 1 ] || die "Usage: sh deploy/install.sh panel.example.com"
    DOMAIN=$1
fi

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/server/main.py" ] || die "server/main.py not found"
[ -d "$ROOT/server/tunnelgate" ] || die "server/tunnelgate not found"
[ -d "$ROOT/deploy/files" ] || die "deploy/files not found"
[ -f "$ROOT/deploy/files/sshd_config.in" ] ||
    die "deploy/files/sshd_config.in not found"
[ -f "$ROOT/server/tunnelgate/tlsgate.py" ] ||
    die "server/tunnelgate/tlsgate.py not found"
[ -f "$ROOT/deploy/import_config.py" ] ||
    die "deploy/import_config.py not found"

# Import mode: validate the archive and read the instance parameters from
# its manifest before anything else. They override the environment: a
# migration must keep the domain, the SSH port and the host key that the
# devices already rely on.
IMPORT_DIR=
IMPORT_PUB=
if [ -n "$IMPORT_ARCHIVE" ]; then
    [ -f "$IMPORT_ARCHIVE" ] || die "Archive not found: $IMPORT_ARCHIVE"
    if ! command -v python3 >/dev/null 2>&1; then
        apt-get update
        apt-get install -y python3
    fi
    IMPORT_DIR=$(mktemp -d /tmp/tunnelgate-import.XXXXXX)
    if ! python3 "$ROOT/deploy/import_config.py" "$IMPORT_ARCHIVE" \
        "$IMPORT_DIR" > "$IMPORT_DIR/params"; then
        die "Import failed: $IMPORT_ARCHIVE is not a valid Tunnelgate export"
    fi
    INSTANCE=$(sed -n 's/^INSTANCE=//p' "$IMPORT_DIR/params" | head -n 1)
    DOMAIN=$(sed -n 's/^DOMAIN=//p' "$IMPORT_DIR/params" | head -n 1)
    SSH_USER=$(sed -n 's/^SSH_USER=//p' "$IMPORT_DIR/params" | head -n 1)
    PANEL_PORT=$(sed -n 's/^PANEL_PORT=//p' "$IMPORT_DIR/params" | head -n 1)
    SSH_PORT=$(sed -n 's/^SSH_PORT=//p' "$IMPORT_DIR/params" | head -n 1)
    TUNNEL_PORT_FIRST=$(sed -n 's/^TUNNEL_PORT_FIRST=//p' \
        "$IMPORT_DIR/params" | head -n 1)
    TUNNEL_PORT_LAST=$(sed -n 's/^TUNNEL_PORT_LAST=//p' \
        "$IMPORT_DIR/params" | head -n 1)
    [ -n "$DOMAIN" ] || die "Import failed: archive manifest has no domain"
fi
case "$DOMAIN" in
    ''|*[!a-z0-9.-]*|.*|*.) die "Invalid domain" ;;
esac
case "$DOMAIN" in
    *..*) die "Invalid domain" ;;
esac
old_ifs=$IFS
IFS=.
for label in $DOMAIN; do
    case "$label" in
        ''|-*|*-) die "Invalid domain label" ;;
    esac
done
IFS=$old_ifs

INSTANCE=${INSTANCE:-tunnelgate}
case "$INSTANCE" in
    ''|*[!a-z0-9-]*|-*|[0-9]*)
        die "Invalid INSTANCE (lowercase letters, digits, hyphens; start with a letter)"
        ;;
esac
case "$INSTANCE" in
    tunnelgate-tlsgate|tunnelgate-instances)
        die "INSTANCE name $INSTANCE is reserved"
        ;;
esac

if [ "$INSTANCE" = tunnelgate ]; then
    SSH_USER=${SSH_USER:-tg-tunnel}
else
    SSH_USER=${SSH_USER:-tg-$INSTANCE}
fi
case "$SSH_USER" in
    ''|*[!a-z0-9_-]*|-*|[0-9]*)
        die "Invalid SSH_USER (lowercase letters, digits, underscores, hyphens)"
        ;;
esac
[ "${#SSH_USER}" -le 32 ] || die "SSH_USER is too long"

PANEL_PORT=${PANEL_PORT:-8080}
SSH_PORT=${SSH_PORT:-2222}
TUNNEL_PORT_FIRST=${TUNNEL_PORT_FIRST:-20000}
TUNNEL_PORT_LAST=${TUNNEL_PORT_LAST:-29999}
GATE_PORT=8099

for value in "$PANEL_PORT" "$SSH_PORT" \
    "$TUNNEL_PORT_FIRST" "$TUNNEL_PORT_LAST"; do
    is_uint "$value" || die "Invalid port or port range: $value"
done
[ "$PANEL_PORT" -ge 1 ] && [ "$PANEL_PORT" -le 65535 ] ||
    die "PANEL_PORT is out of range"
[ "$SSH_PORT" -ge 1 ] && [ "$SSH_PORT" -le 65535 ] ||
    die "SSH_PORT is out of range"
[ "$TUNNEL_PORT_FIRST" -ge 1024 ] &&
    [ "$TUNNEL_PORT_LAST" -le 65534 ] ||
    die "Tunnel ports must be in 1024..65534"
[ "$TUNNEL_PORT_FIRST" -le "$TUNNEL_PORT_LAST" ] ||
    die "TUNNEL_PORT_FIRST is greater than TUNNEL_PORT_LAST"
TUNNEL_PORT_LAST_USED=$((TUNNEL_PORT_FIRST +
    ((TUNNEL_PORT_LAST - TUNNEL_PORT_FIRST) / 2) * 2 + 1))

if [ "$PANEL_PORT" = "$SSH_PORT" ] ||
    [ "$PANEL_PORT" = "$GATE_PORT" ] ||
    [ "$SSH_PORT" = "$GATE_PORT" ]; then
    die "PANEL_PORT, SSH_PORT and the internal TLS gate port $GATE_PORT must differ"
fi
for reserved in "$PANEL_PORT" "$SSH_PORT" "$GATE_PORT"; do
    if port_in_range "$reserved" "$TUNNEL_PORT_FIRST" \
        "$TUNNEL_PORT_LAST_USED"; then
        die "Port $reserved is inside the tunnel port range"
    fi
done

INSTALL_DIR=/opt/$INSTANCE
ETC_DIR=/etc/$INSTANCE
DATA_DIR=/var/lib/$INSTANCE
PID_FILE=/run/$INSTANCE-sshd.pid
REGISTRY_DIR=/etc/tunnelgate-instances
REGISTRY_FILE=$REGISTRY_DIR/$INSTANCE.env
TLSGATE_DIR=/opt/tunnelgate-tlsgate

# Refuse configurations that would collide with already registered
# instances. Reinstalling the same INSTANCE updates it in place.
if [ -d "$REGISTRY_DIR" ]; then
    for envfile in "$REGISTRY_DIR"/*.env; do
        [ -f "$envfile" ] || continue
        [ "$envfile" = "$REGISTRY_FILE" ] && continue

        other_name=${envfile##*/}
        other_name=${other_name%.env}
        other_domain=$(sed -n 's/^DOMAIN=//p' "$envfile" | head -n 1)
        other_panel=$(sed -n 's/^PORT=//p' "$envfile" | head -n 1)
        other_ssh_port=$(sed -n 's/^SSH_PORT=//p' "$envfile" | head -n 1)
        other_user=$(sed -n 's/^SSH_USER=//p' "$envfile" | head -n 1)
        other_first=$(sed -n 's/^TUNNEL_PORT_FIRST=//p' "$envfile" |
            head -n 1)
        other_last=$(sed -n 's/^TUNNEL_PORT_LAST=//p' "$envfile" |
            head -n 1)

        if [ -n "$other_domain" ]; then
            if [ "$other_domain" = "$DOMAIN" ]; then
                die "Domain $DOMAIN is already used by instance $other_name"
            fi
            case "$DOMAIN" in
                *".luci.$other_domain")
                    die "Domain $DOMAIN overlaps the LuCI namespace of instance $other_name"
                    ;;
            esac
            case "$other_domain" in
                *".luci.$DOMAIN")
                    die "Domain $other_domain overlaps the LuCI namespace of $DOMAIN"
                    ;;
            esac
        fi

        if [ -n "$other_user" ] && [ "$other_user" = "$SSH_USER" ]; then
            die "SSH_USER $SSH_USER is already used by instance $other_name"
        fi

        for other_port in "$other_panel" "$other_ssh_port"; do
            is_uint "$other_port" || continue
            if [ "$PANEL_PORT" = "$other_port" ] ||
                [ "$SSH_PORT" = "$other_port" ] ||
                [ "$GATE_PORT" = "$other_port" ]; then
                die "Port $other_port is already used by instance $other_name"
            fi
            if port_in_range "$other_port" "$TUNNEL_PORT_FIRST" \
                "$TUNNEL_PORT_LAST_USED"; then
                die "Port $other_port of instance $other_name is inside the tunnel port range"
            fi
        done

        if is_uint "$other_first" && is_uint "$other_last"; then
            [ "$other_first" -le "$other_last" ] || continue
            other_last_used=$((other_first +
                ((other_last - other_first) / 2) * 2 + 1))
            if [ "$TUNNEL_PORT_FIRST" -le "$other_last_used" ] &&
                [ "$other_first" -le "$TUNNEL_PORT_LAST_USED" ]; then
                die "Tunnel port ranges of $INSTANCE and $other_name overlap"
            fi
            for reserved in "$PANEL_PORT" "$SSH_PORT" "$GATE_PORT"; do
                if port_in_range "$reserved" "$other_first" \
                    "$other_last_used"; then
                    die "Port $reserved is inside the tunnel port range of instance $other_name"
                fi
            done
        fi
    done
fi

if id "$SSH_USER" >/dev/null 2>&1; then
    EXISTING_HOME=$(getent passwd "$SSH_USER" | cut -d: -f6)
    if [ "$EXISTING_HOME" != "$DATA_DIR" ]; then
        die "SSH_USER $SSH_USER already exists with home $EXISTING_HOME, expected $DATA_DIR"
    fi
fi

apt-get update
apt-get install -y python3 openssh-server caddy

if ! id "$SSH_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" \
        --shell /usr/sbin/nologin "$SSH_USER"
fi
# Key-only authentication; a locked password field can reject public-key logins.
usermod -p '*' "$SSH_USER"

# 711: sshd checks authorized_keys as the tunnel user and must be able to
# traverse the directory, while the files inside stay private to root.
install -d -m 711 "$DATA_DIR"
install -d -m 755 "$INSTALL_DIR" "$INSTALL_DIR/server" \
    "$INSTALL_DIR/server/tunnelgate" "$ETC_DIR" "$REGISTRY_DIR" "$TLSGATE_DIR"
install -m 644 "$ROOT/server/__init__.py" "$INSTALL_DIR/server/__init__.py"
install -m 644 "$ROOT/server/main.py" "$INSTALL_DIR/server/main.py"
install -m 644 "$ROOT/server/tunnelgate/"*.py \
    "$INSTALL_DIR/server/tunnelgate/"
install -m 644 "$ROOT/server/tunnelgate/tlsgate.py" \
    "$TLSGATE_DIR/tlsgate.py"

# Import mode: stop the instance (if it runs here) and place the archive
# data before services are (re)started. Existing instance data is kept
# with a timestamped suffix so a failed migration stays recoverable.
if [ -n "$IMPORT_ARCHIVE" ]; then
    systemctl stop "$INSTANCE" "$INSTANCE-sshd" 2>/dev/null || true
    stamp=$(date +%Y%m%d-%H%M%S)
    for preserved in state.db admin-key; do
        if [ -f "$DATA_DIR/$preserved" ]; then
            cp -p "$DATA_DIR/$preserved" \
                "$DATA_DIR/$preserved.pre-import-$stamp"
            echo "Existing $preserved saved as $preserved.pre-import-$stamp"
        fi
    done
    install -m 600 "$IMPORT_DIR/state.db" "$DATA_DIR/state.db"
    install -m 600 "$IMPORT_DIR/admin-key" "$DATA_DIR/admin-key"
    install -m 600 "$IMPORT_DIR/ssh_host_ed25519_key" \
        "$ETC_DIR/ssh_host_ed25519_key"
    install -m 644 "$IMPORT_DIR/ssh_host_ed25519_key.pub" \
        "$ETC_DIR/ssh_host_ed25519_key.pub"
    IMPORT_PUB=$(cut -d ' ' -f 1,2 "$ETC_DIR/ssh_host_ed25519_key.pub")
    rm -rf "$IMPORT_DIR"
    echo "Restored instance data from $IMPORT_ARCHIVE."
fi

if [ ! -f "$ETC_DIR/ssh_host_ed25519_key" ]; then
    ssh-keygen -q -t ed25519 -N '' -f "$ETC_DIR/ssh_host_ed25519_key"
fi
chmod 600 "$ETC_DIR/ssh_host_ed25519_key"
HOST_KEY=$(ssh-keygen -y -f "$ETC_DIR/ssh_host_ed25519_key" |
    cut -d ' ' -f 1,2)
case "$HOST_KEY" in
    ssh-ed25519\ *) ;;
    *) die "Invalid SSH host key" ;;
esac

# Devices pinned the public host key from the archive, so the imported
# private key must match it exactly.
if [ -n "$IMPORT_ARCHIVE" ] && [ "$HOST_KEY" != "$IMPORT_PUB" ]; then
    die "Archive host key is inconsistent: the private key does not match its public key"
fi

printf '%s\n' "$HOST_KEY" > "$ETC_DIR/ssh_host_ed25519_key.pub"
chmod 644 "$ETC_DIR/ssh_host_ed25519_key.pub"

(
    umask 077
    sed -e "s|@DOMAIN@|$DOMAIN|g" \
        -e "s|@INSTANCE@|$INSTANCE|g" \
        -e "s|@SSH_USER@|$SSH_USER|g" \
        -e "s|@SSH_PORT@|$SSH_PORT|g" \
        -e "s|@HOST_KEY@|$HOST_KEY|g" \
        -e "s|@SSH_HOST_KEY_FILE@|$ETC_DIR/ssh_host_ed25519_key|g" \
        -e "s|@DATA_DIR@|$DATA_DIR|g" \
        -e "s|@PANEL_PORT@|$PANEL_PORT|g" \
        -e "s|@TUNNEL_PORT_FIRST@|$TUNNEL_PORT_FIRST|g" \
        -e "s|@TUNNEL_PORT_LAST@|$TUNNEL_PORT_LAST|g" \
        "$ROOT/deploy/files/server.env.in" > "$ETC_DIR/server.env"
)
chmod 600 "$ETC_DIR/server.env"

sed -e "s|@SSH_PORT@|$SSH_PORT|g" \
    -e "s|@ETC_DIR@|$ETC_DIR|g" \
    -e "s|@PID_FILE@|$PID_FILE|g" \
    -e "s|@DATA_DIR@|$DATA_DIR|g" \
    -e "s|@SSH_USER@|$SSH_USER|g" \
    "$ROOT/deploy/files/sshd_config.in" > "$ETC_DIR/sshd_config"
chmod 644 "$ETC_DIR/sshd_config"

sed -e "s|@INSTANCE@|$INSTANCE|g" \
    -e "s|@ETC_DIR@|$ETC_DIR|g" \
    -e "s|@INSTALL_DIR@|$INSTALL_DIR|g" \
    -e "s|@DATA_DIR@|$DATA_DIR|g" \
    "$ROOT/deploy/files/tunnelgate.service.in" \
    > "/etc/systemd/system/$INSTANCE.service"
sed -e "s|@INSTANCE@|$INSTANCE|g" \
    -e "s|@ETC_DIR@|$ETC_DIR|g" \
    "$ROOT/deploy/files/tunnelgate-sshd.service.in" \
    > "/etc/systemd/system/$INSTANCE-sshd.service"
chmod 644 "/etc/systemd/system/$INSTANCE.service" \
    "/etc/systemd/system/$INSTANCE-sshd.service"
install -m 644 "$ROOT/deploy/files/tunnelgate-tlsgate.service" \
    /etc/systemd/system/tunnelgate-tlsgate.service

install -m 644 "$ROOT/deploy/files/Caddyfile" "$REGISTRY_DIR/Caddyfile"
printf 'import %s\n' "$REGISTRY_DIR/Caddyfile" > "$ETC_DIR/Caddyfile"
chmod 644 "$ETC_DIR/Caddyfile"

CADDY_MATCHER="tg_$(printf '%s' "$INSTANCE" | tr '-' '_')"
cat > "$REGISTRY_DIR/$INSTANCE.caddy" <<EOF
@$CADDY_MATCHER host $DOMAIN *.luci.$DOMAIN
handle @$CADDY_MATCHER {
    reverse_proxy 127.0.0.1:$PANEL_PORT
}
EOF
chmod 644 "$REGISTRY_DIR/$INSTANCE.caddy"

{
    printf 'DOMAIN=%s\n' "$DOMAIN"
    printf 'PORT=%s\n' "$PANEL_PORT"
    printf 'SSH_PORT=%s\n' "$SSH_PORT"
    printf 'SSH_USER=%s\n' "$SSH_USER"
    printf 'TUNNEL_PORT_FIRST=%s\n' "$TUNNEL_PORT_FIRST"
    printf 'TUNNEL_PORT_LAST=%s\n' "$TUNNEL_PORT_LAST"
} > "$REGISTRY_FILE"
chmod 644 "$REGISTRY_FILE"

if [ -f /etc/caddy/Caddyfile ] && [ ! -f /etc/caddy/Caddyfile.tunnelgate-original ]; then
    cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.tunnelgate-original
fi

systemctl daemon-reload
systemctl enable "$INSTANCE" "$INSTANCE-sshd" tunnelgate-tlsgate
systemctl restart "$INSTANCE" "$INSTANCE-sshd" tunnelgate-tlsgate

if [ -n "$IMPORT_ARCHIVE" ]; then
    echo "Configuration imported from $IMPORT_ARCHIVE: devices, admin key and host key restored."
fi
echo "Generated $ETC_DIR/Caddyfile (imports $REGISTRY_DIR/Caddyfile)."
echo "On a dedicated server, install it with:"
echo "  caddy validate --config $ETC_DIR/Caddyfile --adapter caddyfile"
echo "  cp $ETC_DIR/Caddyfile /etc/caddy/Caddyfile"
echo "  systemctl reload caddy"
echo "Admin key: sudo cat $DATA_DIR/admin-key"
echo "Configure DNS $DOMAIN and *.luci.$DOMAIN, then enable the Caddy configuration."
