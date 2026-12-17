#!/bin/sh
# Install Tunnelgate on Debian/Ubuntu with systemd and Caddy.
set -eu

die() {
    echo "deploy: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || die "Run as root"
[ "$#" = 1 ] || die "Usage: sh deploy/install.sh panel.example.com"

DOMAIN=$1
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

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/server/main.py" ] || die "server/main.py not found"
[ -d "$ROOT/server/tunnelgate" ] || die "server/tunnelgate not found"
[ -d "$ROOT/deploy/files" ] || die "deploy/files not found"

apt-get update
apt-get install -y python3 openssh-server caddy

if ! id tg-tunnel >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/tunnelgate \
        --shell /usr/sbin/nologin tg-tunnel
fi
# Key-only authentication; a locked password field can reject public-key logins.
usermod -p '*' tg-tunnel

# 711: sshd checks authorized_keys as tg-tunnel and must be able to traverse
# the directory, while the files inside stay private to root.
install -d -m 711 /var/lib/tunnelgate
install -d -m 755 /opt/tunnelgate /opt/tunnelgate/server \
    /opt/tunnelgate/server/tunnelgate /etc/tunnelgate
install -m 644 "$ROOT/server/__init__.py" /opt/tunnelgate/server/__init__.py
install -m 644 "$ROOT/server/main.py" /opt/tunnelgate/server/main.py
install -m 644 "$ROOT/server/tunnelgate/"*.py \
    /opt/tunnelgate/server/tunnelgate/

if [ ! -f /etc/tunnelgate/ssh_host_ed25519_key ]; then
    ssh-keygen -q -t ed25519 -N '' -f /etc/tunnelgate/ssh_host_ed25519_key
fi
chmod 600 /etc/tunnelgate/ssh_host_ed25519_key
HOST_KEY=$(ssh-keygen -y -f /etc/tunnelgate/ssh_host_ed25519_key | cut -d ' ' -f 1,2)
case "$HOST_KEY" in
    ssh-ed25519\ *) ;;
    *) die "Invalid SSH host key" ;;
esac
printf '%s\n' "$HOST_KEY" > /etc/tunnelgate/ssh_host_ed25519_key.pub
chmod 644 /etc/tunnelgate/ssh_host_ed25519_key.pub

(
    umask 077
    sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@HOST_KEY@|$HOST_KEY|g" \
        "$ROOT/deploy/files/server.env.in" > /etc/tunnelgate/server.env
)
chmod 600 /etc/tunnelgate/server.env

install -m 644 "$ROOT/deploy/files/sshd_config" \
    /etc/tunnelgate/sshd_config
install -m 644 "$ROOT/deploy/files/tunnelgate.service" \
    /etc/systemd/system/tunnelgate.service
install -m 644 "$ROOT/deploy/files/tunnelgate-sshd.service" \
    /etc/systemd/system/tunnelgate-sshd.service
install -m 644 "$ROOT/deploy/files/Caddyfile" /etc/tunnelgate/Caddyfile

if [ -f /etc/caddy/Caddyfile ] && [ ! -f /etc/caddy/Caddyfile.tunnelgate-original ]; then
    cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.tunnelgate-original
fi

systemctl daemon-reload
systemctl enable tunnelgate tunnelgate-sshd
systemctl restart tunnelgate tunnelgate-sshd

echo "Generated /etc/tunnelgate/Caddyfile."
echo "On a dedicated server, install it with:"
echo "  caddy validate --config /etc/tunnelgate/Caddyfile --adapter caddyfile"
echo "  cp /etc/tunnelgate/Caddyfile /etc/caddy/Caddyfile"
echo "  systemctl reload caddy"
echo "Admin key: sudo cat /var/lib/tunnelgate/admin-key"
echo "Configure DNS $DOMAIN and *.luci.$DOMAIN, then enable the Caddy configuration."
