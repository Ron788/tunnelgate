#!/bin/sh
# Debian/Ubuntu server, dedicated tunnel account and SSH daemon.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ "$#" = 1 ] || { echo "Usage: sh deploy/install.sh panel.example.com"; exit 1; }
DOMAIN=$1
case "$DOMAIN" in ''|*[!a-z0-9.-]*|.*|*.) echo "Invalid domain"; exit 1;; esac
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/server/main.py" ] || exit 1
apt-get update
apt-get install -y python3 openssh-server caddy
id rm-tunnel >/dev/null 2>&1 || useradd --system --home-dir /var/lib/router-manager --shell /usr/sbin/nologin rm-tunnel
# Key-only authentication; avoid a locked account rejecting public-key logins.
usermod -p '*' rm-tunnel
# 711: sshd проверяет authorized_keys от имени rm-tunnel и должен пройти в каталог.
install -d -m 711 /var/lib/router-manager
install -d -m 755 /opt/router-manager /etc/router-manager /run/sshd
install -m 644 "$ROOT/server/main.py" /opt/router-manager/main.py
[ -f /etc/router-manager/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /etc/router-manager/ssh_host_ed25519_key
HOST_KEY=$(cut -d ' ' -f 1,2 /etc/router-manager/ssh_host_ed25519_key.pub)
cat > /etc/router-manager/server.env <<EOF
DOMAIN=$DOMAIN
SSH_USER=rm-tunnel
SSH_PORT=2222
SSH_HOST_KEY="$HOST_KEY"
DATA_DIR=/var/lib/router-manager
EOF
chmod 600 /etc/router-manager/server.env
cat > /etc/router-manager/sshd_config <<EOF
Port 2222
ListenAddress 0.0.0.0
HostKey /etc/router-manager/ssh_host_ed25519_key
PidFile /run/router-manager-sshd.pid
AuthorizedKeysFile /var/lib/router-manager/authorized_keys
StrictModes yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers rm-tunnel
AllowTcpForwarding remote
GatewayPorts no
PermitOpen none
PermitTTY no
X11Forwarding no
AllowAgentForwarding no
PermitTunnel no
MaxSessions 0
ClientAliveInterval 30
ClientAliveCountMax 3
LogLevel VERBOSE
EOF
cat > /etc/systemd/system/router-manager.service <<'EOF'
[Unit]
Description=Router Manager panel
After=network.target
[Service]
EnvironmentFile=/etc/router-manager/server.env
ExecStart=/usr/bin/python3 /opt/router-manager/main.py
Restart=on-failure
RestartSec=3
UMask=0077
ProtectSystem=strict
ReadWritePaths=/var/lib/router-manager
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/router-manager-sshd.service <<'EOF'
[Unit]
Description=Router Manager reverse SSH
After=network.target router-manager.service
[Service]
ExecStartPre=/usr/sbin/sshd -t -f /etc/router-manager/sshd_config
ExecStart=/usr/sbin/sshd -D -e -f /etc/router-manager/sshd_config
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
# Do not overwrite an existing Caddy configuration.
cat > /etc/router-manager/Caddyfile <<EOF
{
    on_demand_tls {
        ask http://127.0.0.1:8080/tls-allow
    }
}
https:// {
    tls {
        on_demand
    }
    reverse_proxy 127.0.0.1:8080
}
EOF
if [ ! -f /etc/caddy/Caddyfile.router-manager-original ]; then
    cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.router-manager-original
fi
echo "Generated /etc/router-manager/Caddyfile."
echo "On a dedicated server, install it with:"
echo "  cp /etc/router-manager/Caddyfile /etc/caddy/Caddyfile"
echo "  systemctl reload caddy"
systemctl daemon-reload
systemctl enable --now router-manager router-manager-sshd
echo "Admin key: sudo cat /var/lib/router-manager/admin-key"
echo "Configure DNS $DOMAIN and *.luci.$DOMAIN, then enable the Caddy configuration."
