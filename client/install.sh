#!/bin/sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ "$#" = 2 ] || { echo "Usage: sh install.sh https://panel.example.com TOKEN"; exit 1; }
case "$1" in https://*) ;; *) echo "HTTPS required"; exit 1;; esac
cd "$(dirname "$0")"
[ -f router-manager.init ] && [ -f tunnel.sh ] || { echo "Copy entire client directory first"; exit 1; }
opkg update
opkg install openssh-client openssh-keygen curl ca-bundle
mkdir -p /etc/router-manager
chmod 700 /etc/router-manager
[ ! -f /etc/router-manager/config ] || { echo "Already enrolled. Preserve existing credentials."; exit 1; }
[ -f /etc/router-manager/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f /etc/router-manager/id_ed25519
PUB=$(cat /etc/router-manager/id_ed25519.pub)
. /usr/share/libubox/jshn.sh
json_init
json_add_string token "$2"
json_add_string public_key "$PUB"
RESPONSE=$(json_dump | curl --fail --silent --show-error --connect-timeout 15 --max-time 60 -H 'Content-Type: application/json' --data-binary @- "$1/api/enroll")
json_load "$RESPONSE"
json_get_var HOST host
json_get_var PORT port
json_get_var USER user
json_get_var SSH_PORT ssh_port
json_get_var LUCI_PORT luci_port
json_get_var HOST_KEY host_key
case "$HOST" in ''|*[!a-zA-Z0-9.-]*) echo "Invalid SSH hostname"; exit 1;; esac
case "$USER" in ''|*[!a-zA-Z0-9_-]*) exit 1;; esac
for p in "$PORT" "$SSH_PORT" "$LUCI_PORT"; do
    case "$p" in ''|*[!0-9]*) exit 1;; esac
    [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || exit 1
done
umask 077
printf 'HOST=%s\nPORT=%s\nUSER=%s\nSSH_PORT=%s\nLUCI_PORT=%s\n' "$HOST" "$PORT" "$USER" "$SSH_PORT" "$LUCI_PORT" > /etc/router-manager/config
printf '[%s]:%s %s\n%s %s\n' "$HOST" "$PORT" "$HOST_KEY" "$HOST" "$HOST_KEY" > /etc/router-manager/known_hosts
cp tunnel.sh /etc/router-manager/tunnel.sh
chmod 700 /etc/router-manager/tunnel.sh
cp router-manager.init /etc/init.d/router-manager
chmod 755 /etc/init.d/router-manager
/etc/init.d/router-manager enable
/etc/init.d/router-manager restart
echo "Installed. Check logread -e router-manager"
