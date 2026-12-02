#!/usr/bin/env bash
# Private Caller: your own TURN relay (coturn) for the SIM-phone link.
# Run on any small Ubuntu/Debian VPS (1 vCPU / 512 MB is plenty for 1-2 calls):
#   curl -fsSL https://raw.githubusercontent.com/babarmehboobali/private-caller-server/main/turn-setup.sh | sudo bash
# Then set the 3 printed values on Render (Environment): TURN_URLS, TURN_USERNAME, TURN_CREDENTIAL.
# Why: the two phones talk directly (peer-to-peer). On Wi-Fi that usually just works with STUN.
# On mobile data / strict NAT a TURN relay carries the audio instead. Voice uses ~40 kbit/s per call.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq coturn curl openssl >/dev/null
IP=$(curl -fsS https://api.ipify.org || hostname -I | awk '{print $1}')
USER_NAME=pc$(openssl rand -hex 3)
PASS=$(openssl rand -hex 16)
cat > /etc/turnserver.conf <<CONF
listening-port=3478
fingerprint
lt-cred-mech
user=${USER_NAME}:${PASS}
realm=privatecaller
external-ip=${IP}
min-port=49160
max-port=49260
no-multicast-peers
no-cli
no-tlsv1
no-tlsv1_1
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
total-quota=20
stale-nonce=600
CONF
sed -i 's/^#\?TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn 2>/dev/null || true
if command -v ufw >/dev/null && ufw status | grep -q active; then
  ufw allow 3478/udp; ufw allow 3478/tcp; ufw allow 49160:49260/udp
fi
systemctl enable coturn >/dev/null 2>&1 || true
systemctl restart coturn
echo
echo "TURN relay is running. Put these on Render > private-caller-server > Environment:"
echo "  TURN_URLS=turn:${IP}:3478?transport=udp,turn:${IP}:3478?transport=tcp"
echo "  TURN_USERNAME=${USER_NAME}"
echo "  TURN_CREDENTIAL=${PASS}"
echo "(Open UDP 3478 + 49160-49260 and TCP 3478 in your VPS provider's firewall too.)"
