#!/bin/bash
# One-paste setup for an Ubuntu/Debian VPS (e.g. Hostinger VPS browser terminal), run as root:
#   bash <(curl -fsSL https://raw.githubusercontent.com/babarmehboobali/private-caller-server/main/vps-setup.sh)
# Installs Node.js + cloudflared, downloads this server, asks for your settings once,
# and runs it as a service that starts on boot. Run again any time to update.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root (or prefix with sudo)."; exit 1; }
APP=/opt/private-caller; NODE_VER=v22.12.0
case "$(uname -m)" in x86_64) A=x64; C=amd64 ;; aarch64|arm64) A=arm64; C=arm64 ;; *) echo "Unsupported CPU"; exit 1 ;; esac

if ! /opt/node/bin/node -v >/dev/null 2>&1; then
  echo "Installing Node.js..."
  mkdir -p /opt/node
  curl -fsSL "https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-$A.tar.gz" | tar -xz -C /opt/node --strip-components 1
fi
if ! command -v cloudflared >/dev/null; then
  echo "Installing cloudflared..."
  curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$C" -o /usr/local/bin/cloudflared
  chmod +x /usr/local/bin/cloudflared
fi

echo "Downloading server..."
mkdir -p "$APP"
for f in server.js laptop.mjs package.json; do
  curl -fsSL "https://raw.githubusercontent.com/babarmehboobali/private-caller-server/main/$f" -o "$APP/$f"
done

if [ ! -s "$APP/.env" ]; then
  echo; echo "First-time setup: copy each value from Render -> your service -> Environment."
  echo "Paste, then press Enter. Hidden values don't show while you paste."
  ask() { local v; if [ "$2" = hide ]; then read -r -s -p "$1: " v </dev/tty; echo >&2; else read -r -p "$1: " v </dev/tty; fi; printf '%s' "$v"; }
  K1=$(ask "TELNYX_API_KEY (hidden)" hide); K2=$(ask "TELNYX_CONNECTION_ID")
  K3=$(ask "TELNYX_NUMBER (e.g. +1...)");   K4=$(ask "APP_TOKEN (hidden)" hide)
  K5=$(ask "ALLOWED_CALLBACKS (your phone, e.g. +92...)"); K6=$(ask "TELNYX_PUBLIC_KEY (Enter to skip)")
  umask 077
  printf 'TELNYX_API_KEY=%s\nTELNYX_CONNECTION_ID=%s\nTELNYX_NUMBER=%s\nAPP_TOKEN=%s\nALLOWED_CALLBACKS=%s\nTELNYX_PUBLIC_KEY=%s\nPORT=8080\n' \
    "$K1" "$K2" "$K3" "$K4" "$K5" "$K6" > "$APP/.env"
fi

cat > /etc/systemd/system/private-caller.service <<UNIT
[Unit]
Description=Private Caller server (Cloudflare tunnel)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$APP
Environment=PATH=/opt/node/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/opt/node/bin/node laptop.mjs
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable private-caller >/dev/null 2>&1
systemctl restart private-caller

echo "Starting..."
for i in $(seq 1 45); do
  URL=$(journalctl -u private-caller --since "-2min" --no-pager -o cat 2>/dev/null | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -1 || true)
  [ -n "$URL" ] && break; sleep 2
done
echo; journalctl -u private-caller --since "-2min" --no-pager -o cat | grep -E "Telnyx|Missing|error|failed" | tail -5 || true
if [ -n "${URL:-}" ]; then
  echo; echo "=============================================="
  echo "  Server URL for the app:  $URL"
  echo "=============================================="
  echo "Put it in the app: Settings -> Server URL. The Telnyx webhook is set automatically."
else
  echo "Could not get the address yet. See the log with:  journalctl -u private-caller -n 30"
fi
echo "Show the address again any time:  journalctl -u private-caller -o cat | grep 'Server URL' | tail -1"
