#!/bin/bash
# VPanel node installer. Served by your panel with URL and TOKEN filled in.
set -e
URL='__URL__'
TOKEN='__TOKEN__'

[ "$(id -u)" = 0 ] || { echo "Please run as root (use: sudo bash)"; exit 1; }
echo "==> Installing VPanel node agent"

if ! command -v python3 >/dev/null 2>&1; then
  echo "==> Installing python3"
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq python3
  elif command -v dnf >/dev/null; then dnf install -y -q python3
  elif command -v yum >/dev/null; then yum install -y -q python3
  elif command -v apk >/dev/null; then apk add --quiet python3
  else echo "Install python3 manually and run this again"; exit 1; fi
fi

mkdir -p /opt/vpanel-agent
curl -fsSL "$URL/agent/agent.py" -o /opt/vpanel-agent/agent.py
printf '{"url":"%s","token":"%s"}\n' "$URL" "$TOKEN" > /etc/vpanel-agent.json
chmod 600 /etc/vpanel-agent.json

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/vpanel-agent.service <<EOF
[Unit]
Description=VPanel node agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/env python3 /opt/vpanel-agent/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now vpanel-agent >/dev/null 2>&1
  systemctl restart vpanel-agent
else
  echo "==> No systemd found, starting in background (and on reboot via cron)"
  pkill -f /opt/vpanel-agent/agent.py 2>/dev/null || true
  nohup python3 /opt/vpanel-agent/agent.py >/var/log/vpanel-agent.log 2>&1 &
  ( crontab -l 2>/dev/null | grep -v vpanel-agent; echo "@reboot nohup python3 /opt/vpanel-agent/agent.py >/var/log/vpanel-agent.log 2>&1 &" ) | crontab -
fi

echo "==> Done. This node should show as Online in your panel within a few seconds."
