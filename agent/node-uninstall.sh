#!/bin/bash
# Removes the VPanel node agent from this server.
[ "$(id -u)" = 0 ] || { echo "Please run as root"; exit 1; }
systemctl disable --now vpanel-agent 2>/dev/null
rm -f /etc/systemd/system/vpanel-agent.service
systemctl daemon-reload 2>/dev/null
pkill -f /opt/vpanel-agent/agent.py 2>/dev/null
crontab -l 2>/dev/null | grep -v vpanel-agent | crontab - 2>/dev/null
rm -rf /opt/vpanel-agent /etc/vpanel-agent.json /var/log/vpanel-agent.log
echo "VPanel agent removed."
