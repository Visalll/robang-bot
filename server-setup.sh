#!/bin/bash
# Runs ON THE SERVER (Ubuntu 24.04) as root. deploy.command calls it for you.
# Safe to run again: it's also how updates are applied.
set -e
APP=/opt/robang
cd "$APP"

echo "== Installing system packages (first time takes a minute) =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3-venv ufw >/dev/null

# Only SSH in; the bot itself only makes outgoing connections to Telegram.
ufw allow OpenSSH >/dev/null && ufw --force enable >/dev/null

id robang >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$APP" --shell /usr/sbin/nologin robang

echo "== Installing Python packages =="
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
.venv/bin/python test_checker.py | tail -1

if ! grep -q '^BOT_TOKEN=' .env 2>/dev/null; then
  read -s -p "Paste your bot token from @BotFather: " T; echo
  echo "BOT_TOKEN=$T" > .env
fi
chmod 600 .env
chown -R robang:robang "$APP"

cat > /etc/systemd/system/robang.service <<UNIT
[Unit]
Description=Robang Telegram file checker
After=network-online.target
Wants=network-online.target

[Service]
User=robang
WorkingDirectory=$APP
EnvironmentFile=$APP/.env
ExecStart=$APP/.venv/bin/python bot.py
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$APP

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable robang >/dev/null 2>&1
systemctl restart robang
sleep 3
if systemctl is-active --quiet robang; then
  echo "== Robang is running on the server =="
else
  echo "!! Robang didn't start. Last log lines:"
  journalctl -u robang -n 20 --no-pager
  exit 1
fi
