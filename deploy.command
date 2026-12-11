#!/bin/bash
# Double-click to copy Robang to your server and (re)start it there.
# Use it the first time, and again whenever the bot's code changes.
cd "$(dirname "$0")" || exit 1
pause() { read -p "Press Enter to close."; }

if [ -f .server ]; then
  IP=$(cat .server)
else
  read -p "Your server's IP address: " IP
  echo "$IP" > .server
fi

# Ask for the server password once and reuse the connection.
SSH_OPTS="-o ControlMaster=auto -o ControlPath=/tmp/robang-ssh-%r@%h -o ControlPersist=120"

echo "Copying Robang to $IP ..."
rsync -az -e "ssh $SSH_OPTS" \
  --exclude .venv --exclude .tools --exclude __pycache__ \
  --exclude '*.command' --exclude .server --exclude 'stats.json*' --exclude .git \
  ./ "root@$IP:/opt/robang/" || { echo "Copy failed."; pause; exit 1; }

ssh -t $SSH_OPTS "root@$IP" 'bash /opt/robang/server-setup.sh' || { pause; exit 1; }

echo ""
echo "Done. Robang now runs 24/7 on your server."
echo "Don't use start.command on this Mac any more: two copies would clash."
pause
