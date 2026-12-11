#!/bin/bash
# Double-click to see Robang's latest log lines from the server.
cd "$(dirname "$0")" || exit 1
IP=$(cat .server 2>/dev/null) || { echo "No server set up yet (run deploy.command first)."; read -p "Press Enter to close."; exit 1; }
echo "Latest Robang timing on $IP:"
echo ""
ssh "root@$IP" 'journalctl -u robang --since "1 hour ago" --no-pager -o cat | grep -E "timing|ERROR|checked file" | tail -n 20'
echo ""
read -p "Press Enter to close."
