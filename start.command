#!/bin/bash
# Double-click this file to set up (first time only) and start Robang.
cd "$(dirname "$0")" || exit 1
pause() { read -p "Press Enter to close."; }

if [ -f .server ]; then
  echo "Robang already runs on your server ($(cat .server))."
  echo "Running it here too would make the two copies clash."
  read -p "Start it on this Mac anyway? (y/n) " GO
  [ "$GO" = "y" ] || exit 0
fi

ready() {
  [ -x .venv/bin/python ] &&
  .venv/bin/python -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null &&
  .venv/bin/python -c 'import aiogram, rarfile' 2>/dev/null
}

if ! ready; then
  echo "Setting up Robang (first time only, about a minute)..."
  if [ ! -x .tools/bin/uv ]; then
    python3 -m venv .tools && .tools/bin/pip install -q uv ||
      { echo "Couldn't install the setup tool."; pause; exit 1; }
  fi
  rm -rf .venv
  .tools/bin/uv venv -q --python 3.12 .venv ||
    { echo "Couldn't get Python 3.12."; pause; exit 1; }
  .tools/bin/uv pip install -q --python .venv/bin/python -r requirements.txt ||
    { echo "Couldn't install the bot's packages."; pause; exit 1; }
  echo "Setup done."
fi

.venv/bin/python test_checker.py | tail -1

set -a; [ -f .env ] && source .env; set +a  # loads BOT_TOKEN, OWNER_ID
if [ -z "$BOT_TOKEN" ]; then
  read -s -p "Paste your bot token from @BotFather (it stays hidden), then press Enter: " BOT_TOKEN; echo
  read -p "Save the token on this Mac so you don't need to paste it again? (y/n) " SAVE
  if [ "$SAVE" = "y" ]; then
    printf 'BOT_TOKEN=%q\n' "$BOT_TOKEN" > .env
    chmod 600 .env
    echo "Saved to .env (this file is never uploaded to GitHub)."
  fi
fi
export BOT_TOKEN

echo ""
echo "Robang is running. Leave this window open. Close it or press Ctrl+C to stop the bot."
echo "Your Mac won't go to sleep while this window is open (keep it plugged in, lid open)."
trap 'echo; echo "Robang stopped."; exit 0' INT
while true; do
  # caffeinate keeps the Mac awake while the bot runs
  caffeinate -is .venv/bin/python bot.py
  echo "Robang stopped unexpectedly. Restarting in 10 seconds... (close this window to stop it)"
  sleep 10
done
