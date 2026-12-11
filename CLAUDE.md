# Robang (របាំង) — Telegram safety bot

Robang protects Telegram users in Cambodia from the account-takeover wave of late 2026:
programs disguised as documents, fake Telegram login pages, and login QR codes.
Owner: Sumack. Bot: @Robang_KH_bot. Repo: https://github.com/Visalll/robang-bot

## What it does
- **Files**: detects what a file really is (name + magic bytes): programs/scripts disguised
  as documents, double extensions, hidden right-to-left characters, APKs, macros, HTML/SVG
  pages (danger if they contain a password box), and the same checks inside zip/rar archives.
- **Links**: fake Telegram domains, lookalikes (teIegram, te1egram, punycode), `tg-` names,
  raw IPs, shorteners, telegra.ph, bait words in the domain, the `@` trick, hidden links
  (text shows one address, opens another), `tg://login` links. Also links inside .txt/.html.
- **QR codes** in photos (OpenCV): flags Telegram login QR codes.
- Works in: the private chat with Robang, groups, and users' private chats via
  Telegram Business ("Secretary Mode" in BotFather) connections.

## Files
- `bot.py`: Telegram handlers (aiogram 3), message text and formatting
- `checker.py`: file checks (pure functions, no network)
- `links.py`: link checks (pure functions, no network)
- `qr.py`: QR reading (optional; skipped if OpenCV is missing)
- `stats.py`: counters in `stats.json` (numbers only)
- `test_checker.py`: tests with harmless fake samples; `test_links.txt`: safe test links
- `start.command`: run locally on the Mac (Python 3.12 via uv; keeps Mac awake; auto-restart)
- `deploy.command` + `server-setup.sh`: copy to the DigitalOcean server (Singapore,
  Ubuntu 24.04) and run it as the `robang` systemd service
- `logs.command`: show recent server log lines (timings, errors)

## Commands
- Tests: `.venv/bin/python test_checker.py` (must print "all passed")
- Deploy: the user double-clicks `deploy.command` (asks for the server root password).
  Code changes only go live after a deploy.
- Server logs: `ssh root@$(cat .server) 'journalctl -u robang -n 50 --no-pager'`

## Rules — do not break these
- **Never commit or print secrets.** `.env` (BOT_TOKEN, OWNER_ID), `.server`, `stats.json`
  are gitignored. Never read `.env` aloud or paste the token anywhere.
- **Never save user files or message text.** Files are checked in memory and dropped.
  Logs hold only levels, counts and timings: no names, no file names, no text.
- **Never open or fetch links.** Check the address only. Show links defanged
  (`example[.]com`) so they can't be tapped.
- Only one copy of the bot may run at a time (the server). Don't start it locally
  while the server is live.
- Python 3.11.5 (Anaconda) breaks current aiogram; always use the project `.venv` (3.12).

## Noise policy (decided with the user)
- Private chat with Robang: always reply (green included).
- Groups: files reply on ⚠️ and ⛔️; links/QR reply on ⛔️ only. Skip group messages
  sent before the bot started.
- Business (protected private chats): warn the owner privately, never in the chat.
  Files on ⚠️/⛔️, links/QR on ⛔️ only. Ignore messages the owner sends.
  Warnings lead with the action and sender: "⛔️ កុំបើកឯកសារពី {name}!" and tell them
  the sender may be hacked, so call instead of replying.
- Green replies are short; details sit in a collapsed `<blockquote expandable>`.

## Khmer text rules (the user reviews all Khmer; ask before changing approved lines)
- Khmer first, English second, in every message.
- "Link" (capital L, English word) instead of តំណ, with spaces around it in Khmer text.
- Keep technical terms in English where people see them in apps: session, Settings → Devices,
  Two-Step Verification, Enable Content, macro, script, QR code, forward.
- Approved wording to keep exactly: "កុំបើក បើប្រភពមិនច្បាស់។",
  "សូមចុចតែ Link ដែលមានប្រភពច្បាស់លាស់", "📷 រូបនេះគ្មាន QR code ឬ Link នៅក្នុងទេ។",
  "ជាឯកសារអក្សរធម្មតា — វាមិនអាចតម្លើងកម្មវិធីបានទេ ទោះឈ្មោះរបស់វាថាយ៉ាងណាក៏ដោយ។"
- When adding new Khmer lines, list them numbered (Khmer | English) for the user to check.

## Ideas not built yet
- Add "set a local passcode in Telegram Desktop" to the danger footer (stops stolen
  `tdata` sessions being reused).
- SSH-key login + fail2ban on the server (currently root password login).
- `/sample`: opt-in saving of submitted malware, zipped with password `infected`.
- Domain age check via RDAP; lookalikes of Cambodian banks (confirm official domains first).
- Link-check tests in `test_checker.py`; group admin alert; monthly business report.
