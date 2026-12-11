# Robang (របាំង) — Telegram file checker bot

Forward a file to the bot and it tells you, in Khmer and English, whether it's a real
document or a program pretending to be one. In a group, it checks every file posted and
only replies when something looks wrong.

It catches the tricks used in the 2026 Telegram attacks in Cambodia:
- Programs and scripts: `.exe .scr .msi .bat .vbs .ps1 .hta .lnk` and others
- Double extensions: `ឯកសារ.pdf.exe`, `invoice.pdf        .exe`
- Hidden right-to-left characters that make `fdp.exe` display as `exe.pdf`
- A program renamed to `.pdf` or `.docx` (checked from the file's first bytes)
- Android apps (APK) renamed to look like documents
- Office files with macros
- Web page files (`.html`, `.svg`) that can show a fake login page; a danger if they contain a password box
- The same checks inside `.zip` files (two levels deep), plus names inside `.rar` files
- Password-protected archives, which are flagged as a warning

It does **not** scan for known viruses. It checks what a file *is*, not whether it's
infected. A real PDF or Word file with an exploit inside will pass, so the bot never says
"safe", only "nothing suspicious found".

## Setup (about 10 minutes)

1. In Telegram, open **@BotFather** → `/newbot` → pick a name → copy the token.
2. To use it in groups: in @BotFather → `/setprivacy` → choose your bot → **Disable**.
   (Otherwise bots can't see files in groups.)
3. Install and run (Python 3.10+):

```bash
pip install -r requirements.txt
python test_checker.py              # should print "all passed"
BOT_TOKEN=123456:your-token python bot.py
```

On Windows PowerShell: `$env:BOT_TOKEN="123456:your-token"; python bot.py`

Optional: `AUTO_DELETE=1` makes the bot delete dangerous files in groups. The bot must be
a group admin with "Delete messages" permission.

## Notes

- Files are read into memory and dropped after the check. Nothing is saved or sent anywhere.
  Logs record only the verdict, not file names.
- Bots on Telegram's normal Bot API can't download files over 20 MB. For those, the bot
  checks only the name and says so. Malicious files are almost always small.
- Have a native speaker check the Khmer wording in `checker.py` and `bot.py`.

## Files

- `checker.py`: all the checks, no Telegram code (easy to test)
- `bot.py`: the Telegram part
- `test_checker.py`: tests using harmless fake files

## Run it 24/7 on a server

1. Rent a small Ubuntu 24.04 server (1 GB RAM is plenty), ideally in Singapore.
2. Double-click `deploy.command`. Enter the server's IP and root password when asked.
3. Stop using `start.command` on your Mac. Only one copy of the bot can run at a time.

To update the server after changing the code, double-click `deploy.command` again.

Useful commands on the server (`ssh root@your-ip`):
- `systemctl status robang`: is it running?
- `journalctl -u robang -f`: live logs (Ctrl+C to exit)
- `systemctl restart robang`: restart it
