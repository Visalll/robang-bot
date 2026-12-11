"""Robang (របាំង) — Telegram file-checker bot.

Private chat: forward any file, get a verdict in Khmer and English.
Groups: checks every file posted and only speaks up when something looks wrong.

Files are downloaded into memory, checked, and dropped. Nothing is saved to disk
and nothing is sent to any other service.

Run:  BOT_TOKEN=123:abc python bot.py
"""
from __future__ import annotations

import asyncio
import html
import io
import time
import logging
import os
from datetime import datetime, timedelta, timezone

from aiogram import Bot, Dispatcher, F
from aiogram.enums import ChatType, ParseMode
from aiogram.filters import Command, CommandStart
from aiogram.types import BusinessConnection, Message

from checker import DANGER, OK, WARN, Result, check_file, safe_name
from links import LinkResult, check_links, defang, extract_urls
from qr import read_qr
from stats import Stats

TOKEN = os.environ["BOT_TOKEN"]
# Set AUTO_DELETE=1 to delete dangerous files in groups (the bot must be an admin
# with permission to delete messages).
AUTO_DELETE = os.environ.get("AUTO_DELETE") == "1"
# Your own Telegram user ID. /stats in your private chat with the bot then shows totals
# for every chat. Send /stats once to see your ID.
OWNER_ID = int(os.environ.get("OWNER_ID") or 0)
MAX_DOWNLOAD = 20 * 1024 * 1024  # Telegram's limit for bots on the normal Bot API

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("filechecker")

bot = Bot(TOKEN)
dp = Dispatcher()
stats = Stats()
# Group messages sent before the bot started (e.g. while your laptop was closed) are
# skipped, so Robang never goes back over old files.
STARTED_AT = datetime.now(timezone.utc)

WELCOME = (
    "សួស្តី! ខ្ញុំជា Robang (របាំង) 🛡️\n"
    "សូម forward ឯកសារមកខ្ញុំ ខ្ញុំនឹងពិនិត្យថាវាជាឯកសារពិត "
    "ឬជាកម្មវិធីដែលក្លែងខ្លួនជាឯកសារ។\n"
    "ឯកសាររបស់អ្នកមិនត្រូវបានរក្សាទុកទេ។\n"
    "អ្នកក៏អាចផ្ញើ Link ឬរូប QR code មកខ្ញុំដើម្បីពិនិត្យផងដែរ។\n\n"
    "Hi, I'm Robang 🛡️ Forward me any file and I'll check whether it's a real document "
    "or a program pretending to be one.\n"
    "Your files are never saved.\n\n"
    "👥 Add me to a group and I'll warn everyone when a dangerous file is posted.\n"
    "🔗 You can also send me a link, or a photo of a QR code, to check it.\n"
    "🛡️ /protect — check files and links in your private chats automatically"
)

HEADLINES = {
    DANGER: (
        "⛔️ <b>គ្រោះថ្នាក់ — កុំបើក!</b>\n"
        "<b>DANGER — do not open!</b>\n\n"
        "ឯកសារនេះអាចលួចគណនីរបស់អ្នក។\n"
        "This file can steal your accounts."
    ),
    WARN: (
        "⚠️ <b>សូមប្រុងប្រយ័ត្ន</b>\n"
        "<b>Be careful</b>\n\n"
        "កុំបើក បើប្រភពមិនច្បាស់។\n"
        "Don't open it unless you're sure who sent it."
    ),
    OK: (
        "✅ <b>មិនឃើញអ្វីគួរឱ្យសង្ស័យទេ</b>\n"
        "<b>Nothing suspicious found</b>"
    ),
}

LINKS_IN_FILE = (
    "⛔️ <b>កុំចុច Link ក្នុងឯកសារនេះ!</b>\n"
    "<b>Do not open the links in this file!</b>\n\n"
    "Telegram មិនដែលសុំឱ្យអ្នកវាយលេខកូដ ឬពាក្យសម្ងាត់នៅលើគេហទំព័រទេ។\n"
    "Telegram never asks you to type your code or password on a website."
)
DETAILS_LABEL = "🔎 ព័ត៌មានលម្អិត / Details"
OK_FOOTER = (
    "ការពិនិត្យនេះមិនអាចចាប់បានគ្រប់យ៉ាងទេ។ សូមបើកតែឯកសារពីអ្នកដែលអ្នកទុកចិត្ត។\n"
    "This check can't catch everything. Only open files from people you trust."
)
DANGER_FOOTER = (
    "បើអ្នកបានបើក ឬវាយអ្វីមួយចូលរួចហើយ៖ បញ្ចប់ session ដែលមិនស្គាល់ក្នុង Telegram "
    "(Settings → Devices) ហើយប្តូរពាក្យសម្ងាត់ Two-Step Verification។\n"
    "If you already opened it or typed anything into it: end unknown sessions in Telegram "
    "(Settings → Devices) and change your Two-Step Verification password."
)
NAME_ONLY_NOTE = (
    "ℹ️ ឯកសារធំជាង 20MB — បានពិនិត្យតែឈ្មោះប៉ុណ្ណោះ។\n"
    "File is over 20MB, so only its name was checked."
)
MAX_FILES_LISTED = 8
MAX_DETAILS_CHARS = 3000  # Telegram messages max out at 4096 characters


def format_result(name: str, r: Result, headline: str | None = None) -> str:
    """Short verdict on top; everything else inside a collapsed quote."""
    q = html.escape
    if r.level == OK:
        # Keep the all-clear short: verdict, plus the caveat folded away.
        note = OK_FOOTER if r.contents_checked else f"{NAME_ONLY_NOTE}\n\n{OK_FOOTER}"
        if r.kind_en:
            note = f"📄 {r.kind_km}\n{r.kind_en}\n\n{note}"
        return f"{HEADLINES[OK]}\n<blockquote expandable>{note}</blockquote>"

    details = [DETAILS_LABEL, "", f"📄 {q(safe_name(name, 60))}"]

    # Group findings by file, keeping the order they were found in.
    groups: dict[str, list] = {}
    for f in r.findings:
        groups.setdefault(f.path, []).append(f)
    for i, (path, items) in enumerate(groups.items()):
        if i == MAX_FILES_LISTED:
            details.append(f"\n… +{len(groups) - i} ឯកសារទៀត / more files")
            break
        details.append("")
        if path:
            details.append(q(path) if path.startswith("🔗") else f"📦 {q(safe_name(path, 60))}")
        for f in items:
            details.append(f"• {q(f.km)}\n   {q(f.en)}")

    if not r.contents_checked:
        details += ["", NAME_ONLY_NOTE]
    details += ["", DANGER_FOOTER if r.level == DANGER else OK_FOOTER]

    body = "\n".join(details)
    if len(body) > MAX_DETAILS_CHARS:
        body = body[:MAX_DETAILS_CHARS]
        if body.rfind("&") > body.rfind(";"):   # don't cut an HTML entity in half
            body = body[: body.rfind("&")]
        body += "…"
    if headline is None and r.level == DANGER and all(
            "🔗" in f.path for f in r.findings if f.level == DANGER):
        headline = LINKS_IN_FILE   # the file is harmless; the links inside it aren't
    return f"{headline or HEADLINES[r.level]}\n\n<blockquote expandable>{body}</blockquote>"


@dp.message(CommandStart())
@dp.message(Command("help"))
async def on_start(message: Message) -> None:
    await message.answer(WELCOME)


def _counts(c: dict) -> str:
    return (
        f"📄 ឯកសារបានពិនិត្យ / Files checked: <b>{c['checked']}</b>\n"
        f"⛔️ គ្រោះថ្នាក់ / Dangerous: <b>{c['danger']}</b>\n"
        f"⚠️ ប្រុងប្រយ័ត្ន / Warnings: <b>{c['warn']}</b>"
    )


@dp.message(Command("stats"))
async def on_stats(message: Message) -> None:
    private = message.chat.type == ChatType.PRIVATE
    user_id = message.from_user.id if message.from_user else 0
    q = html.escape

    if private and OWNER_ID and user_id == OWNER_ID:
        groups = stats.groups()
        lines = [
            f"📊 <b>Robang — all chats</b> (since {stats.data['since']})",
            "",
            _counts(stats.data["total"]),
            "",
            f"👥 Groups: {len(groups)}   👤 Private chats: {stats.private_count()}   "
            f"🛡️ Protected accounts: {stats.business_count()}",
        ]
        if groups:
            lines += ["", "<b>Top groups</b>"]
            for g in groups[:10]:
                lines.append(
                    f"• {q(g.get('title', 'group'))}: {g['checked']} checked, "
                    f"{g['danger']} dangerous, {g['warn']} warnings"
                )
        await message.answer("\n".join(lines), parse_mode=ParseMode.HTML)
        return

    c = stats.chat(message.chat.id)
    where = "ក្រុមនេះ / This group" if not private else "របស់អ្នក / Yours"
    if not c:
        text = f"📊 {where}\nមិនទាន់មានឯកសារត្រូវបានពិនិត្យទេ។\nNo files checked yet."
    else:
        text = f"📊 <b>{where}</b> (since {c['since']})\n\n{_counts(c)}"
    if private:
        text += f"\n\n🆔 Your Telegram ID: <code>{user_id}</code>"
    await message.answer(text, parse_mode=ParseMode.HTML)


# ---- Links and QR codes -------------------------------------------------------
# Robang only reads link addresses. It never opens or visits them.

LINK_HEADLINES = {
    DANGER: (
        "⛔️ <b>កុំចុច Link នេះ!</b>\n"
        "<b>Do not open this link!</b>\n\n"
        "Telegram មិនដែលសុំឱ្យអ្នកវាយលេខកូដ ឬពាក្យសម្ងាត់នៅលើគេហទំព័រទេ។\n"
        "Telegram never asks you to type your code or password on a website."
    ),
    WARN: (
        "⚠️ <b>សូមប្រុងប្រយ័ត្ន Link នេះ</b>\n"
        "<b>Be careful with this link</b>\n\n"
        "កុំវាយលេខកូដ ឬពាក្យសម្ងាត់ក្នុងគេហទំព័រនេះ។\n"
        "Don't type any code or password on it."
    ),
    OK: (
        "✅ <b>Link មើលទៅធម្មតា</b>\n"
        "<b>The links look normal</b>"
    ),
}
QR_DANGER = (
    "⛔️ <b>កុំស្កេន QR code នេះ!</b>\n"
    "<b>Do not scan this QR code!</b>\n\n"
    "ការស្កេនវានឹងឱ្យអ្នកដទៃចូលគណនី Telegram របស់អ្នក។\n"
    "Scanning it would let someone else log in to your Telegram."
)
LINK_NOTE = (
    "Robang ពិនិត្យតែអាសយដ្ឋាន Link មិនបើកវាទេ។ សូមចុចតែ Link ដែលមានប្រភពច្បាស់លាស់\n"
    "Robang checks the address only and never opens the link. Only tap links from people you trust."
)
NO_QR = "📷 រូបនេះគ្មាន QR code ឬ Link នៅក្នុងទេ។\nNo QR code or link found in this photo."
HACKED_SENDER = (
    "គណនីរបស់អ្នកផ្ញើប្រហែលជាត្រូវគេលួចហើយ — សូមទូរស័ព្ទទៅគាត់ កុំឆ្លើយតបក្នុង Telegram។\n"
    "The sender's account may already be hacked — call them instead of replying on Telegram."
)


def format_links(lr: LinkResult, headline: str | None = None) -> str:
    q = html.escape
    if lr.level == OK:
        return f"{headline or LINK_HEADLINES[OK]}\n<blockquote expandable>{LINK_NOTE}</blockquote>"
    details = [DETAILS_LABEL]
    for url, findings in lr.items[:MAX_FILES_LISTED]:
        details += ["", f"🔗 <code>{q(defang(url))}</code>"]
        for _, km, en in findings:
            details.append(f"• {q(km)}\n   {q(en)}")
    if len(lr.items) > MAX_FILES_LISTED:
        details.append(f"\n… +{len(lr.items) - MAX_FILES_LISTED}")
    details += ["", DANGER_FOOTER if lr.level == DANGER else LINK_NOTE]
    body = "\n".join(details)[:MAX_DETAILS_CHARS]
    return f"{headline or LINK_HEADLINES[lr.level]}\n\n<blockquote expandable>{body}</blockquote>"


def message_links(message: Message) -> LinkResult | None:
    """Check every link in a message, including hidden ones behind text."""
    text = message.text or message.caption or ""
    entities = message.entities or message.caption_entities or []
    hidden, urls = [], extract_urls(text)
    for e in entities:
        if e.type == "text_link" and e.url:
            hidden.append((e.extract_from(text), e.url))
        elif e.type == "url":
            urls.append(e.extract_from(text))
    if not urls and not hidden:
        return None
    return check_links(urls, hidden)


async def photo_links(message: Message) -> LinkResult | None:
    """Read QR codes in the photo and check what they point to."""
    photo = message.photo[-1]  # largest size
    buf = io.BytesIO()
    try:
        await bot.download(photo, destination=buf)
        codes = read_qr(buf.getvalue())
    except Exception:
        log.exception("photo download/QR read failed")
        return None
    finally:
        buf.close()
    if not codes:
        return None
    urls = extract_urls("\n".join(codes))
    return check_links(urls) if urls else None


def _old_group_message(message: Message) -> bool:
    return message.chat.type != ChatType.PRIVATE and message.date < STARTED_AT - timedelta(seconds=10)


@dp.message(F.photo)
async def on_photo(message: Message) -> None:
    if _old_group_message(message):
        return
    private = message.chat.type == ChatType.PRIVATE
    qr = await photo_links(message)
    caption = message_links(message)
    if private and not qr and not caption:
        await message.answer(NO_QR)
        return
    for lr, danger_headline in ((qr, QR_DANGER), (caption, None)):
        if not lr:
            continue
        if private or lr.level == DANGER:  # groups: only real danger, to keep them quiet
            headline = danger_headline if lr.level == DANGER else None
            await message.reply(format_links(lr, headline), parse_mode=ParseMode.HTML)


@dp.message(F.text | F.caption)
async def on_text(message: Message) -> None:
    if _old_group_message(message) or (message.from_user and message.from_user.is_bot):
        return
    private = message.chat.type == ChatType.PRIVATE
    lr = message_links(message)
    if not lr:
        if private:
            await message.answer(WELCOME)
        return
    log.info("checked links: level=%s count=%s chat_type=%s", lr.level, lr.checked, message.chat.type)
    if private or lr.level == DANGER:
        await message.reply(format_links(lr), parse_mode=ParseMode.HTML)


async def check_document(doc) -> Result:
    """Download a file into memory, check it, and drop it."""
    data: bytes | None = None
    t0 = time.monotonic()
    if not doc.file_size or doc.file_size <= MAX_DOWNLOAD:
        buf = io.BytesIO()
        try:
            await bot.download(doc, destination=buf)
            data = buf.getvalue()
        except Exception:
            log.exception("download failed")
        finally:
            buf.close()
    t1 = time.monotonic()
    result = check_file(doc.file_name or "file", data)
    t2 = time.monotonic()
    log.info("timing: download %.2fs (%s bytes), check %.3fs",
             t1 - t0, doc.file_size or "?", t2 - t1)
    data = None  # drop the file from memory
    return result


@dp.message(F.document)
async def on_document(message: Message) -> None:
    doc = message.document
    name = doc.file_name or "file"
    private = message.chat.type == ChatType.PRIVATE
    if not private and message.date < STARTED_AT - timedelta(seconds=10):
        return  # old group message from before the bot started: leave it alone

    result = await check_document(doc)
    chat_type = getattr(message.chat.type, "value", message.chat.type)
    try:
        stats.record(message.chat.id, chat_type, message.chat.title, result.level)
    except OSError:
        log.exception("couldn't save stats")
    log.info("checked file: level=%s chat_type=%s", result.level, message.chat.type)

    # In groups, stay quiet unless there's a problem.
    if private or result.level != OK:
        await message.reply(format_result(name, result), parse_mode=ParseMode.HTML)

    if not private and result.level == DANGER and AUTO_DELETE:
        try:
            await message.delete()
        except Exception:
            log.warning("couldn't delete message (is the bot an admin with delete rights?)")

    caption = message_links(message)
    if caption and (caption.level == DANGER or (private and caption.level == WARN)):
        await message.reply(format_links(caption), parse_mode=ParseMode.HTML)


# ---- Business mode: protect a user's private chats --------------------------
# The user connects Robang in Telegram: Settings > Telegram Business > Chatbots.
# Robang then sees files people send them, and warns them in their own chat with
# Robang. It never writes into the conversation itself.

PROTECT_HELP = (
    "🛡️ <b>ការពារការជជែកឯកជនរបស់អ្នក / Protect your private chats</b>\n\n"
    "Robang អាចពិនិត្យឯកសារ និង Link ដែលគេផ្ញើមកអ្នកដោយស្វ័យប្រវត្តិ មិនចាំបាច់ forward ទេ។\n"
    "Robang can check files people send you automatically, with no forwarding.\n\n"
    "1. Settings → Telegram Business → Chatbots\n"
    "2. វាយ / Type: @{username}\n"
    "3. ជ្រើសការជជែកដែលចង់ការពារ / Choose which chats to protect\n\n"
    "Robang មើលតែឯកសារ និង Link ប៉ុណ្ណោះ ហើយមិនរក្សាទុកអ្វីទាំងអស់។\n"
    "Robang only looks at files and never saves anything."
)
CONNECTED = (
    "✅ <b>Robang កំពុងការពារការជជែកឯកជនរបស់អ្នក</b>\n"
    "<b>Robang is now protecting your private chats</b>\n\n"
    "បើនរណាម្នាក់ផ្ញើឯកសារ ឬ Link គ្រោះថ្នាក់មកអ្នក Robang នឹងប្រាប់អ្នកនៅទីនេះ។\n"
    "If someone sends you a dangerous file, Robang will warn you here."
)
DISCONNECTED = (
    "Robang លែងការពារការជជែកឯកជនរបស់អ្នកហើយ។\n"
    "Robang is no longer protecting your private chats."
)

_owners: dict[str, tuple[int, int]] = {}   # connection id -> (owner user id, owner's chat with Robang)


async def _owner_of(connection_id: str) -> tuple[int, int]:
    if connection_id not in _owners:
        conn = await bot.get_business_connection(connection_id)
        _owners[connection_id] = (conn.user.id, conn.user_chat_id)
    return _owners[connection_id]


@dp.message(Command("protect"))
async def on_protect(message: Message) -> None:
    me = await bot.get_me()
    await message.answer(PROTECT_HELP.replace("{username}", me.username or "RobangBot"),
                         parse_mode=ParseMode.HTML)


@dp.business_connection()
async def on_business_connection(conn: BusinessConnection) -> None:
    _owners[conn.id] = (conn.user.id, conn.user_chat_id)
    log.info("business connection %s", "enabled" if conn.is_enabled else "disabled")
    try:
        await bot.send_message(conn.user_chat_id, CONNECTED if conn.is_enabled else DISCONNECTED,
                               parse_mode=ParseMode.HTML)
    except Exception:
        log.warning("couldn't message the user about their business connection")


@dp.business_message(F.document)
async def on_business_document(message: Message) -> None:
    t_start = time.monotonic()
    lag = time.time() - message.date.timestamp()   # Telegram's delay before we got it
    owner_id, owner_chat = await _owner_of(message.business_connection_id)
    if message.from_user and message.from_user.id == owner_id:
        return  # files the user sends themselves
    name = message.document.file_name or "file"
    result = await check_document(message.document)
    try:
        stats.record(owner_chat, "business", None, result.level)
    except OSError:
        log.exception("couldn't save stats")
    log.info("checked file: level=%s chat_type=business", result.level)
    if result.level == OK:
        await _warn_owner_links(message, message_links(message))
        return  # stay quiet about safe files

    sender = html.escape(message.from_user.full_name if message.from_user else "?")
    if result.level == DANGER:
        headline = (
            f"⛔️ <b>កុំបើកឯកសារពី {sender}!</b>\n"
            f"⛔️ <b>Do not open the file from {sender}!</b>\n\n"
            "ឯកសារនេះអាចលួចគណនីរបស់អ្នក។ គណនីរបស់អ្នកផ្ញើប្រហែលជាត្រូវគេលួចហើយ — "
            "សូមទូរស័ព្ទទៅគាត់ កុំឆ្លើយតបក្នុង Telegram។\n"
            "This file can steal your accounts. The sender's account may already be hacked — "
            "call them instead of replying on Telegram."
        )
    else:
        headline = (
            f"⚠️ <b>ប្រុងប្រយ័ត្នឯកសារពី {sender}</b>\n"
            f"⚠️ <b>Be careful with the file from {sender}</b>\n\n"
            "កុំបើក បើប្រភពមិនច្បាស់។\n"
            "Don't open it unless you're sure who sent it."
        )
    await bot.send_message(owner_chat, format_result(name, result, headline), parse_mode=ParseMode.HTML)
    log.info("timing: arrived %.1fs after sending, warning sent %.2fs after arriving",
             lag, time.monotonic() - t_start)


    await _warn_owner_links(message, message_links(message))


def _sender(message: Message) -> str:
    return html.escape(message.from_user.full_name if message.from_user else "?")


async def _warn_owner_links(message: Message, lr: LinkResult | None, qr: bool = False) -> None:
    """Private-chat protection: only tell the owner about dangerous links."""
    if not lr or lr.level != DANGER:
        return
    _, owner_chat = await _owner_of(message.business_connection_id)
    who = _sender(message)
    if qr:
        headline = (f"⛔️ <b>កុំស្កេន QR code ពី {who}!</b>\n"
                    f"⛔️ <b>Do not scan the QR code from {who}!</b>\n\n"
                    "ការស្កេនវានឹងឱ្យអ្នកដទៃចូលគណនី Telegram របស់អ្នក។\n"
                    "Scanning it would let someone else log in to your Telegram.\n\n" + HACKED_SENDER)
    else:
        headline = (f"⛔️ <b>កុំចុច Link ពី {who}!</b>\n"
                    f"⛔️ <b>Do not open the link from {who}!</b>\n\n"
                    "Telegram មិនដែលសុំឱ្យអ្នកវាយលេខកូដ ឬពាក្យសម្ងាត់នៅលើគេហទំព័រទេ។\n"
                    "Telegram never asks you to type your code or password on a website.\n\n" + HACKED_SENDER)
    await bot.send_message(owner_chat, format_links(lr, headline), parse_mode=ParseMode.HTML)


async def _from_owner(message: Message) -> bool:
    owner_id, _ = await _owner_of(message.business_connection_id)
    return bool(message.from_user and message.from_user.id == owner_id)


@dp.business_message(F.photo)
async def on_business_photo(message: Message) -> None:
    if await _from_owner(message):
        return
    await _warn_owner_links(message, await photo_links(message), qr=True)
    await _warn_owner_links(message, message_links(message))


@dp.business_message(F.text | F.caption)
async def on_business_text(message: Message) -> None:
    if await _from_owner(message):
        return
    lr = message_links(message)
    if lr:
        log.info("checked links: level=%s count=%s chat_type=business", lr.level, lr.checked)
    await _warn_owner_links(message, lr)


@dp.message(F.chat.type == ChatType.PRIVATE)
async def on_other(message: Message) -> None:
    await message.answer(WELCOME)


async def main() -> None:
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
