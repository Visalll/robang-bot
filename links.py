"""Link checks for Robang.

Looks only at the address itself. Robang never opens or visits a link: phishing
sites often show scanners a harmless page, and visiting them can alert the attacker.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

OK, WARN, DANGER = 0, 1, 2

MAX_LINKS = 50  # per message or file

# Real Telegram addresses. A subdomain of these counts too (web.telegram.org).
OFFICIAL = {"telegram.org", "t.me", "telegram.me", "telegram.dog", "telesco.pe", "fragment.com"}
# Telegram's own blogging site: real, but anyone can publish a fake login page on it.
TELEGRAPH = {"telegra.ph", "graph.org"}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rebrand.ly", "shorturl.at", "ow.ly",
    "rb.gy", "tiny.cc", "s.id", "goo.su", "t.ly", "v.gd", "shorturl.asia",
}
BAIT_WORDS = {
    "login", "log-in", "signin", "verify", "verification", "auth", "authorize", "premium",
    "gift", "gifts", "vote", "voting", "claim", "prize", "reward", "bonus", "airdrop",
    "free", "security", "unlock", "recover", "recovery", "support",
}
# Swaps scammers use to fake "telegram": capital I for l, 1 for l, 0 for o, rn for m...
LOOKALIKE_SWAPS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("3", "e"), ("q", "g")]
TELEGRAM_LIKE = re.compile(r"telegr[a-z]?m")

URL_RE = re.compile(r"(?i)\b(?:https?://|tg://|www\.)[^\s<>\"'`]+")
BARE_DOMAIN_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|top|xyz|site|online|click|link|live|shop|store|vip|app|"
    r"me|io|cc|co|kh|ph|cn|ru|tk|ml|ga|cf|gq|icu|cyou|buzz|test|example|invalid)"
    r"(?:/[^\s<>\"'`]*)?\b"
)
HREF_RE = re.compile(r"""(?i)href\s*=\s*["']?([^"'\s>]+)""")


@dataclass
class LinkResult:
    level: int = OK
    # (address as shown, [(level, km, en), ...]) for each risky link
    items: list[tuple[str, list[tuple[int, str, str]]]] = field(default_factory=list)
    checked: int = 0

    def add(self, url: str, findings: list[tuple[int, str, str]]) -> None:
        self.checked += 1
        if findings:
            self.items.append((url, findings))
            self.level = max(self.level, max(f[0] for f in findings))


def _host_matches(host: str, domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _clean(url: str) -> str:
    return url.rstrip(".,;:!?)]}>»\"'")


def extract_urls(text: str) -> list[str]:
    """Every link-looking thing in a piece of text, in order, without repeats."""
    found: list[str] = []
    for m in URL_RE.finditer(text):
        found.append(_clean(m.group(0)))
    for m in HREF_RE.finditer(text):
        found.append(_clean(m.group(1)))
    taken = " ".join(found)
    for m in BARE_DOMAIN_RE.finditer(text):
        u = _clean(m.group(0))
        if u not in taken:
            found.append(u)
    seen, out = set(), []
    for u in found:
        if u.lower() not in seen and not u.lower().startswith(("mailto:", "#", "javascript:void")):
            seen.add(u.lower())
            out.append(u)
    return out[:MAX_LINKS]


def host_of(url: str) -> str:
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def defang(url: str, limit: int = 70) -> str:
    """Show a link so it can't be tapped by accident: example[.]com/path."""
    s = re.sub(r"^(?i:https?://)", "", url).replace(".", "[.]")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def check_url(url: str) -> list[tuple[int, str, str]]:
    f: list[tuple[int, str, str]] = []
    low = url.lower()

    if low.startswith("tg://"):
        if low.startswith("tg://login"):
            f.append((DANGER, "ជា Link ចូលគណនី Telegram — បើបើក ឬស្កេន អ្នកដទៃនឹងចូលគណនីរបស់អ្នកបាន",
                      "Telegram login link — opening or scanning it lets someone else into your account"))
        return f

    raw = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return f
    if not host:
        return f

    if parts.username:
        f.append((DANGER, "ប្រើល្បិច @ ដើម្បីលាក់គេហទំព័រពិត", "Uses the @ trick to hide the real website"))

    if _host_matches(host, OFFICIAL):
        return f  # the real Telegram
    if _host_matches(host, TELEGRAPH):
        f.append((WARN, "ជាទំព័រ Telegraph ដែលអ្នកណាក៏បង្កើតបាន — ច្រើនប្រើធ្វើទំព័រចូលគណនីក្លែងក្លាយ",
                  "A Telegraph page anyone can make — often used for fake login pages"))
        return f

    # Raw IP address instead of a name
    try:
        ipaddress.ip_address(host.strip("[]"))
        f.append((WARN, "ប្រើលេខ IP ជំនួសឈ្មោះគេហទំព័រ", "Uses a raw IP address instead of a website name"))
    except ValueError:
        pass

    if _host_matches(host, SHORTENERS):
        f.append((WARN, "ជា Link ខ្លីដែលលាក់គេហទំព័រពិត", "A short link that hides where it really goes"))

    # Hidden foreign letters (punycode / non-English characters)
    try:
        ascii_host = host.encode("idna").decode()
    except UnicodeError:
        ascii_host = host
    labels = ascii_host.split(".")
    unicode_host = host
    if any(l.startswith("xn--") for l in labels) or not host.isascii():
        try:
            unicode_host = ascii_host.encode().decode("idna")
        except UnicodeError:
            pass
        f.append((WARN, "ឈ្មោះគេហទំព័រមានអក្សរបរទេសលាក់ ដែលមើលទៅដូចអក្សរអង់គ្លេស",
                  "The website name hides foreign letters that look like English ones"))

    # Pretending to be Telegram
    squashed = re.sub(r"[.\-_]", "", unicode_host + "." + ascii_host)
    normalized = squashed
    for a, b in LOOKALIKE_SWAPS:
        normalized = normalized.replace(a, b)
    tokens = set(re.split(r"[.\-_]", host))
    bait = tokens & BAIT_WORDS   # only in the website name: real sites have /login pages too
    if "telegram" in squashed:
        f.append((DANGER, "គេហទំព័រក្លែងជា Telegram — គេហទំព័រពិតគឺ telegram.org",
                  "Fake Telegram website — the real one is telegram.org"))
    elif TELEGRAM_LIKE.search(normalized):
        f.append((DANGER, "ឈ្មោះក្លែងជា Telegram ដោយប្តូរអក្សរ (ឧ. I ជំនួស l)",
                  "Lookalike of Telegram's name with letters swapped (e.g. I for l)"))
    elif "tg" in tokens:
        level = DANGER if bait else WARN
        f.append((level, "ប្រើ 'tg' ដើម្បីធ្វើឱ្យមើលទៅដូច Telegram", "Uses 'tg' to look like Telegram"))

    path_words = set(re.split(r"[/\-_.]", parts.path.lower()))
    if not f and "telegram" in path_words and path_words & {"login", "auth", "verify", "verification", "signin"}:
        f.append((WARN, "មិនមែនជាគេហទំព័រ Telegram តែប្រើឈ្មោះ Telegram ក្នុង Link",
                  "Not a Telegram website, but uses Telegram's name in the link"))

    if bait and not any(x[0] == DANGER for x in f):
        words = ", ".join(sorted(bait))
        f.append((WARN, f"មានពាក្យបោកប្រាស់ ({words})", f"Contains bait words ({words})"))
    return f


def hidden_link(shown_text: str, real_url: str) -> list[tuple[int, str, str]]:
    """A link whose visible text shows one address but opens another."""
    shown = extract_urls(shown_text)
    if not shown:
        return []
    shown_host, real_host = host_of(shown[0]), host_of(real_url)
    if shown_host and real_host and shown_host != real_host and not real_host.endswith("." + shown_host):
        return [(DANGER, f"អក្សរបង្ហាញ {defang(shown_host)} តែតាមពិតបើក {defang(real_host)}",
                 f"The text shows {defang(shown_host)} but it really opens {defang(real_host)}")]
    return []


def check_links(urls: list[str], hidden: list[tuple[str, str]] | None = None) -> LinkResult:
    """urls: plain links. hidden: (shown text, real url) pairs from Telegram text links."""
    r = LinkResult()
    done = set()
    for shown, real in hidden or []:
        r.add(real, hidden_link(shown, real) + check_url(real))
        done.add(real.lower())
    for u in urls:
        if u.lower() not in done:
            r.add(u, check_url(u))
            done.add(u.lower())
    return r
