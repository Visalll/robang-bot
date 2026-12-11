"""File checks for the Telegram file-checker bot.

Looks at what a file really is (its name and its first bytes), not what it
claims to be. Pure functions: no network, nothing written to disk.
"""
from __future__ import annotations

import io
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field

from links import check_links, defang, extract_urls

try:  # optional: lets us list the files inside .rar archives
    import rarfile
except ImportError:  # pragma: no cover
    rarfile = None

OK, WARN, DANGER = 0, 1, 2

MAX_DEPTH = 2            # archives inside archives, how deep we look
MAX_ENTRIES = 300        # files per archive we look at
MAX_INNER_BYTES = 25 * 1024 * 1024

EXEC_EXT = {
    "exe", "scr", "pif", "com", "cpl", "msi", "msp", "msc", "dll", "xll",
    "jar", "apk", "xapk", "appx", "msix", "appxbundle", "msixbundle", "gadget",
}
SCRIPT_EXT = {
    "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1",
    "hta", "sh", "reg", "chm", "inf", "scf",
}
SHORTCUT_EXT = {"lnk", "url"}
DISK_EXT = {"iso", "img", "vhd", "vhdx"}
# Web pages and SVG images open in a browser and can show a fake login page.
HTML_EXT = {"html", "htm", "xhtml", "shtml", "mht", "mhtml", "svg", "svgz"}
TEXT_EXT = {"txt", "csv", "md", "log", "json"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppam", "ppsm", "sldm"}
RUNNABLE_EXT = EXEC_EXT | SCRIPT_EXT | SHORTCUT_EXT
# Extensions a program can legitimately have, so a program inside them is not "disguised".
PROGRAM_OK_EXT = RUNNABLE_EXT | {"sys", "drv", "ocx", "so", "dylib", "bin", "node", "efi"}
# Things people expect to be harmless; used to spot "report.pdf.exe".
DOC_EXT = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "ods", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "mp3", "mp4", "mov", "avi",
    "zip", "rar", "html", "htm",
}

# Unicode controls that reorder text: "invoice‮fdp.exe" displays as "invoiceexe.pdf".
BIDI_CHARS = set("‪‫‬‭‮⁦⁧⁨⁩")
PASSWORD_BOX = re.compile(rb"type\s*=\s*[\"']?password", re.I)
VBA_MARKER = "_VBA_PROJECT".encode("utf-16-le")


@dataclass
class Finding:
    level: int
    km: str
    en: str
    path: str = ""          # "" = the file itself, else the file inside an archive


@dataclass
class Result:
    level: int = OK
    findings: list[Finding] = field(default_factory=list)
    contents_checked: bool = True
    kind_km: str = ""        # what the file is, shown with a green verdict
    kind_en: str = ""

    def add(self, level: int, km: str, en: str, path: str = "") -> None:
        if any(f.en == en and f.path == path for f in self.findings):
            return
        self.findings.append(Finding(level, km, en, path))
        self.level = max(self.level, level)


def safe_name(name: str, limit: int = 80) -> str:
    """Make hidden characters visible so the user sees the real name."""
    out = []
    for ch in name:
        if ch in BIDI_CHARS or (ord(ch) < 32):
            out.append(f"⟨U+{ord(ch):04X}⟩")
        else:
            out.append(ch)
    s = "".join(out)
    if len(s) <= limit:
        return s
    # Keep the end, where ".pdf.exe" is, and never split a Khmer character cluster.
    def joins(i: int) -> bool:   # True if s[i] attaches to the character before it
        return 0 < i < len(s) and (unicodedata.category(s[i]).startswith("M") or s[i - 1] == "\u17d2")
    tail_start = len(s) - min(24, limit // 2)
    while joins(tail_start):
        tail_start += 1
    head_end = limit - (len(s) - tail_start) - 1
    while joins(head_end):
        head_end -= 1
    return s[:head_end] + "…" + s[tail_start:]


def _exts(name: str) -> tuple[str, str]:
    """Real last extension and the one before it, the way Windows sees them."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = base.strip().rstrip(". ")          # Windows ignores trailing dots/spaces
    parts = [p.strip().lower() for p in base.split(".")]
    if len(parts) < 2:
        return "", ""
    return parts[-1], (parts[-2] if len(parts) > 2 else "")


def sniff(data: bytes) -> str:
    """What the bytes say the file is."""
    if data[:2] == b"MZ" and len(data) >= 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if data[off:off + 4] == b"PE\x00\x00":
            return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if data[:8] == b"L\x00\x00\x00\x01\x14\x02\x00":
        return "lnk"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"                           # old .doc/.xls/.ppt, also .msi
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"                           # also .docx/.xlsx/.apk/.jar
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:4] == b"MSCF":
        return "cab"
    if data[:4] == b"%PDF":
        return "pdf"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    return ""


def _check_name(name: str, r: Result, path: str) -> None:
    if any(ch in BIDI_CHARS for ch in name):
        r.add(DANGER, "ឈ្មោះមានតួអក្សរលាក់ ដើម្បីបន្លំកន្ទុយឯកសារ",
              "Hidden characters in the name fake the file type", path)
    last, prev = _exts(name)
    if last in ("apk", "xapk"):
        r.add(DANGER, "ជាកម្មវិធី Android (APK) — កុំដំឡើង",
              "This is an Android app (APK) — don't install it", path)
    elif last in EXEC_EXT:
        r.add(DANGER, f"ជាកម្មវិធីកុំព្យូទ័រ (.{last}) មិនមែនឯកសារទេ",
              f"This is a computer program (.{last}), not a document", path)
    elif last in SCRIPT_EXT:
        r.add(DANGER, f"ជា script (.{last}) ដែលអាចដំណើរការលើកុំព្យូទ័រ",
              f"Script (.{last}) that can run commands on your computer", path)
    elif last in SHORTCUT_EXT:
        r.add(DANGER, f"ជា shortcut (.{last}) ដែលអាចបើកកម្មវិធី ឬតំណភ្ជាប់ដោយសម្ងាត់",
              f"Shortcut (.{last}) that can secretly launch a program or link", path)
    elif last in DISK_EXT:
        r.add(WARN, f"ជា disk image (.{last}) ដែលអាចលាក់កម្មវិធីនៅខាងក្នុង",
              f"Disk image (.{last}) that can hide programs inside", path)
    elif last in HTML_EXT:
        r.add(WARN, f"ជាទំព័រវេប (.{last}) ដែលអាចបង្ហាញទំព័រចូលគណនីក្លែងក្លាយ — កុំវាយលេខកូដ ឬពាក្យសម្ងាត់ក្នុងនោះ",
              f"Web page file (.{last}) that can show a fake login page — never type a code or password into it", path)
    elif last in MACRO_EXT:
        r.add(WARN, "ឯកសារ Office ដែលអាចមាន macro (កូដ) — កុំចុច Enable Content",
              "Office file that can contain macros (code) — don't click Enable Content", path)
    if prev in DOC_EXT and last in RUNNABLE_EXT:
        r.add(DANGER, f"មានកន្ទុយពីរ (.{prev}.{last}) — ល្បិចក្លែងខ្លួនជាឯកសារ",
              f"Double extension (.{prev}.{last}) — a trick to look like a document", path)


def _disguised(r: Result, path: str, last: str, what_km: str, what_en: str) -> None:
    if last:
        r.add(DANGER, f"ឈ្មោះដូចឯកសារ .{last} តែតាមពិតជា{what_km}",
              f"Named like a .{last} file but it's actually {what_en}", path)
    else:
        r.add(DANGER, f"គ្មានកន្ទុយឯកសារ តែតាមពិតជា{what_km}",
              f"No file type in the name, but it's actually {what_en}", path)


def _check_zip(name: str, data: bytes, r: Result, depth: int, path: str) -> None:
    last, _ = _exts(name)
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError):
        return
    with z:
        infos = z.infolist()
        names = {i.filename for i in infos}
        # Android app?
        if "AndroidManifest.xml" in names and any(n.startswith("classes") and n.endswith(".dex") for n in names):
            if last not in ("apk", "xapk"):
                _disguised(r, path, last, "កម្មវិធី Android (APK)", "an Android app (APK)")
            return
        # Java program?
        if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
            if last != "jar":
                _disguised(r, path, last, "កម្មវិធី Java", "a Java program")
            return
        # Modern Office file (.docx/.xlsx/.pptx)?
        if "[Content_Types].xml" in names:
            if last not in MACRO_EXT and any(n.lower().endswith("vbaproject.bin") for n in names):
                r.add(WARN, "មាន macro (កូដ) នៅខាងក្នុង — កុំចុច Enable Content",
                      "Contains macros (code) — don't click Enable Content", path)
            return
        # A normal archive: look at what's inside.
        if depth >= MAX_DEPTH:
            r.add(WARN, "មានឯកសារបង្ហាប់ច្រើនជាន់ពេក (Nested Archive) មិនអាចពិនិត្យទាំងអស់បាន",
                  "Archives nested too deep to check everything", path)
            return
        if any(i.flag_bits & 0x1 for i in infos):
            r.add(WARN, "ឯកសារបង្ហាប់មានពាក្យសម្ងាត់ មិនអាចពិនិត្យខាងក្នុងបាន",
                  "Password-protected archive, so it can't be checked", path)
        if len(infos) > MAX_ENTRIES:
            r.add(WARN, f"មានឯកសារច្រើនពេក បានពិនិត្យតែ {MAX_ENTRIES} ឯកសារទេ",
                  f"Too many files inside; only the first {MAX_ENTRIES} were checked", path)
        for info in infos[:MAX_ENTRIES]:
            if info.is_dir():
                continue
            inner_path = f"{path} › {info.filename}" if path else info.filename
            _check_name(info.filename, r, inner_path)
            if info.flag_bits & 0x1 or info.file_size > MAX_INNER_BYTES:
                continue
            try:
                with z.open(info) as f:
                    inner = f.read(MAX_INNER_BYTES + 1)
            except Exception:
                continue
            _check_content(info.filename, inner, r, depth + 1, inner_path)


def _check_rar(data: bytes, r: Result, path: str) -> None:
    cant = (WARN, "មិនអាចមើលខាងក្នុងឯកសារ .rar នេះបាន — សូមប្រុងប្រយ័ត្ន",
            "Couldn't look inside this .rar archive — be careful", path)
    if rarfile is None:
        r.add(*cant)
        return
    try:
        rf = rarfile.RarFile(io.BytesIO(data))
        infos = rf.infolist()
    except Exception:
        r.add(*cant)
        return
    if any(i.needs_password() for i in infos):
        r.add(WARN, "ឯកសារបង្ហាប់មានពាក្យសម្ងាត់ មិនអាចពិនិត្យខាងក្នុងបាន",
              "Password-protected archive, so it can't be checked", path)
    for info in infos[:MAX_ENTRIES]:
        if info.is_dir():
            continue
        _check_name(info.filename, r, f"{path} › {info.filename}" if path else info.filename)


def _check_content(name: str, data: bytes, r: Result, depth: int, path: str) -> None:
    kind = sniff(data)
    last, _ = _exts(name)
    if kind in ("pe", "elf", "macho") and last not in PROGRAM_OK_EXT:
        _disguised(r, path, last, "កម្មវិធីកុំព្យូទ័រ", "a computer program")
    elif kind == "lnk" and last != "lnk":
        _disguised(r, path, last, " shortcut (.lnk)", "a Windows shortcut (.lnk)")
    elif kind == "ole" and VBA_MARKER in data:
        r.add(WARN, "មាន macro (កូដ) នៅខាងក្នុង — កុំចុច Enable Content",
              "Contains macros (code) — don't click Enable Content", path)
    elif kind == "zip":
        _check_zip(name, data, r, depth, path)
    elif kind == "rar":
        _check_rar(data, r, path)
    elif kind in ("7z", "cab"):
        r.add(WARN, "មិនអាចមើលខាងក្នុងឯកសារបង្ហាប់ (Archive) ប្រភេទនេះបាន — សូមប្រុងប្រយ័ត្ន",
              "Can't look inside this type of archive — be careful", path)
    elif last in HTML_EXT and PASSWORD_BOX.search(data[:2_000_000]):
        r.add(DANGER, "មានប្រអប់សម្រាប់វាយពាក្យសម្ងាត់ — នេះជាល្បិចទំព័រចូលគណនីក្លែងក្លាយ",
              "It contains a password box — this is a fake login page trick", path)
    elif kind == "iso" and last not in DISK_EXT:
        _disguised(r, path, last, " disk image (.iso)", "a disk image (.iso)")

    # Links written inside text files and web pages
    if last in TEXT_EXT | HTML_EXT and data and (last in HTML_EXT or _looks_like_text(data)):
        text = data[:1_000_000].decode("utf-8", errors="ignore")
        for url, findings in check_links(extract_urls(text)).items:
            where = (f"{path} › " if path else "") + "🔗 " + defang(url)
            for level, km, en in findings:
                r.add(level, km, en, where)


def _looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as e:
        return e.start > len(sample) - 4   # only a multi-byte character cut at the end
    return True


def describe(name: str, data: bytes | None) -> tuple[str, str]:
    """A plain description of what the file is, for the all-clear message."""
    last, _ = _exts(name)
    if data is None:
        return "", ""
    kind = sniff(data)
    if kind == "pdf":
        return "ជាឯកសារ PDF ពិតប្រាកដ។", "This is a real PDF document."
    if kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if "[Content_Types].xml" in z.namelist():
                    return ("ជាឯកសារ Word, Excel ឬ PowerPoint ពិតប្រាកដ គ្មាន macro។",
                            "This is a real Word, Excel or PowerPoint file, with no macros.")
        except (zipfile.BadZipFile, ValueError):
            pass
    if kind in ("zip", "rar", "7z"):
        return ("ជាឯកសារបង្ហាប់ (Archive) ហើយឯកសារនៅខាងក្នុងត្រូវបានពិនិត្យរួចហើយ",
                "This is a compressed archive; the files inside were checked.")
    if kind == "ole":
        return ("ជាឯកសារ Office ប្រភេទចាស់ គ្មាន macro។", "This is an older-style Office file, with no macros.")
    if data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:4] == b"GIF8" \
            or (data[:4] == b"RIFF" and data[8:12] == b"WEBP") \
            or (data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"mif1")):
        return "ជារូបភាព។", "This is an image."
    if data[4:8] == b"ftyp" or data[:3] == b"ID3" or data[:4] == b"OggS" or data[:2] in (b"\xff\xfb", b"\xff\xf3"):
        return "ជាឯកសារវីដេអូ ឬសំឡេង។", "This is a video or audio file."
    if last in TEXT_EXT and _looks_like_text(data):
        return ("ជាឯកសារអក្សរធម្មតា — វាមិនអាចតម្លើងកម្មវិធីបានទេ ទោះឈ្មោះរបស់វាថាយ៉ាងណាក៏ដោយ។",
                "This is a plain text file. It can't run programs, whatever its name says.")
    return "", ""


def check_file(name: str, data: bytes | None) -> Result:
    """Check a file. Pass data=None when only the name is available (file too big)."""
    r = Result()
    _check_name(name, r, "")
    if data is None:
        r.contents_checked = False
    else:
        _check_content(name, data, r, 0, "")
        if r.level == OK:
            r.kind_km, r.kind_en = describe(name, data)
    return r
