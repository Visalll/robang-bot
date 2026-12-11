"""Quick tests with harmless fake files. Run: python test_checker.py"""
import io
import zipfile

from checker import DANGER, OK, WARN, check_file


def fake_exe() -> bytes:
    # Minimal bytes with valid MZ + PE signatures. Not a working program.
    b = bytearray(0x100)
    b[0:2] = b"MZ"
    b[0x3C:0x40] = (0x80).to_bytes(4, "little")
    b[0x80:0x84] = b"PE\x00\x00"
    return bytes(b)


def make_zip(files: dict, encrypt_flag: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    data = bytearray(buf.getvalue())
    if encrypt_flag:  # set the "encrypted" bit on every entry
        i = 0
        while (i := data.find(b"PK\x03\x04", i)) != -1:
            data[i + 6] |= 1
            i += 4
        i = 0
        while (i := data.find(b"PK\x01\x02", i)) != -1:
            data[i + 8] |= 1
            i += 4
    return bytes(data)


PDF = b"%PDF-1.7\n..."
cases = [
    ("real pdf", "របាយការណ៍.pdf", PDF, OK),
    ("exe", "setup.exe", fake_exe(), DANGER),
    ("exe named pdf", "ឯកសារ.pdf", fake_exe(), DANGER),
    ("double ext", "invoice.pdf.exe", fake_exe(), DANGER),
    ("spaces trick", "invoice.pdf          .exe", fake_exe(), DANGER),
    ("RTLO trick", "invoice‮fdp.scr", fake_exe(), DANGER),
    ("script", "photo.jpg.vbs", b"MsgBox 1", DANGER),
    ("lnk", "doc.lnk", b"L\x00\x00\x00\x01\x14\x02\x00" + b"\x00" * 60, DANGER),
    ("macro docm", "budget.xlsm", make_zip({"[Content_Types].xml": "x", "xl/vbaProject.bin": "x"}), WARN),
    ("clean docx", "letter.docx", make_zip({"[Content_Types].xml": "x", "word/document.xml": "x"}), OK),
    ("apk as pdf", "wedding.pdf", make_zip({"AndroidManifest.xml": "x", "classes.dex": "x"}), DANGER),
    ("zip with exe", "files.zip", make_zip({"docs/ឯកសារ.pdf.exe": fake_exe()}), DANGER),
    ("zip in zip", "a.zip", make_zip({"b.zip": make_zip({"run.bat": "echo"})}), DANGER),
    ("clean zip", "photos.zip", make_zip({"a.jpg": "x", "b.pdf": PDF}), OK),
    ("encrypted zip", "secret.zip", make_zip({"x.pdf": PDF}, encrypt_flag=True), WARN),
    ("scary-named txt", "thisfilewillhackyourcomputer.txt", b"hello", OK),
    ("html page", "invoice.html", b"<html><body>Hello</body></html>", WARN),
    ("html login page", "Telegram_Verify.htm", b'<form><input type="password"></form>', DANGER),
    ("svg image", "photo.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", WARN),
    ("zip with html", "docs.zip", make_zip({"login.html": "<html></html>"}), WARN),
    ("too big, name only", "big.mp4", None, OK),
    ("too big exe name", "big.exe", None, DANGER),
]

if __name__ == "__main__":
    failed = 0
    for label, name, data, want in cases:
        r = check_file(name, data)
        status = "ok " if r.level == want else "FAIL"
        failed += r.level != want
        print(f"{status} {label:22} level={r.level} want={want}  {[f.en for f in r.findings]}")
    print("\nall passed" if not failed else f"\n{failed} failed")
    raise SystemExit(1 if failed else 0)
