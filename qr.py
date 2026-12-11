"""Read QR codes from photos, so Robang can catch Telegram login QR codes."""
from __future__ import annotations

try:  # optional: without OpenCV, Robang simply skips QR checks
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover
    cv2 = None

MAX_SIDE = 2000  # shrink huge photos first; QR codes stay readable


def read_qr(data: bytes) -> list[str]:
    """Text of every QR code found in an image (usually zero or one)."""
    if cv2 is None or not data:
        return []
    img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        return []
    h, w = img.shape[:2]
    if max(h, w) > MAX_SIDE:
        scale = MAX_SIDE / max(h, w)
        img = cv2.resize(img, (int(w * scale), int(h * scale)))
    detector = cv2.QRCodeDetector()
    found: list[str] = []
    try:
        ok, texts, _, _ = detector.detectAndDecodeMulti(img)
        if ok:
            found = [t for t in texts if t]
    except cv2.error:
        pass
    if not found:
        try:
            text, _, _ = detector.detectAndDecode(img)
            if text:
                found = [text]
        except cv2.error:
            pass
    return found
