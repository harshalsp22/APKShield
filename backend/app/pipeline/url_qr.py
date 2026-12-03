"""URL and QR triage. Static heuristics only; never fetches the URL."""
import re
from urllib.parse import urlparse
from ..rules_loader import load, genuine_apps


def decode_qr(image_bytes: bytes):
    try:
        import cv2, numpy as np
        img = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_COLOR)
        data, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
        return data or None
    except Exception:
        return None


def analyze_url(url: str) -> dict:
    p = urlparse(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    flags = {
        "apk_link": int(p.path.lower().endswith(".apk")),
        "ip_host": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "shortener": int(host in load("ioc_patterns")["shorteners"]),
        "no_https": int(p.scheme != "https"),
        "punycode": int("xn--" in host),
        "bank_lookalike": 0,
    }
    flat = host.replace("-", "").replace(".", "")
    for g in genuine_apps():
        b = g["bank"].lower().replace(" ", "")
        if b and b in flat and not host.endswith((f"{b}.com", f"{b}.co.in", f"{b}bank.com", ".gov.in")):
            flags["bank_lookalike"] = 1
    score = (40 * flags["apk_link"] + 20 * flags["ip_host"] + 10 * flags["shortener"]
             + 10 * flags["no_https"] + 15 * flags["punycode"] + 25 * flags["bank_lookalike"])
    return {"host": host, "flags": flags, "score": min(score, 100)}
