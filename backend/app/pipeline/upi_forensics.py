"""UPI, QR & Payment Screenshot Forensics (O4).

Detects:
- Malicious UPI collect requests / PIN-to-receive traps
- Tampered QR payloads (payee/amount mismatch, non-official VPA handles, lookalike merchant names)
- Fake payment screenshots via Error Level Analysis (ELA) variance + UTR/RRN validation
"""
from __future__ import annotations

import io
import re
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import parse_qs, urlparse


KNOWN_TRUSTED_HANDLES = {
    "okicici", "okaxis", "okhdfcbank", "oksbi", "ybl", "ibl", "axl",
    "paytm", "pthdfc", "ptsbi", "ptaxis", "apl", "upi", "barodampay",
}
SUSPICIOUS_VPA_KEYWORDS = ("kyc", "refund", "claim", "lottery", "reward", "helpline", "support", "verify", "cashback")


def analyze_upi_payload(
    upi_uri: str,
    expected_payee: str | None = None,
    expected_amount: float | None = None,
    is_collect_request: bool = False,
) -> dict[str, Any]:
    raw = (upi_uri or "").strip()
    flags: list[str] = []
    score = 0.0

    # Parse upi://pay?... or upi://collect?... or raw VPA
    parsed_params: dict[str, str] = {}
    is_collect = is_collect_request or raw.lower().startswith("upi://collect")
    if raw.lower().startswith("upi://"):
        u = urlparse(raw)
        qs = parse_qs(u.query)
        parsed_params = {k: v[0] for k, v in qs.items() if v}
        if "collect" in u.netloc.lower() or parsed_params.get("mode", "").lower() == "collect":
            is_collect = True
    elif "@" in raw:
        parsed_params = {"pa": raw}

    pa = parsed_params.get("pa", "").lower()
    pn = parsed_params.get("pn", "")
    am_str = parsed_params.get("am", "")
    amount = None
    if am_str:
        try:
            amount = float(am_str)
        except ValueError:
            flags.append("QR_TAMPERED")
            score += 30.0

    if is_collect:
        flags.append("UPI_COLLECT_TRAP")
        score += 55.0

    if pa:
        local, _, handle = pa.partition("@")
        if any(kw in local for kw in SUSPICIOUS_VPA_KEYWORDS):
            flags.append("UPI_COLLECT_TRAP" if is_collect else "QR_TAMPERED")
            score += 35.0
        if handle and handle not in KNOWN_TRUSTED_HANDLES:
            flags.append("QR_TAMPERED")
            score += 20.0
    else:
        flags.append("QR_TAMPERED")
        score += 25.0

    if expected_payee and pn:
        sim = SequenceMatcher(None, expected_payee.lower(), pn.lower()).ratio()
        if sim < 0.65:
            if "QR_TAMPERED" not in flags:
                flags.append("QR_TAMPERED")
            score += 40.0

    if expected_amount is not None and amount is not None and abs(amount - expected_amount) > 1.0:
        if "QR_TAMPERED" not in flags:
            flags.append("QR_TAMPERED")
        score += 35.0

    score = min(100.0, round(score, 1))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 30 else "safe"
    return {
        "verdict": verdict,
        "score": score,
        "is_collect": is_collect,
        "parsed": {"vpa": pa, "payee_name": pn, "amount": amount, "tr": parsed_params.get("tr", "")},
        "reason_codes": list(dict.fromkeys(flags)),
    }


def analyze_payment_screenshot(image_bytes: bytes, claimed_utr: str = "", claimed_amount: float | None = None) -> dict[str, Any]:
    """Perform Error Level Analysis (ELA) and metadata/UTR checks on a payment screenshot."""
    flags: list[str] = []
    score = 0.0
    ela_mean = 0.0
    ela_max_region = 0.0
    width, height = 0, 0
    editor_software = ""

    # 1) UTR / RRN format check (UPI UTR is typically 12 digits)
    utr_clean = re.sub(r"\s+", "", claimed_utr or "")
    utr_valid = bool(re.fullmatch(r"\d{12}", utr_clean)) if utr_clean else True
    if utr_clean and not utr_valid:
        flags.append("SCREENSHOT_TAMPER")
        score += 40.0

    # 2) Image ELA + EXIF software tag inspection
    try:
        from PIL import Image, ImageChops, ExifTags
        import numpy as np

        orig = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        width, height = orig.size
        exif = orig.getexif()
        if exif:
            for tag_id, val in exif.items():
                tag = ExifTags.TAGS.get(tag_id, "")
                if tag == "Software" and any(s in str(val).lower() for s in ("photoshop", "canva", "picsart", "gimp", "pixellab", "snapseed")):
                    editor_software = str(val)
                    flags.append("SCREENSHOT_TAMPER")
                    score += 45.0

        buf = io.BytesIO()
        orig.save(buf, "JPEG", quality=90)
        buf.seek(0)
        recompressed = Image.open(buf).convert("RGB")
        diff = ImageChops.difference(orig, recompressed)
        arr = np.asarray(diff, dtype=np.float32)
        ela_mean = float(arr.mean())
        # Check local block variance spikes (spliced text boxes show sharp block ELA contrast)
        h, w, _ = arr.shape
        bh, bw = max(16, h // 8), max(16, w // 8)
        block_means = []
        for y in range(0, h - bh + 1, bh):
            for x in range(0, w - bw + 1, bw):
                block_means.append(float(arr[y : y + bh, x : x + bw].mean()))
        if block_means:
            ela_max_region = float(max(block_means))
            median_b = float(np.median(block_means))
            if ela_max_region > max(12.0, median_b * 3.2):
                if "SCREENSHOT_TAMPER" not in flags:
                    flags.append("SCREENSHOT_TAMPER")
                score += 40.0
    except Exception:
        pass

    if claimed_amount is not None and claimed_amount <= 0:
        score += 20.0

    score = min(100.0, round(score, 1))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 30 else "safe"
    return {
        "verdict": verdict,
        "score": score,
        "utr_valid_format": utr_valid,
        "editor_software": editor_software,
        "dimensions": [width, height],
        "ela_mean": round(ela_mean, 3),
        "ela_peak_block": round(ela_max_region, 3),
        "reason_codes": flags,
    }
