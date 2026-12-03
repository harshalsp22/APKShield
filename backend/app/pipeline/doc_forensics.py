"""NBFC & MSME Loan Application, Document & Field-Collection Forensics (O6).

Checks:
- PDF creator/producer tampering markers (Canva, Photoshop, iLovePDF, Foxit Editor, etc.)
- Bank statement running-balance math reconciliation (opening + credit - debit == closing)
- Duplicate / synthetic round-number transactions
- Field-collection GPS haversine geo-fence check + selfie liveness/reuse
"""
from __future__ import annotations

import math
import re
from typing import Any

SUSPICIOUS_PDF_PRODUCERS = ("photoshop", "canva", "ilovepdf", "sejda", "smallpdf", "gimp", "pdfescape", "foxit phantom")


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a)), 2)


def inspect_pdf_bytes(pdf_bytes: bytes) -> dict[str, Any]:
    raw_head = pdf_bytes[:16384].decode("latin-1", errors="ignore") + pdf_bytes[-8192:].decode("latin-1", errors="ignore")
    producers = re.findall(r"/(?:Producer|Creator)\s*\(([^)]{1,120})\)", raw_head)
    flagged_editors = [p for p in producers if any(s in p.lower() for s in SUSPICIOUS_PDF_PRODUCERS)]
    # Check multiple %%EOF markers (incremental edits / post-generation tampering)
    eof_count = pdf_bytes.count(b"%%EOF")
    return {
        "producers": producers[:5],
        "flagged_editors": flagged_editors,
        "incremental_edits": max(0, eof_count - 1),
    }


def analyze_loan_application(
    statement_rows: list[dict[str, float]] | None = None,
    pdf_bytes: bytes | None = None,
    duplicate_applicant_count: int = 1,
    claimed_lat: float | None = None,
    claimed_lon: float | None = None,
    field_lat: float | None = None,
    field_lon: float | None = None,
    selfie_liveness: float = 0.95,
) -> dict[str, Any]:
    reasons: list[str] = []
    findings: list[str] = []
    score = 0.0

    # 1) Bank statement balance reconciliation
    math_mismatches = 0
    round_txns = 0
    rows = statement_rows or []
    for i in range(1, len(rows)):
        prev_bal = float(rows[i - 1].get("balance", 0.0))
        credit = float(rows[i].get("credit", 0.0))
        debit = float(rows[i].get("debit", 0.0))
        curr_bal = float(rows[i].get("balance", 0.0))
        if abs((prev_bal + credit - debit) - curr_bal) > 1.0:
            math_mismatches += 1
        amt = max(credit, debit)
        if amt >= 10000 and amt % 5000 == 0:
            round_txns += 1

    if math_mismatches > 0:
        reasons.append("DOC_TAMPER")
        findings.append(f"{math_mismatches} running-balance math mismatch(es) in statement")
        score += min(55.0, math_mismatches * 28.0)

    if len(rows) >= 4 and round_txns / len(rows) >= 0.75:
        if "DOC_TAMPER" not in reasons:
            reasons.append("DOC_TAMPER")
        findings.append("High ratio of synthetic round-number credits/debits")
        score += 20.0

    # 2) PDF metadata check
    pdf_info = None
    if pdf_bytes:
        pdf_info = inspect_pdf_bytes(pdf_bytes)
        if pdf_info["flagged_editors"]:
            if "DOC_TAMPER" not in reasons:
                reasons.append("DOC_TAMPER")
            findings.append(f"PDF modified with editor: {', '.join(pdf_info['flagged_editors'])}")
            score += 45.0
        elif pdf_info["incremental_edits"] >= 2:
            if "DOC_TAMPER" not in reasons:
                reasons.append("DOC_TAMPER")
            findings.append(f"PDF has {pdf_info['incremental_edits']} post-export incremental edits")
            score += 25.0

    # 3) Duplicate applicant / synthetic identity
    if duplicate_applicant_count >= 2:
        reasons.append("DEVICE_REUSE")
        findings.append(f"Applicant/KYC hash seen across {duplicate_applicant_count} applications")
        score += min(40.0, duplicate_applicant_count * 16.0)

    # 4) Field-collection geo-fence & selfie liveness
    geo_distance_km = 0.0
    if None not in (claimed_lat, claimed_lon, field_lat, field_lon):
        geo_distance_km = _haversine_km(claimed_lat, claimed_lon, field_lat, field_lon)  # type: ignore[arg-type]
        if geo_distance_km > 5.0:
            reasons.append("GEO_MISMATCH")
            findings.append(f"Field check-in GPS is {geo_distance_km} km away from registered shop/home")
            score += min(45.0, 20.0 + geo_distance_km * 0.8)

    if selfie_liveness < 0.5:
        reasons.append("LIVENESS_FAIL")
        findings.append("Field agent/borrower selfie failed liveness check")
        score += 35.0

    score = min(100.0, round(score, 1))
    action = "hold" if score >= 65 else "step_up" if score >= 35 else "allow"
    return {
        "action": action,
        "risk_score": score,
        "math_mismatches": math_mismatches,
        "geo_distance_km": geo_distance_km,
        "pdf_info": pdf_info,
        "findings": findings,
        "reason_codes": list(dict.fromkeys(reasons)),
    }
