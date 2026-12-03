"""Evidence pack + pre-filled report for the bank and 1930 (National Cyber Crime Helpline).
For Kannada/Hindi text in the PDF drop NotoSans fonts in assets/fonts/ (see docs/FONTS.md)."""
import io
from datetime import datetime, timedelta
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from ..config import settings

_FONTS = {"en": "Helvetica", "hi": "NotoSansDevanagari", "kn": "NotoSansKannada"}


def _font(lang: str) -> str:
    name = _FONTS.get(lang, "Helvetica")
    if name == "Helvetica":
        return name
    p = settings.assets_dir / "fonts" / f"{name}-Regular.ttf"
    if p.exists():
        try:
            pdfmetrics.registerFont(TTFont(name, str(p)))
            return name
        except Exception:
            pass
    return "Helvetica"


def build(scan_result: dict, user: dict, lang: str = "en") -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    f = _font(lang)
    y = 800

    def line(txt, size=10, bold=False):
        nonlocal y
        if y < 55:
            c.showPage()
            y = 800
        c.setFont("Helvetica-Bold" if bold and f == "Helvetica" else f, size)
        c.drawString(40, y, str(txt)[:108])
        y -= size + 6

    now = datetime.now()
    deadline = now + timedelta(days=5)
    line("APKShield Evidence Pack & Pre-filled 1930 / Bank Fraud Report", 14, True)
    line(f"Generated: {now:%d %b %Y %H:%M}  |  RBI 5-Day Reporting Deadline: {deadline:%d %b %Y}", 9)
    line("Report immediately to your bank AND call 1930 or file on cybercrime.gov.in within 5 calendar days.", 9)
    y -= 6
    line("A. Complainant & Transaction Details (fill/confirm)", 12, True)
    for k in ("name", "phone", "bank", "account_last4", "amount_lost", "txn_ids", "suspect_vpa", "when_installed"):
        line(f"{k.replace('_', ' ').title()}: {user.get(k) or '________________'}")
    y -= 6
    line("B. Suspect App / Real-Time Decision Trace", 12, True)
    st = scan_result.get("static", {})
    line(f"Verdict / Action: {scan_result.get('verdict')}  (score {scan_result.get('score')})")
    if scan_result.get("trace_id"):
        line(f"Real-Time Trace ID: {scan_result.get('trace_id')}")
    if st.get("package"):
        line(f"Package: {st.get('package')}   Label: {st.get('label')}")
    if st.get("sha256"):
        line(f"SHA-256 / Token: {st.get('sha256')}")
    if st.get("cert_sha256"):
        line(f"Signing cert SHA-256: {st.get('cert_sha256')}")
    line(f"Contacted domains: {', '.join(st.get('domains', [])[:6]) or 'none found'}")
    imp = scan_result.get("impersonation", {})
    if imp.get("bank"):
        line(f"Impersonates: {imp['bank']}")
    y -= 6
    line("C. Explainable AI & Forensics Reasons", 12, True)
    for r in scan_result.get("explanation", {}).get("reasons", []):
        line(f"- {r}", 9)
    y -= 6
    line("D. Immediate Containment & RBI Rescue Steps", 12, True)
    for s in scan_result.get("rescue_steps", []):
        line(f"- {s}", 9)
    c.showPage()
    c.save()
    return buf.getvalue()
