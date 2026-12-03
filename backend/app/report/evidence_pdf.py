"""Evidence pack + pre-filled report for the bank and 1930 (National Cyber Crime Helpline).
For Kannada/Hindi text in the PDF drop NotoSans fonts in assets/fonts/ (see docs/FONTS.md)."""
import io
from datetime import datetime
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
        c.setFont("Helvetica-Bold" if bold and f == "Helvetica" else f, size)
        c.drawString(40, y, str(txt)[:110]); y -= size + 6

    line("APKShield evidence pack and pre-filled fraud report", 15, True)
    line(f"Generated: {datetime.now():%d %b %Y %H:%M}")
    line("Report to your bank AND call 1930 or cybercrime.gov.in. Under RBI's revised rules, report within 5 calendar days.", 9)
    y -= 6
    line("A. Complainant (fill/confirm)", 12, True)
    for k in ("name", "phone", "bank", "account_last4", "amount_lost", "txn_ids", "when_installed"):
        line(f"{k.replace('_', ' ').title()}: {user.get(k, '________________')}")
    y -= 6
    line("B. Suspect app", 12, True)
    st = scan_result.get("static", {})
    line(f"Verdict: {scan_result.get('verdict')}  (score {scan_result.get('score')})")
    line(f"Package: {st.get('package')}   Label: {st.get('label')}")
    line(f"SHA-256: {st.get('sha256')}")
    line(f"Signing cert SHA-256: {st.get('cert_sha256')}")
    line(f"Contacted domains: {', '.join(st.get('domains', [])[:6]) or 'none found'}")
    imp = scan_result.get("impersonation", {})
    if imp.get("bank"):
        line(f"Impersonates: {imp['bank']}")
    y -= 6
    line("C. Why flagged", 12, True)
    for r in scan_result.get("explanation", {}).get("reasons", []):
        line(f"- {r}", 9)
    y -= 6
    line("D. Steps already advised", 12, True)
    for s in scan_result.get("rescue_steps", []):
        line(f"- {s}", 9)
    c.showPage(); c.save()
    return buf.getvalue()
