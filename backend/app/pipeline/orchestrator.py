"""Runs the stages and merges results. The ONLY place that knows the stage order."""
from . import impersonation, lure_classifier, url_qr
from .static.analyzer import analyze as static_analyze
from .dynamic.sandbox import emulate_apk_behavior
from ..ml import features, scorer
from ..explain import reasons as explain
from ..graph.indicators import device_token as hmac_token
from ..graph.mule_graph import mule_graph
from ..streaming.bus import bus
from ..streaming.feature_store import feature_store


RESCUE_STEPS = [
    "Turn on airplane mode / switch off mobile data and Wi-Fi now.",
    "Do not open the app again. Do not enter any OTP or PIN.",
    "From another phone, call your bank's official helpline and ask to block cards, UPI and net banking.",
    "Call 1930 (National Cyber Crime Helpline) and report on cybercrime.gov.in within 5 days.",
    "Uninstall: Settings > Apps > the app > Uninstall. If Uninstall is greyed out, remove admin rights under Settings > Security > Device admin apps, then uninstall.",
    "Change banking passwords and UPI PIN from a clean device.",
    "Keep the evidence PDF, screenshots and the original message.",
]


def _publish_scan_signals(device_id: str | None, verdict: str, score: float, res: dict, apk_sha: str | None = None):
    if not device_id:
        return
    dev_tok = hmac_token(device_id)
    st = res.get("static") or {}
    imp = res.get("impersonation") or {}
    feature_store.record_scan_verdict(
        device_token=dev_tok,
        verdict=verdict,
        score=score,
        permissions=st.get("permissions", []),
        campaign_id=(st.get("domains") or [""])[0],
        apk_sha256=apk_sha or st.get("sha256", ""),
        bank_impersonated=imp.get("bank"),
    )
    if apk_sha or st.get("sha256"):
        mule_graph.record_scan_link(
            device_token=dev_tok,
            apk_sha256=apk_sha or st.get("sha256", "urlscan"),
            verdict=verdict,
            domains=st.get("domains", []),
            cert_sha256=st.get("cert_sha256"),
            campaign_label=imp.get("bank") or st.get("label"),
        )
        mule_graph.refresh(force=True)
    bus.publish("scan", {"device_token": dev_tok, "verdict": verdict, "score": score, "kind": res.get("kind")})


def scan_apk(path: str, lang: str = "en", lure_text: str | None = None, device_id: str | None = None) -> dict:
    st = static_analyze(path)
    imp = impersonation.check(st["package"], st["label"], st["cert_sha256"])
    lure = lure_classifier.classify(lure_text) if lure_text else None
    sandbox = emulate_apk_behavior(path, st)
    feats = features.build(st, imp, lure)
    risk = scorer.score(feats, is_genuine=bool(imp["is_genuine"]))
    # Fuse behavioral sandbox if static alone under-scored a hidden payload
    final_score = float(risk["score"])
    if not imp["is_genuine"] and sandbox["behavior_score"] > final_score:
        final_score = round(0.6 * final_score + 0.4 * sandbox["behavior_score"], 1)
    verdict = "safe" if imp["is_genuine"] else scorer.verdict_for(final_score)
    out = {
        "kind": "apk",
        "verdict": verdict,
        "score": final_score,
        "engine": risk["engine"],
        "static": st,
        "sandbox": sandbox,
        "impersonation": imp,
        "lure": lure,
        "features": feats,
        "reasons": risk["reasons"],
        "explanation": explain.render(verdict, risk["reasons"], lang, imp.get("bank")),
    }
    _publish_scan_signals(device_id, verdict, final_score, out, st["sha256"])
    return out


def scan_url(url: str, lang: str = "en", device_id: str | None = None) -> dict:
    u = url_qr.analyze_url(url)
    score = float(u["score"])
    verdict = scorer.verdict_for(score)
    labels = {"apk_link": "LINK_APK", "ip_host": "RAW_IP_URL", "shortener": "LINK_SHORT", "bank_lookalike": "LABEL_CLONE"}
    reasons = [{"code": labels[k], "impact": 1} for k, v in u["flags"].items() if v and k in labels]
    explanation = explain.render(verdict, [r for r in reasons if r["code"] in ("RAW_IP_URL", "LABEL_CLONE")], lang)
    if u["flags"]["apk_link"]:
        explanation["reasons"].insert(0, {
            "en": "The link downloads an APK file directly, which real banks do not do.",
            "hi": "यह लिंक सीधे APK फ़ाइल डाउनलोड कराता है, असली बैंक ऐसा नहीं करते।",
            "kn": "ಈ ಲಿಂಕ್ ನೇರವಾಗಿ APK ಫೈಲ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡಿಸುತ್ತದೆ; ನಿಜವಾದ ಬ್ಯಾಂಕ್‌ಗಳು ಹಾಗೆ ಮಾಡುವುದಿಲ್ಲ.",
        }.get(lang, ""))
    out = {"kind": "url", "verdict": verdict, "score": score, "url_analysis": u, "explanation": explanation}
    _publish_scan_signals(device_id, verdict, score, out)
    return out


def scan_lure(text: str, lang: str = "en") -> dict:
    l = lure_classifier.classify(text)
    verdict = {"high": "malicious", "medium": "suspicious", "low": "safe"}[l["level"]]
    return {
        "kind": "lure",
        "verdict": verdict,
        "score": l["lure_score"] * 5,
        "lure": l,
        "explanation": explain.render(verdict, [{"code": "LURE_HIGH"}] if l["level"] != "low" else [], lang),
    }
