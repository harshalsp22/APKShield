from difflib import SequenceMatcher
from ..rules_loader import genuine_apps


def _sim(a, b) -> float:
    return SequenceMatcher(None, (a or "").lower(), (b or "").lower()).ratio()


def check(package, label, cert_sha256) -> dict:
    """Compare a suspect app with the genuine registry."""
    best = {"bank": None, "label_clone": 0, "package_lookalike": 0, "cert_mismatch": 0, "is_genuine": 0, "similarity": 0.0}
    for g in genuine_apps():
        if g.get("package") and package == g["package"]:
            ok_cert = (not g.get("cert_sha256")) or (cert_sha256 == g["cert_sha256"].lower())
            if ok_cert:
                return {**best, "bank": g["bank"], "is_genuine": 1, "similarity": 1.0}
            return {**best, "bank": g["bank"], "cert_mismatch": 1, "label_clone": 1, "similarity": 1.0}
        s_label = _sim(label, g["label"])
        s_pkg = _sim(package, g.get("package", "")) if g.get("package") else 0
        s = max(s_label, s_pkg)
        if s > best["similarity"]:
            best = {**best, "bank": g["bank"], "similarity": round(s, 2),
                    "label_clone": int(s_label >= 0.75), "package_lookalike": int(0.75 <= s_pkg < 1.0)}
    if best["similarity"] < 0.75:
        best["bank"] = None
    return best
