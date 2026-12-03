import re
from ..rules_loader import load


def classify(text: str) -> dict:
    t = (text or "").lower()
    hits, score = [], 0
    for lang, items in load("lure_keywords").items():
        for it in items:
            if it["p"].lower() in t:
                hits.append(it["p"]); score += it["w"]
    if re.search(r"https?://\S+", t):
        score += 2; hits.append("link")
    score = min(score, 20)
    level = "high" if score >= 10 else "medium" if score >= 5 else "low"
    return {"lure_score": score, "level": level, "matched": hits}
