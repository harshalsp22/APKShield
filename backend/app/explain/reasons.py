import json
from functools import lru_cache
from pathlib import Path

I18N = Path(__file__).parent / "i18n"


@lru_cache
def _t(lang: str) -> dict:
    p = I18N / f"{lang}.json"
    if not p.exists():
        p = I18N / "en.json"
    return json.loads(p.read_text(encoding="utf-8"))


def render(verdict: str, reasons: list[dict], lang: str = "en", bank: str | None = None) -> dict:
    t, en = _t(lang), _t("en")
    sentences = []
    for r in reasons:
        s = t["reasons"].get(r["code"]) or en["reasons"].get(r["code"], r["code"])
        sentences.append(s.replace("{bank}", bank or ""))
    return {"headline": t["verdict"][verdict], "action": t["action"][verdict], "reasons": sentences, "lang": lang}
