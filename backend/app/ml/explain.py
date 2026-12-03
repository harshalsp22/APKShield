"""SHAP is computed inside scorer.py; this module keeps the public helper for reason-code ordering."""
def top_codes(result: dict, n: int = 3) -> list[str]:
    return [r["code"] for r in result.get("reasons", [])][:n]
