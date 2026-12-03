"""Risk engine. Uses the trained XGBoost+SHAP model if model.joblib exists,
otherwise a transparent weighted rule scorer. Output format is identical."""
from pathlib import Path
from ..rules_loader import load
from .features import FEATURE_NAMES, weights

MODEL_PATH = Path(__file__).with_name("model.joblib")
_model = None


def _load_model():
    global _model
    if _model is None and MODEL_PATH.exists():
        try:
            import joblib
            _model = joblib.load(MODEL_PATH)
        except Exception:
            _model = False
    return _model or None


def verdict_for(score: float) -> str:
    t = load("risky_apis")["thresholds"]
    return "malicious" if score >= t["malicious"] else "suspicious" if score >= t["suspicious"] else "safe"


def score(features: dict, is_genuine: bool = False, top_n: int = 5) -> dict:
    if is_genuine:
        return {"score": 0.0, "verdict": "safe", "reasons": [{"code": "GENUINE_APP", "impact": 0}], "engine": "registry"}
    model = _load_model()
    if model:
        try:
            import numpy as np, shap
            x = np.array([[features.get(n, 0) for n in FEATURE_NAMES]])
            p = float(model.predict_proba(x)[0][1]) * 100
            sv = shap.TreeExplainer(model).shap_values(x)[0]
            pairs = sorted(zip(FEATURE_NAMES, sv), key=lambda t: -t[1])
            reasons = [{"code": n, "impact": round(float(v), 3)} for n, v in pairs if v > 0 and features.get(n)][:top_n]
            return {"score": round(p, 1), "verdict": verdict_for(p), "reasons": reasons, "engine": "xgboost+shap"}
        except Exception:
            pass
    w = weights()
    contrib = {n: w.get(n, 0) for n in FEATURE_NAMES if features.get(n)}
    total = min(sum(contrib.values()), 100)
    reasons = [{"code": c, "impact": v} for c, v in sorted(contrib.items(), key=lambda t: -t[1])][:top_n]
    return {"score": float(total), "verdict": verdict_for(total), "reasons": reasons, "engine": "rules"}
