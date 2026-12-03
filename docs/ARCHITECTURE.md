# Architecture
Share APK/URL/QR -> POST /scan -> upload_guard -> orchestrator (static -> impersonation -> lure -> features -> scorer) -> reasons (en/hi/kn) -> verdict.
With consent: sample + indicators (hash, cert, C2 domains) stored -> campaign graph (NetworkX; shared cert/domain links samples) -> /bank API.
Scorer: XGBoost+SHAP when ml/model.joblib exists, else transparent weighted rules (rules/risky_apis.yaml). Same output either way.
