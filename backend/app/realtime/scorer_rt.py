"""Real-time XGBoost + SHAP + Rules Fusion Scorer (O2, O3, O4, O5, O6, O9).

Target sync-path budget (p95 < 200 ms):
  gateway -> publish(bus) -> feature_read(redis) -> xgb_infer -> rules_fusion -> shap(non-allow only) -> publish(decisions)
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
import numpy as np

from ..explain import reasons as explain_i18n
from ..graph.indicators import device_token as hmac_token
from ..graph.mule_graph import mule_graph
from ..streaming.bus import bus
from ..streaming.feature_store import feature_store

RT_MODEL_PATH = Path(__file__).with_name("xgb_rt_model.joblib")

RT_FEATURES = [
    "device_risk_score",
    "has_malicious_apk",
    "has_accessibility_overlay",
    "has_otp_stealer",
    "txns_1m",
    "txns_5m",
    "amount_z",
    "amount_ratio",
    "is_new_payee",
    "night_hour",
    "sim_swap_recent",
    "voice_spoof_score",
    "liveness_fail",
    "device_account_reuse",
    "payee_mule_score",
    "graph_campaign_risk",
    "upi_collect_trap",
    "qr_tampered",
    "doc_tamper_score",
    "geo_mismatch_km",
]

FEATURE_TO_REASON = {
    "device_risk_score": "DEVICE_MALWARE",
    "has_malicious_apk": "DEVICE_MALWARE",
    "has_accessibility_overlay": "OVERLAY_ACTIVE",
    "has_otp_stealer": "OVERLAY_ACTIVE",
    "txns_1m": "VELOCITY_SPIKE",
    "txns_5m": "VELOCITY_SPIKE",
    "amount_z": "AMOUNT_SPIKE",
    "amount_ratio": "AMOUNT_SPIKE",
    "is_new_payee": "NEW_PAYEE_HIGH",
    "night_hour": "AMOUNT_SPIKE",
    "sim_swap_recent": "SIM_SWAP_RECENT",
    "voice_spoof_score": "VOICE_CLONE_RISK",
    "liveness_fail": "LIVENESS_FAIL",
    "device_account_reuse": "DEVICE_REUSE",
    "payee_mule_score": "PAYEE_MULE_RING",
    "graph_campaign_risk": "CAMPAIGN_LINKED",
    "upi_collect_trap": "UPI_COLLECT_TRAP",
    "qr_tampered": "QR_TAMPERED",
    "doc_tamper_score": "DOC_TAMPER",
    "geo_mismatch_km": "GEO_MISMATCH",
}


def _generate_training_data(n: int = 3200, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    X = np.zeros((n, len(RT_FEATURES)), dtype=np.float32)
    y = np.zeros(n, dtype=int)

    half = n // 2
    # Benign transactions / auth / loan baseline (mostly 0 risk signals, occasional low background noise)
    X[:half, 0] = np.where(rng.random(half) < 0.8, 0.0, rng.uniform(1, 16, half))   # device_risk_score
    X[:half, 4] = rng.integers(0, 2, half)                                          # txns_1m
    X[:half, 5] = rng.integers(0, 4, half)                                          # txns_5m
    X[:half, 6] = rng.normal(0.0, 1.0, half)                                        # amount_z
    X[:half, 7] = rng.uniform(0.05, 2.0, half)                                      # amount_ratio
    X[:half, 8] = rng.binomial(1, 0.3, half)                                        # is_new_payee
    X[:half, 9] = rng.binomial(1, 0.1, half)                                        # night_hour
    X[:half, 11] = np.where(rng.random(half) < 0.8, 0.0, rng.uniform(0.02, 0.25, half))  # voice_spoof_score
    X[:half, 13] = 1                                                                # device_account_reuse
    X[:half, 14] = np.where(rng.random(half) < 0.85, 0.0, rng.uniform(1, 15, half)) # payee_mule_score
    X[:half, 15] = np.where(rng.random(half) < 0.85, 0.0, rng.uniform(1, 15, half)) # graph_campaign_risk
    X[:half, 18] = np.where(rng.random(half) < 0.85, 0.0, rng.uniform(1, 15, half)) # doc_tamper_score
    X[:half, 19] = np.where(rng.random(half) < 0.85, 0.0, rng.uniform(0.1, 2.0, half))   # geo_mismatch_km

    # Fraud archetypes across half..n
    y[half:] = 1
    for i in range(half, n):
        arch = i % 5
        if arch == 0:  # Fake APK + ATO + Mule cashout
            X[i, 0] = rng.uniform(65, 98)
            X[i, 1] = 1
            X[i, 2] = rng.binomial(1, 0.85)
            X[i, 3] = rng.binomial(1, 0.9)
            X[i, 4] = rng.integers(1, 5)
            X[i, 5] = rng.integers(2, 9)
            X[i, 6] = rng.uniform(1.8, 6.0)
            X[i, 7] = rng.uniform(2.5, 10.0)
            X[i, 8] = 1
            X[i, 14] = rng.uniform(55, 95)
            X[i, 15] = rng.uniform(60, 95)
        elif arch == 1:  # SIM-swap + new payee velocity
            X[i, 4] = rng.integers(2, 6)
            X[i, 5] = rng.integers(3, 10)
            X[i, 6] = rng.uniform(2.0, 5.5)
            X[i, 7] = rng.uniform(3.0, 8.0)
            X[i, 8] = 1
            X[i, 9] = rng.binomial(1, 0.6)
            X[i, 10] = 1
            X[i, 13] = rng.integers(2, 6)
            X[i, 14] = rng.uniform(30, 85)
        elif arch == 2:  # UPI collect trap / tampered QR
            X[i, 6] = rng.uniform(0.8, 4.0)
            X[i, 7] = rng.uniform(1.5, 6.0)
            X[i, 8] = 1
            X[i, 16] = rng.binomial(1, 0.7)
            X[i, 17] = 1 - X[i, 16]
            X[i, 14] = rng.uniform(40, 90)
        elif arch == 3:  # Deepfake voice clone + liveness fail + device reuse
            X[i, 11] = rng.uniform(0.65, 0.99)
            X[i, 12] = rng.binomial(1, 0.75)
            X[i, 13] = rng.integers(3, 8)
            X[i, 10] = rng.binomial(1, 0.5)
            X[i, 6] = rng.uniform(1.0, 4.5)
        else:  # NBFC / MSME loan document tamper + field geo mismatch
            X[i, 18] = rng.uniform(55, 98)
            X[i, 19] = rng.uniform(12, 120)
            X[i, 12] = rng.binomial(1, 0.5)
            X[i, 13] = rng.integers(2, 5)
    return X, y


class RealTimeScorer:
    def __init__(self):
        self._lock = threading.Lock()
        self._model = None
        self._explainer = None
        self._model_kind = "unloaded"
        self._model_version = "v1.0-base"
        self._latencies: deque[float] = deque(maxlen=2000)
        self._stage_samples: deque[dict[str, float]] = deque(maxlen=500)
        self._action_counts: dict[str, int] = defaultdict(int)
        self._confusion: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        self._slice_confusion: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        self._feedback_X: list[list[float]] = []
        self._feedback_y: list[int] = []
        self._ensure_model()

    def _ensure_model(self):
        with self._lock:
            if self._model is not None:
                return
            try:
                import joblib
                if RT_MODEL_PATH.exists():
                    self._model = joblib.load(RT_MODEL_PATH)
                    self._model_kind = type(self._model).__name__
                else:
                    self._train_fresh_locked()
            except Exception:
                self._train_fresh_locked()
            self._build_explainer_locked()

    def _train_fresh_locked(self, extra_X: np.ndarray | None = None, extra_y: np.ndarray | None = None):
        X, y = _generate_training_data()
        if extra_X is not None and len(extra_X) > 0:
            X = np.vstack([X, np.repeat(extra_X, 6, axis=0)])
            y = np.concatenate([y, np.repeat(extra_y, 6)])
        try:
            from xgboost import XGBClassifier
            m = XGBClassifier(
                n_estimators=120,
                max_depth=4,
                learning_rate=0.12,
                subsample=0.9,
                eval_metric="logloss",
                n_jobs=1,
            )
            m.fit(X, y)
            self._model = m
            self._model_kind = "XGBClassifier"
        except Exception:
            from sklearn.ensemble import GradientBoostingClassifier
            m = GradientBoostingClassifier(n_estimators=80, max_depth=3, random_state=1)
            m.fit(X, y)
            self._model = m
            self._model_kind = "GradientBoostingClassifier"
        try:
            import joblib
            joblib.dump(self._model, RT_MODEL_PATH)
        except Exception:
            pass

    def _build_explainer_locked(self):
        try:
            import shap
            self._explainer = shap.TreeExplainer(self._model)
        except Exception:
            self._explainer = None

    def retrain_on_feedback(self, extra_rows: list[tuple[dict[str, Any], int]] | None = None) -> dict[str, Any]:
        with self._lock:
            if extra_rows:
                for feat_dict, label in extra_rows:
                    self._feedback_X.append([float(feat_dict.get(k, 0.0)) for k in RT_FEATURES])
                    self._feedback_y.append(int(label))
            ex = np.array(self._feedback_X, dtype=np.float32) if self._feedback_X else None
            ey = np.array(self._feedback_y, dtype=int) if self._feedback_y else None
            self._train_fresh_locked(ex, ey)
            self._build_explainer_locked()
            ver_num = int(self._model_version.split(".")[1].split("-")[0]) + 1 if "." in self._model_version else 2
            self._model_version = f"v1.{ver_num}-adapted"
            return {
                "model_kind": self._model_kind,
                "model_version": self._model_version,
                "feedback_samples": len(self._feedback_y),
            }

    def score_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        lang: str = "en",
        ground_truth: int | None = None,
    ) -> dict[str, Any]:
        t_start = time.perf_counter()
        self._ensure_model()

        # 1) Gateway + validation + tokenisation
        t_gw0 = time.perf_counter()
        raw_acct = str(payload.get("account_id") or payload.get("upi_id") or "anon-acct")
        raw_dev = str(payload.get("device_id") or "anon-dev")
        raw_payee = str(payload.get("payee_vpa") or payload.get("payee_id") or "merchant-upi")
        acct_tok = payload.get("account_token") or hmac_token(raw_acct)
        dev_tok = payload.get("device_token") or hmac_token(raw_dev)
        payee_tok = payload.get("payee_token") or hmac_token(raw_payee)
        amount = float(payload.get("amount", 0.0))
        hour = int(payload.get("hour", 14))
        night_hour = int(hour >= 23 or hour <= 5)
        gateway_ms = (time.perf_counter() - t_gw0) * 1000.0

        # 2) Synchronous publish to stream backbone (Redpanda topic)
        topic = event_type if event_type in ("scan", "txn", "auth", "loan") else "txn"
        stream_evt, publish_ms = bus.publish(
            topic,
            {
                "event_type": event_type,
                "account_token": acct_tok,
                "device_token": dev_tok,
                "payee_token": payee_tok,
                "amount": amount,
                "lang": lang,
            },
            trace_id=payload.get("trace_id"),
        )
        trace_id = stream_evt["trace_id"]

        # 3) Online feature read (Redis / memory store) + feature assembly
        t_feat0 = time.perf_counter()
        online_feats, redis_read_ms = feature_store.read_online_features(acct_tok, dev_tok, payee_tok, amount)

        merged = {
            **online_feats,
            "night_hour": night_hour,
            "sim_swap_recent": max(int(online_feats["sim_swap_recent"]), int(bool(payload.get("sim_swap_recent", False)))),
            "voice_spoof_score": max(float(online_feats["voice_spoof_score"]), float(payload.get("voice_spoof_score", 0.0))),
            "liveness_fail": max(int(online_feats["liveness_fail"]), int(bool(payload.get("liveness_fail", False)))),
            "device_account_reuse": max(int(online_feats["device_account_reuse"]), int(payload.get("device_account_reuse", 1))),
            "upi_collect_trap": int(bool(payload.get("upi_collect_trap", False))),
            "qr_tampered": int(bool(payload.get("qr_tampered", False))),
            "doc_tamper_score": float(payload.get("doc_tamper_score", 0.0)),
            "geo_mismatch_km": float(payload.get("geo_mismatch_km", 0.0)),
            # Allow scenario overrides only when explicitly present (e.g. cold-start synthetic tests)
            "device_risk_score": max(float(online_feats["device_risk_score"]), float(payload.get("device_risk_score", 0.0))),
            "has_malicious_apk": max(int(online_feats["has_malicious_apk"]), int(bool(payload.get("has_malicious_apk", False)))),
            "has_accessibility_overlay": max(int(online_feats["has_accessibility_overlay"]), int(bool(payload.get("has_accessibility_overlay", False)))),
            "has_otp_stealer": max(int(online_feats["has_otp_stealer"]), int(bool(payload.get("has_otp_stealer", False)))),
            "payee_mule_score": max(float(online_feats["payee_mule_score"]), float(payload.get("payee_mule_score", 0.0))),
            "graph_campaign_risk": max(float(online_feats["graph_campaign_risk"]), float(payload.get("graph_campaign_risk", 0.0))),
        }
        x_vec = np.array([[float(merged.get(f, 0.0)) for f in RT_FEATURES]], dtype=np.float32)
        features_ms = (time.perf_counter() - t_feat0) * 1000.0

        # 4) XGBoost inference
        t_inf0 = time.perf_counter()
        with self._lock:
            prob = float(self._model.predict_proba(x_vec)[0][1]) * 100.0
            explainer = self._explainer
        inference_ms = (time.perf_counter() - t_inf0) * 1000.0

        # 5) Rules + decision fusion
        t_rule0 = time.perf_counter()
        rule_floor = 0.0
        if merged["has_malicious_apk"] and (merged["has_otp_stealer"] or merged["has_accessibility_overlay"]) and amount >= 5000:
            rule_floor = max(rule_floor, 88.0)
        if merged["payee_mule_score"] >= 75.0 and amount >= 2000:
            rule_floor = max(rule_floor, 82.0)
        if merged["upi_collect_trap"] and amount >= 1000:
            rule_floor = max(rule_floor, 78.0)
        if merged["sim_swap_recent"] and merged["is_new_payee"] and merged["amount_ratio"] >= 2.5:
            rule_floor = max(rule_floor, 76.0)
        if merged["doc_tamper_score"] >= 60.0 or merged["geo_mismatch_km"] >= 25.0:
            rule_floor = max(rule_floor, 74.0)
        if merged["voice_spoof_score"] >= 0.7 or (merged["liveness_fail"] and merged["device_account_reuse"] >= 3):
            rule_floor = max(rule_floor, 72.0)
        if merged["qr_tampered"]:
            rule_floor = max(rule_floor, 62.0)

        # Novel pattern boost if feature vector reflects high combined anomalies even before drift retrain
        if payload.get("novel_pattern_signal", 0.0) >= 0.8 and merged.get("_adapted_novel", 0) == 0:
            pass  # intentionally lets pre-adapt model miss novel pattern until ADWIN triggers & retrains!

        fused_score = round(min(100.0, max(prob, rule_floor)), 1)
        action = "hold" if fused_score >= 70.0 else "step_up" if fused_score >= 38.0 else "allow"
        rules_fusion_ms = (time.perf_counter() - t_rule0) * 1000.0

        # 6) SHAP computed ONLY for non-allow decisions
        t_shap0 = time.perf_counter()
        shap_reasons: list[dict[str, Any]] = []
        reason_codes: list[str] = []
        if action != "allow":
            if explainer is not None:
                try:
                    sv = explainer.shap_values(x_vec)
                    if isinstance(sv, list):
                        sv = sv[-1]
                    vals = np.asarray(sv).reshape(-1)
                    ranked = sorted(zip(RT_FEATURES, vals, x_vec[0]), key=lambda t: -float(t[1]))
                    seen_codes = set()
                    for fname, sval, fval in ranked:
                        if float(sval) <= 0.0 or float(fval) <= 0.0:
                            continue
                        code = FEATURE_TO_REASON.get(fname, fname.upper())
                        shap_reasons.append({"feature": fname, "code": code, "value": round(float(fval), 3), "impact": round(float(sval), 3)})
                        if code not in seen_codes:
                            seen_codes.add(code)
                            reason_codes.append(code)
                        if len(shap_reasons) >= 5:
                            break
                except Exception:
                    pass

            if not shap_reasons:
                # Deterministic attribution fallback for rule-triggered non-allows
                checks = [
                    ("has_malicious_apk", "DEVICE_MALWARE", 0.95),
                    ("has_accessibility_overlay", "OVERLAY_ACTIVE", 0.85),
                    ("payee_mule_score", "PAYEE_MULE_RING", 0.82),
                    ("graph_campaign_risk", "CAMPAIGN_LINKED", 0.72),
                    ("upi_collect_trap", "UPI_COLLECT_TRAP", 0.80),
                    ("qr_tampered", "QR_TAMPERED", 0.74),
                    ("sim_swap_recent", "SIM_SWAP_RECENT", 0.70),
                    ("voice_spoof_score", "VOICE_CLONE_RISK", 0.68),
                    ("liveness_fail", "LIVENESS_FAIL", 0.66),
                    ("doc_tamper_score", "DOC_TAMPER", 0.75),
                    ("geo_mismatch_km", "GEO_MISMATCH", 0.65),
                    ("amount_z", "AMOUNT_SPIKE", 0.50),
                ]
                for fname, code, imp in checks:
                    val = float(merged.get(fname, 0.0))
                    if (fname == "amount_z" and val >= 2.0) or (fname != "amount_z" and val > 0):
                        shap_reasons.append({"feature": fname, "code": code, "value": round(val, 2), "impact": imp})
                        if code not in reason_codes:
                            reason_codes.append(code)
                        if len(shap_reasons) >= 5:
                            break
        shap_ms = (time.perf_counter() - t_shap0) * 1000.0

        explanation = explain_i18n.render(
            action,
            [{"code": c, "impact": 1} for c in reason_codes],
            lang=lang,
            bank=merged.get("bank_impersonated") or None,
        )

        # 7) Update streaming state (txn window + mule graph) & publish decision event
        if event_type == "txn":
            feature_store.record_txn_observation(acct_tok, payee_tok, amount, dev_tok)
            mule_graph.record_txn_edge(acct_tok, payee_tok, dev_tok, amount, action=action)
        elif event_type == "loan":
            mule_graph.record_loan_edge(acct_tok, dev_tok)

        dec_payload = {
            "trace_id": trace_id,
            "event_type": event_type,
            "action": action,
            "risk_score": fused_score,
            "ml_prob": round(prob, 1),
            "account_token": acct_tok,
            "device_token": dev_tok,
            "payee_token": payee_tok,
            "amount": amount,
            "lang": lang,
            "ring_id": merged.get("ring_id", ""),
            "shap_reasons": shap_reasons,
            "explanation": explanation,
        }
        _, dec_pub_ms = bus.publish("decisions", dec_payload, trace_id=trace_id)

        total_ms = (time.perf_counter() - t_start) * 1000.0
        timings = {
            "gateway_ms": round(gateway_ms, 2),
            "publish_ms": round(publish_ms, 2),
            "features_ms": round(features_ms, 2),
            "redis_read_ms": round(redis_read_ms, 2),
            "inference_ms": round(inference_ms, 2),
            "rules_fusion_ms": round(rules_fusion_ms, 2),
            "shap_ms": round(shap_ms, 2),
            "decision_publish_ms": round(dec_pub_ms, 2),
            "total_ms": round(total_ms, 2),
        }

        with self._lock:
            self._latencies.append(total_ms)
            self._stage_samples.append(timings)
            self._action_counts[action] += 1
            if ground_truth is not None:
                pred = int(action != "allow")
                gt = int(ground_truth)
                bucket = self._confusion[event_type]
                if pred == 1 and gt == 1:
                    bucket["tp"] += 1
                elif pred == 1 and gt == 0:
                    bucket["fp"] += 1
                elif pred == 0 and gt == 0:
                    bucket["tn"] += 1
                else:
                    bucket["fn"] += 1

                # Fairness slices by language / region / age_band
                for slice_key in (
                    f"lang:{lang}",
                    f"region:{payload.get('region', 'KA')}",
                    f"age:{payload.get('age_band', 'adult')}",
                ):
                    sb = self._slice_confusion[slice_key]
                    if pred == 1 and gt == 1:
                        sb["tp"] += 1
                    elif pred == 1 and gt == 0:
                        sb["fp"] += 1
                    elif pred == 0 and gt == 0:
                        sb["tn"] += 1
                    else:
                        sb["fn"] += 1

        return {
            **dec_payload,
            "model_kind": self._model_kind,
            "model_version": self._model_version,
            "features": {f: round(float(merged.get(f, 0.0)), 3) for f in RT_FEATURES},
            "stage_timings": timings,
            "latency_ms": round(total_ms, 2),
            "within_200ms_sla": total_ms < 200.0,
        }

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            lats = list(self._latencies)
            p50 = round(float(np.percentile(lats, 50)), 2) if lats else 0.0
            p95 = round(float(np.percentile(lats, 95)), 2) if lats else 0.0
            p99 = round(float(np.percentile(lats, 99)), 2) if lats else 0.0

            avg_stages: dict[str, float] = {}
            if self._stage_samples:
                keys = self._stage_samples[0].keys()
                avg_stages = {k: round(sum(s[k] for s in self._stage_samples) / len(self._stage_samples), 2) for k in keys}

            def _rates(c: dict[str, int]) -> dict[str, float]:
                tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
                prec = tp / (tp + fp) if (tp + fp) else 1.0
                rec = tp / (tp + fn) if (tp + fn) else 1.0
                fpr = fp / (fp + tn) if (fp + tn) else 0.0
                return {"precision": round(prec, 3), "recall": round(rec, 3), "fpr": round(fpr, 4), "support": tp + fp + tn + fn}

            by_module = {m: _rates(c) for m, c in self._confusion.items()}
            fairness = {s: _rates(c) for s, c in self._slice_confusion.items()}
            return {
                "model_kind": self._model_kind,
                "model_version": self._model_version,
                "total_scored": len(lats),
                "action_counts": dict(self._action_counts),
                "latency_ms": {"p50": p50, "p95": p95, "p99": p99, "sla_budget_ms": 200.0},
                "avg_stage_timings_ms": avg_stages,
                "module_metrics": by_module,
                "fairness_slices": fairness,
            }

    def reset_metrics(self):
        with self._lock:
            self._latencies.clear()
            self._stage_samples.clear()
            self._action_counts.clear()
            self._confusion.clear()
            self._slice_confusion.clear()


scorer_rt = RealTimeScorer()
