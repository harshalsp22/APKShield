"""Online Feature Store backed by Redis when configured & reachable, with a
sub-millisecond thread-safe in-memory Redis-compatible fallback.

Stores:
- Sliding-window account transaction velocity (1m, 5m, 1h) & amount stats
- Live device-risk state joined from APK/URL/QR/lure scan verdicts
- Auth / SIM-swap / deepfake / liveness posture per account & device
- Precomputed mule-ring & campaign graph risk scores per payee / device / account
"""
from __future__ import annotations

import json
import math
import threading
import time
from collections import defaultdict, deque
from typing import Any
from ..config import settings


class OnlineFeatureStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._redis = None
        self._redis_checked = False
        # In-memory structures matching Redis hashes + sorted-set sliding windows
        self._device_risk: dict[str, dict[str, Any]] = {}
        self._auth_state: dict[str, dict[str, Any]] = {}
        self._graph_scores: dict[str, dict[str, Any]] = {}
        self._txn_windows: dict[str, deque[tuple[float, float, str]]] = defaultdict(lambda: deque(maxlen=500))
        self._account_stats: dict[str, dict[str, Any]] = {}
        self._known_payees: dict[str, set[str]] = defaultdict(set)
        self._device_accounts: dict[str, set[str]] = defaultdict(set)
        self._doc_risk: dict[str, dict[str, Any]] = {}

    def _get_redis(self):
        if self._redis_checked or not settings.redis_url:
            return self._redis
        self._redis_checked = True
        try:
            import redis
            client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=0.3, socket_timeout=0.3, decode_responses=True)
            client.ping()
            self._redis = client
        except Exception:
            self._redis = None
        return self._redis

    def backend_name(self) -> str:
        return "redis" if self._get_redis() is not None else "in-memory-redis-compat"

    # ---- Scan verdict -> Device Risk join (async/scan path feeds sync txn path) ----
    def record_scan_verdict(
        self,
        device_token: str,
        verdict: str,
        score: float,
        permissions: list[str] | None = None,
        campaign_id: str | None = None,
        apk_sha256: str | None = None,
        bank_impersonated: str | None = None,
    ) -> None:
        perms = set(permissions or [])
        now = time.time()
        payload = {
            "device_risk_score": float(score),
            "latest_scan_verdict": verdict,
            "has_malicious_apk": int(verdict == "malicious"),
            "has_suspicious_apk": int(verdict in ("malicious", "suspicious")),
            "has_accessibility_overlay": int(
                "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms
                or "android.permission.SYSTEM_ALERT_WINDOW" in perms
                or "ACCESSIBILITY" in perms
                or "OVERLAY" in perms
            ),
            "has_otp_stealer": int(
                "android.permission.READ_SMS" in perms
                or "android.permission.RECEIVE_SMS" in perms
                or "READ_SMS" in perms
                or "RECEIVE_SMS" in perms
            ),
            "campaign_id": campaign_id or "",
            "apk_sha256": apk_sha256 or "",
            "bank_impersonated": bank_impersonated or "",
            "scan_ts": now,
        }
        with self._lock:
            prev = self._device_risk.get(device_token, {})
            # Keep the worst recent malware risk within a 24h window
            if prev and (now - prev.get("scan_ts", 0)) < 86400 and prev.get("device_risk_score", 0) > payload["device_risk_score"]:
                payload["device_risk_score"] = prev["device_risk_score"]
                payload["has_malicious_apk"] = max(payload["has_malicious_apk"], prev.get("has_malicious_apk", 0))
                payload["has_accessibility_overlay"] = max(
                    payload["has_accessibility_overlay"], prev.get("has_accessibility_overlay", 0)
                )
                payload["has_otp_stealer"] = max(payload["has_otp_stealer"], prev.get("has_otp_stealer", 0))
            self._device_risk[device_token] = payload

        r = self._get_redis()
        if r is not None:
            try:
                r.hset(f"dev_risk:{device_token}", mapping={k: json.dumps(v) for k, v in payload.items()})
                r.expire(f"dev_risk:{device_token}", 86400)
            except Exception:
                pass

    def record_auth_signal(
        self,
        account_token: str,
        device_token: str,
        sim_swap_hours: float = 999.0,
        voice_spoof_score: float = 0.0,
        liveness_score: float = 1.0,
        new_device: bool = False,
    ) -> None:
        now = time.time()
        with self._lock:
            self._device_accounts[device_token].add(account_token)
            device_reuse = len(self._device_accounts[device_token])
            state = {
                "sim_swap_hours": float(sim_swap_hours),
                "sim_swap_recent": int(sim_swap_hours <= 48.0),
                "voice_spoof_score": float(voice_spoof_score),
                "liveness_fail": int(liveness_score < 0.5),
                "new_device": int(new_device),
                "device_account_reuse": device_reuse,
                "auth_ts": now,
            }
            self._auth_state[account_token] = state

    def record_doc_risk(self, applicant_token: str, doc_tamper_score: float, geo_mismatch_km: float = 0.0) -> None:
        with self._lock:
            self._doc_risk[applicant_token] = {
                "doc_tamper_score": float(doc_tamper_score),
                "geo_mismatch_km": float(geo_mismatch_km),
                "ts": time.time(),
            }

    def update_graph_scores(self, scores_by_entity: dict[str, dict[str, Any]]) -> None:
        with self._lock:
            for k, v in scores_by_entity.items():
                self._graph_scores[k] = v

    def record_txn_observation(self, account_token: str, payee_token: str, amount: float, device_token: str) -> None:
        now = time.time()
        with self._lock:
            self._txn_windows[account_token].append((now, float(amount), payee_token))
            self._known_payees[account_token].add(payee_token)
            self._device_accounts[device_token].add(account_token)
            st = self._account_stats.setdefault(account_token, {"count": 0, "mean": 2500.0, "m2": 0.0})
            st["count"] += 1
            delta = amount - st["mean"]
            st["mean"] += delta / st["count"]
            st["m2"] += delta * (amount - st["mean"])

    def read_online_features(
        self,
        account_token: str,
        device_token: str,
        payee_token: str,
        amount: float,
        ts: float | None = None,
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        now = ts or time.time()
        with self._lock:
            win = self._txn_windows[account_token]
            txns_1m = sum(1 for t, _, _ in win if now - t <= 60.0)
            txns_5m = sum(1 for t, _, _ in win if now - t <= 300.0)
            txns_1h = sum(1 for t, _, _ in win if now - t <= 3600.0)
            amt_1h = sum(a for t, a, _ in win if now - t <= 3600.0)

            st = self._account_stats.get(account_token)
            if st and st["count"] >= 2:
                mean = st["mean"]
                std = max(math.sqrt(st["m2"] / (st["count"] - 1)), 500.0)
            else:
                mean = 2500.0
                std = 1500.0
            amount_z = round((amount - mean) / std, 3)
            amount_ratio = round(amount / max(mean, 100.0), 3)
            is_new_payee = int(payee_token not in self._known_payees[account_token])

            dev = dict(self._device_risk.get(device_token, {}))
            if not dev:
                r = self._get_redis()
                if r is not None:
                    try:
                        raw = r.hgetall(f"dev_risk:{device_token}")
                        dev = {k: json.loads(v) for k, v in raw.items()}
                    except Exception:
                        dev = {}

            auth = self._auth_state.get(account_token, {})
            g_payee = self._graph_scores.get(f"acct:{payee_token}", {})
            g_dev = self._graph_scores.get(f"dev:{device_token}", {})
            g_acct = self._graph_scores.get(f"acct:{account_token}", {})
            device_reuse = max(
                len(self._device_accounts.get(device_token, set())),
                int(auth.get("device_account_reuse", 0)),
            )

            feats = {
                "txns_1m": txns_1m,
                "txns_5m": txns_5m,
                "txns_1h": txns_1h,
                "amt_1h": round(amt_1h, 2),
                "amount_z": amount_z,
                "amount_ratio": amount_ratio,
                "is_new_payee": is_new_payee,
                "device_risk_score": float(dev.get("device_risk_score", 0.0)),
                "has_malicious_apk": int(dev.get("has_malicious_apk", 0)),
                "has_accessibility_overlay": int(dev.get("has_accessibility_overlay", 0)),
                "has_otp_stealer": int(dev.get("has_otp_stealer", 0)),
                "linked_campaign_id": dev.get("campaign_id", ""),
                "bank_impersonated": dev.get("bank_impersonated", ""),
                "sim_swap_recent": int(auth.get("sim_swap_recent", 0)),
                "sim_swap_hours": float(auth.get("sim_swap_hours", 999.0)),
                "voice_spoof_score": float(auth.get("voice_spoof_score", 0.0)),
                "liveness_fail": int(auth.get("liveness_fail", 0)),
                "new_device": int(auth.get("new_device", 0)),
                "device_account_reuse": device_reuse,
                "payee_mule_score": float(g_payee.get("mule_score", 0.0)),
                "account_mule_score": float(g_acct.get("mule_score", 0.0)),
                "graph_campaign_risk": max(float(g_dev.get("campaign_risk", 0.0)), float(g_payee.get("campaign_risk", 0.0))),
                "ring_id": g_payee.get("ring_id") or g_dev.get("ring_id") or "",
            }
        read_ms = (time.perf_counter() - t0) * 1000.0
        return feats, round(read_ms, 3)

    def snapshot_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": self.backend_name(),
                "tracked_devices": len(self._device_risk),
                "risky_devices": sum(1 for v in self._device_risk.values() if v.get("has_suspicious_apk")),
                "tracked_accounts": len(self._txn_windows),
                "graph_scored_entities": len(self._graph_scores),
                "auth_profiles": len(self._auth_state),
            }

    def reset(self):
        with self._lock:
            self._device_risk.clear()
            self._auth_state.clear()
            self._graph_scores.clear()
            self._txn_windows.clear()
            self._account_stats.clear()
            self._known_payees.clear()
            self._device_accounts.clear()
            self._doc_risk.clear()


feature_store = OnlineFeatureStore()
