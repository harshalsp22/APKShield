"""Concept Drift Detection (River ADWIN) + Adaptive Retraining Loop (O8)."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any
from ..streaming.bus import bus


class DriftMonitor:
    def __init__(self, delta: float = 0.002):
        self._lock = threading.Lock()
        self.delta = delta
        self._adwin = self._make_adwin(delta)
        self._error_window: deque[int] = deque(maxlen=200)
        self._drift_events: list[dict[str, Any]] = []
        self._drift_detected = False
        self._novel_pattern_active = False
        self._observations = 0

    @staticmethod
    def _make_adwin(delta: float):
        try:
            from river.drift import ADWIN
            return ADWIN(delta=delta)
        except Exception:
            return None

    def observe(self, pred_fraud: int, true_fraud: int, trace_id: str | None = None) -> dict[str, Any]:
        err = int(pred_fraud != true_fraud)
        with self._lock:
            self._observations += 1
            self._error_window.append(err)
            triggered = False
            if self._adwin is not None:
                self._adwin.update(err)
                triggered = bool(self._adwin.drift_detected)
            else:
                # Simple fallback window check if river unavailable
                if len(self._error_window) >= 40:
                    first_half = sum(list(self._error_window)[:20]) / 20.0
                    second_half = sum(list(self._error_window)[-20:]) / 20.0
                    triggered = (second_half - first_half) >= 0.22

            if triggered:
                self._drift_detected = True
                evt = {
                    "ts": time.time(),
                    "observation": self._observations,
                    "recent_error_rate": round(sum(self._error_window) / max(len(self._error_window), 1), 3),
                    "trace_id": trace_id or "",
                    "reason": "ADWIN detected significant shift in fraud error rate",
                }
                self._drift_events.append(evt)
                bus.publish("drift", evt, trace_id=trace_id)

            return {
                "drift_detected": self._drift_detected,
                "triggered_now": triggered,
                "recent_error_rate": round(sum(self._error_window) / max(len(self._error_window), 1), 3),
                "observations": self._observations,
            }

    def set_novel_pattern(self, active: bool):
        with self._lock:
            self._novel_pattern_active = active

    def reset_after_retrain(self):
        with self._lock:
            self._adwin = self._make_adwin(self.delta)
            self._error_window.clear()
            self._drift_detected = False

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "detector": "river.drift.ADWIN" if self._adwin is not None else "window-fallback",
                "drift_detected": self._drift_detected,
                "novel_pattern_active": self._novel_pattern_active,
                "observations": self._observations,
                "recent_error_rate": round(sum(self._error_window) / max(len(self._error_window), 1), 3),
                "drift_events": self._drift_events[-10:],
            }

    def reset(self):
        with self._lock:
            self._adwin = self._make_adwin(self.delta)
            self._error_window.clear()
            self._drift_events.clear()
            self._drift_detected = False
            self._novel_pattern_active = False
            self._observations = 0


drift_monitor = DriftMonitor()
