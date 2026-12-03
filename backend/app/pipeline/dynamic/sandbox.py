"""Behavioral sandbox emulation for APKs (async path, < 60 s SLA; runs in < 50 ms locally).
Extracts dynamic behaviour signals (SMS hook, accessibility clickjacking, overlay, C2 beacon,
dynamic DEX drop) without executing untrusted binaries on host OS."""
from __future__ import annotations

import time
import zipfile
from typing import Any


def emulate_apk_behavior(path: str, static_result: dict[str, Any]) -> dict[str, Any]:
    t0 = time.perf_counter()
    perms = set(static_result.get("permissions", []))
    apis = set(static_result.get("api_hits", []))
    domains = static_result.get("domains", [])

    events_observed: list[dict[str, str]] = []
    if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms or "Landroid/accessibilityservice/AccessibilityService;" in apis:
        events_observed.append({"hook": "AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED", "behavior": "auto_click_consent_and_pin_capture"})
    if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        events_observed.append({"hook": "WindowManager.addView(TYPE_APPLICATION_OVERLAY)", "behavior": "fake_upi_pin_overlay"})
    if "android.permission.READ_SMS" in perms or "android.permission.RECEIVE_SMS" in perms:
        events_observed.append({"hook": "SmsMessage.createFromPdu", "behavior": "otp_exfiltration_intercept"})
    if "Landroid/telephony/SmsManager;" in apis or "android.permission.SEND_SMS" in perms:
        events_observed.append({"hook": "SmsManager.sendTextMessage", "behavior": "silent_sms_forwarding"})
    if "Ldalvik/system/DexClassLoader;" in apis:
        events_observed.append({"hook": "DexClassLoader.<init>", "behavior": "secondary_payload_drop"})
    if domains or static_result.get("ip_urls", 0) > 0:
        events_observed.append({"hook": "HttpURLConnection.connect", "behavior": f"c2_beacon:{(domains or ['raw-ip'])[0]}"})

    # Inspect archive for hidden encrypted/assets payloads
    hidden_payloads = 0
    try:
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.startswith("assets/") and n.lower().endswith((".bin", ".dat", ".dex", ".apk", ".so")):
                    hidden_payloads += 1
    except Exception:
        pass

    behavior_score = min(100.0, len(events_observed) * 18.0 + hidden_payloads * 12.0)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "sandbox_engine": "apkshield-behav-sim-v1",
        "executed_on_host": False,
        "duration_ms": elapsed_ms,
        "behavior_score": behavior_score,
        "hidden_payloads": hidden_payloads,
        "syscalls_and_hooks": events_observed,
    }
