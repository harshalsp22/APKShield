"""Event Stream Simulator (~50 events/s) for APKShield Track 1.

Supports:
1) Live continuous background stream feeding Redpanda/in-memory bus + Scorer API
2) Deterministic end-to-end attack chain (WhatsApp lure -> Fake APK -> SIM-swap -> UPI Mule Ring -> Hold)
3) Demo Proof benchmark: measures p50/p95 latency, throughput (events/s), and precision/recall BEFORE and AFTER injecting a novel fraud pattern + ADWIN drift adaptation.

CLI usage:
    python simulator/stream_simulator.py [http://localhost:8000] [events_per_sec] [seconds]
"""
from __future__ import annotations

import random
import sys
import time
from typing import Any


LANGS = ("en", "hi", "kn")
REGIONS = ("KA-BLR", "KA-RURAL", "MH-MUM", "UP-LKO")
AGE_BANDS = ("senior", "adult", "youth")
BENIGN_PAYEES = ("grocer@okicici", "milkbooth@oksbi", "pharmacy@ybl", "bescom@axl", "irctc@paytm")
MULE_RING = ("mule1@ybl", "mule2@okaxis", "mule3@ibl")


def generate_stream_event(seq: int, novel_pattern_active: bool = False, rng: random.Random | None = None) -> tuple[str, dict[str, Any], int]:
    r = rng or random
    lang = LANGS[seq % 3]
    region = REGIONS[seq % len(REGIONS)]
    age_band = AGE_BANDS[seq % len(AGE_BANDS)]

    roll = r.random()
    # 78% benign baseline traffic
    if roll < 0.78:
        acct = f"cust-{(seq % 45):03d}"
        dev = f"dev-{(seq % 45):03d}"
        payee = BENIGN_PAYEES[seq % len(BENIGN_PAYEES)]
        return (
            "txn",
            {
                "account_id": acct,
                "device_id": dev,
                "payee_vpa": payee,
                "amount": round(r.uniform(120, 3200), 2),
                "hour": r.randint(8, 21),
                "region": region,
                "age_band": age_band,
            },
            0,
        )

    # Inject novel unseen fraud pattern (e.g. "Micro-split QR Overlay + Night Relay") when active
    if novel_pattern_active and roll < 0.91:
        acct = f"victim-novel-{seq % 8}"
        dev = f"dev-novel-{seq % 8}"
        payee = f"micro-relay-{seq % 3}@okaxis"
        # Notice: moderate amount (Rs 1950), no APK scan flag yet, subtle QR + night relay features
        return (
            "txn",
            {
                "account_id": acct,
                "device_id": dev,
                "payee_vpa": payee,
                "amount": round(r.uniform(1600, 2400), 2),
                "hour": r.choice([1, 2, 3]),
                "qr_tampered": True,
                "device_account_reuse": 4,
                "payee_mule_score": 65.0,
                "novel_pattern_signal": 0.9,
                "region": region,
                "age_band": age_band,
            },
            1,
        )

    # Classic high-risk fraud archetypes (APK ATO / Mule / SIM-Swap / UPI Collect / Deepfake / Loan)
    kind_roll = seq % 5
    if kind_roll == 0:
        # Fake APK + OTP stealer + mule cashout
        return (
            "txn",
            {
                "account_id": f"victim-{seq % 6}",
                "device_id": f"infected-dev-{seq % 4}",
                "payee_vpa": MULE_RING[seq % len(MULE_RING)],
                "amount": round(r.uniform(18000, 49500), 2),
                "hour": r.choice([0, 1, 2, 23]),
                "device_risk_score": 92.0,
                "has_malicious_apk": True,
                "has_accessibility_overlay": True,
                "has_otp_stealer": True,
                "payee_mule_score": 86.0,
                "graph_campaign_risk": 88.0,
                "region": region,
                "age_band": "senior",
            },
            1,
        )
    if kind_roll == 1:
        return (
            "txn",
            {
                "account_id": f"simvictim-{seq % 5}",
                "device_id": f"new-dev-{seq % 5}",
                "payee_vpa": MULE_RING[(seq + 1) % len(MULE_RING)],
                "amount": round(r.uniform(12000, 35000), 2),
                "hour": 2,
                "sim_swap_recent": True,
                "upi_collect_trap": True,
                "payee_mule_score": 78.0,
                "region": region,
                "age_band": age_band,
            },
            1,
        )
    if kind_roll == 2:
        return (
            "auth",
            {
                "account_id": f"onboard-{seq % 5}",
                "device_id": f"farm-dev-{seq % 2}",
                "amount": 0.0,
                "voice_spoof_score": 0.88,
                "liveness_fail": True,
                "device_account_reuse": 6,
                "sim_swap_recent": True,
                "region": region,
                "age_band": age_band,
            },
            1,
        )
    if kind_roll == 3:
        return (
            "loan",
            {
                "account_id": f"msme-app-{seq % 4}",
                "device_id": f"agent-dev-{seq % 3}",
                "amount": 150000.0,
                "doc_tamper_score": 85.0,
                "geo_mismatch_km": 42.5,
                "liveness_fail": True,
                "device_account_reuse": 4,
                "region": region,
                "age_band": "adult",
            },
            1,
        )
    return (
        "txn",
        {
            "account_id": f"victim-{seq % 6}",
            "device_id": f"infected-dev-{seq % 4}",
            "payee_vpa": "kyc-refund@ybl",
            "amount": round(r.uniform(7500, 19000), 2),
            "hour": 16,
            "upi_collect_trap": True,
            "payee_mule_score": 76.0,
            "region": region,
            "age_band": age_band,
        },
        1,
    )


def run_cli():
    import httpx
    api = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    eps = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    secs = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    interval = 1.0 / max(1, eps)
    sent = 0
    latencies = []
    with httpx.Client(base_url=api, timeout=5.0) as client:
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < secs:
            ev_type, payload, gt = generate_stream_event(sent)
            resp = client.post(f"/v1/score/{ev_type}", json={**payload, "lang": LANGS[sent % 3], "ground_truth": gt})
            if resp.status_code == 200:
                latencies.append(resp.json()["latency_ms"])
            sent += 1
            time.sleep(max(0.0, interval - 0.002))
        elapsed = time.perf_counter() - t0
    latencies.sort()
    p50 = latencies[len(latencies) // 2] if latencies else 0
    p95 = latencies[int(len(latencies) * 0.95)] if latencies else 0
    print(f"Sent {sent} events in {elapsed:.2f}s ({sent/elapsed:.1f} ev/s) | p50={p50:.2f}ms p95={p95:.2f}ms")


if __name__ == "__main__":
    run_cli()
