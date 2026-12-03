import io
import math
import struct
import wave
from PIL import Image, ImageDraw
from .conftest import make_apk


def _make_wav(freq: float = 220.0, secs: float = 0.5, sr: int = 16000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        frames = bytearray()
        for i in range(int(sr * secs)):
            val = int(16000 * math.sin(2 * math.pi * freq * i / sr))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


def _make_screenshot_bytes() -> bytes:
    img = Image.new("RGB", (240, 320), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 40, 220, 120], fill=(16, 185, 129))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue()


def test_on_device_and_scan_to_txn_join(client):
    # O1: On-device quick check in Hindi
    od = client.post(
        "/scan/on-device",
        json={
            "package": "com.fake.yono",
            "label": "YONO SBI",
            "permissions": [
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
            "device_id": "dev-join-1",
            "lang": "hi",
        },
    )
    assert od.status_code == 200
    assert od.json()["verdict"] == "malicious"

    # O2: Subsequent transaction on same device inherits device_risk_score and is held < 200ms with SHAP
    tx = client.post(
        "/v1/score/txn",
        json={
            "account_id": "acct-join-1",
            "device_id": "dev-join-1",
            "payee_vpa": "unknown-mule@ybl",
            "amount": 25000.0,
            "hour": 2,
            "lang": "hi",
            "ground_truth": 1,
        },
    )
    assert tx.status_code == 200
    j = tx.json()
    assert j["action"] in ("hold", "step_up")
    assert j["features"]["has_malicious_apk"] == 1
    assert j["latency_ms"] < 200.0
    assert len(j["shap_reasons"]) > 0


def test_allow_skips_shap_and_fast(client):
    r = client.post(
        "/v1/score/txn",
        json={
            "account_id": "clean-acct-1",
            "device_id": "clean-dev-1",
            "payee_vpa": "grocer@okicici",
            "amount": 450.0,
            "hour": 13,
            "lang": "en",
            "ground_truth": 0,
        },
    )
    assert r.status_code == 200
    j = r.json()
    assert j["action"] == "allow"
    assert j["shap_reasons"] == []
    assert j["latency_ms"] < 200.0


def test_upi_forensics_deepfake_and_loan(client):
    # O4: UPI collect trap + screenshot with invalid UTR
    u = client.post(
        "/v1/forensics/upi",
        data={"upi_uri": "upi://collect?pa=kyc-refund@fakehandle&pn=Unknown&am=4999", "claimed_utr": "12345", "lang": "kn"},
        files={"screenshot": ("pay.jpg", _make_screenshot_bytes(), "image/jpeg")},
    )
    assert u.status_code == 200
    assert u.json()["verdict"] == "malicious"

    # O5: Deepfake WAV + SIM swap
    df = client.post(
        "/v1/forensics/deepfake",
        data={"account_id": "a1", "device_id": "d1", "sim_swap_hours": "2.0", "liveness_score": "0.3", "device_account_reuse": "5"},
        files={"audio": ("voice.wav", _make_wav(), "audio/wav")},
    )
    assert df.status_code == 200
    assert df.json()["action"] == "hold"

    # O6: Loan statement balance mismatch + geo mismatch
    ln = client.post(
        "/v1/forensics/loan",
        json={
            "applicant_id": "msme-bad-1",
            "device_id": "agent-1",
            "statement_rows": [
                {"credit": 0, "debit": 0, "balance": 10000},
                {"credit": 50000, "debit": 0, "balance": 95000},  # math mismatch
            ],
            "claimed_lat": 12.97,
            "claimed_lon": 77.59,
            "field_lat": 13.45,
            "field_lon": 77.95,
            "duplicate_applicant_count": 3,
        },
    )
    assert ln.status_code == 200
    assert ln.json()["action"] == "hold"
    assert ln.json()["math_mismatches"] == 1
    assert ln.json()["geo_distance_km"] > 20.0


def test_msme_trust_and_consent_required(client):
    bad = client.post("/v1/trust/msme", json={"business_name": "Kaveri Kirana", "consent_granted": False})
    assert bad.status_code == 400
    ok = client.post("/v1/trust/msme", json={"business_name": "Kaveri Kirana", "consent_granted": True, "lang": "kn"})
    assert ok.status_code == 200
    assert ok.json()["trust_score"] >= 80.0
    assert ok.json()["tier"] == "Gold Verified"


def test_attack_chain_mule_graph_review_and_rescue(client):
    ac = client.post("/v1/demo/attack-chain?lang=kn")
    assert ac.status_code == 200
    j = ac.json()
    assert j["action"] == "hold"
    assert j["latency_ms"] < 200.0
    trace_id = j["trace_id"]

    # Mule graph has active rings
    mg = client.get("/v1/graph/mule?force=true").json()
    assert mg["stats"]["active_rings"] >= 1

    # Analyst review label
    rv = client.post(f"/v1/review/{trace_id}", json={"label": 1, "analyst_id": "ops-1"})
    assert rv.status_code == 200
    assert rv.json()["review_status"] == "resolved"

    # Rescue pack & PDF from trace_id
    pk = client.post("/rescue/pack", json={"trace_id": trace_id, "user": {"name": "Ramesh", "bank": "SBI", "amount_lost": "48500"}})
    assert pk.status_code == 200
    assert pk.json()["rbi_window"]["within_5_day_window"] is True
    pdf = client.post("/rescue/evidence.pdf", json={"trace_id": trace_id, "user": {"name": "Ramesh", "bank": "SBI"}})
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"


def test_federated_dp_benchmark_and_audit(client):
    client.post("/v1/trust/msme", json={"business_name": "Audit MSME", "consent_granted": True})
    fr = client.post("/v1/federated/round")
    assert fr.status_code == 200
    assert fr.json()["raw_data_shared"] is False
    assert fr.json()["epsilon_total"] > 0

    bm = client.post("/v1/demo/benchmark")
    assert bm.status_code == 200
    bj = bm.json()
    assert bj["baseline"]["p95_ms"] < 200.0
    assert bj["after_adaptation"]["recall"] >= bj["during_injected_drift"]["recall"]

    aud = client.get("/v1/audit/logs").json()
    assert len(aud["audit_logs"]) >= 1
    assert len(aud["consents"]) >= 1


def test_websocket_stream(client):
    with client.websocket_connect("/ws/stream") as ws:
        client.post("/v1/score/txn", json={"account_id": "ws-a", "device_id": "ws-d", "payee_vpa": "shop@okicici", "amount": 200.0})
        msg = ws.receive_json()
        assert "topic" in msg
