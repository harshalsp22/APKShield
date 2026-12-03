# APKShield — Track 1: Real-Time Digital Payments Fraud Detection & Prevention

Real-time, explainable, privacy-preserving defence from the fake banking/KYC APK to the mule account, with vernacular Citizen Shield (`en`/`hi`/`kn`) and Fraud Ops Command Center.

## Architecture
- **Streaming Backbone** ([bus.py](backend/app/streaming/bus.py)): Redpanda/Kafka-compatible topics (`scan`, `txn`, `auth`, `loan`, `decisions`, `intel`, `drift`) with `trace_id` and live `/ws/stream` WebSocket fanout.
- **Online Feature Store** ([feature_store.py](backend/app/streaming/feature_store.py)): Redis-compatible sliding-window velocity, amount deviation, auth/SIM-swap posture, and live device-risk join from APK/URL/QR scan verdicts.
- **Sliding-Window Mule & Campaign Graph** ([mule_graph.py](backend/app/graph/mule_graph.py)): NetworkX graph joining malware campaigns, C2 domains, devices, accounts, and mule rings; precomputes `mule_score` back into the online store.
- **Sub-200ms Real-Time Scorer** ([scorer_rt.py](backend/app/realtime/scorer_rt.py)): XGBoost + rules fusion (`allow` / `step_up` / `hold`), computing SHAP attributions only on non-allow decisions, plus stage-by-stage latency telemetry (`p50`/`p95`/`p99`).
- **Multi-Domain Forensics & Trust**:
  - On-device & cloud APK static + behavioral sandbox ([orchestrator.py](backend/app/pipeline/orchestrator.py), [sandbox.py](backend/app/pipeline/dynamic/sandbox.py))
  - UPI collect trap, tampered QR & ELA fake payment screenshot detection ([upi_forensics.py](backend/app/pipeline/upi_forensics.py))
  - Deepfake voice-clone, liveness & SIM-swap checks ([deepfake_checks.py](backend/app/pipeline/deepfake_checks.py))
  - NBFC/MSME loan statement math, PDF tamper & field geo-fence checks ([doc_forensics.py](backend/app/pipeline/doc_forensics.py))
  - Consented MSME Trust Score from mocked UIDAI/DigiLocker/ONDC signals ([msme_trust.py](backend/app/trust/msme_trust.py))
- **Adaptive Loop & Privacy**: River `ADWIN` concept drift detection ([drift.py](backend/app/adaptive/drift.py)), Differential Privacy `FedAvg` across 3 mock bank nodes ([federated.py](backend/app/adaptive/federated.py)), DPDP consent & audit logs ([audit.py](backend/app/adaptive/audit.py)), and 5-day RBI Rescue Mode PDF/1930 pack ([rescue.py](backend/app/api/rescue.py)).

## Quick Run
```bash
# Backend
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# Tests
python -m pytest -v

# Event stream simulator (50 events/s)
python simulator/stream_simulator.py http://localhost:8000 50 5

# Frontend
cd frontend
npm install
npm run dev   # Citizen Shield at http://localhost:3000, Bank Command at http://localhost:3000/bank
```

Or run the full stack (Redpanda + Redis + FastAPI + Next.js) via `docker compose up --build`.
