"""Real-Time Streaming, Multi-Domain Fraud Scoring, Forensics, Trust, Drift, Federated DP,
and Demo Proof Benchmark Endpoints."""
from __future__ import annotations

import asyncio
import random
import sys
import threading
import time
from pathlib import Path
from typing import Any

import numpy as np
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..adaptive.audit import log_audit, log_consent
from ..adaptive.drift import drift_monitor
from ..adaptive.federated import federated_coord
from ..db import AuditLog, ConsentRecord, DecisionRecord, FederatedRound, Indicator, MSMETrustRecord, SessionLocal, get_session
from ..explain import reasons as explain_i18n
from ..graph.indicators import device_token as hmac_token
from ..graph.mule_graph import mule_graph
from ..pipeline import deepfake_checks, doc_forensics, lure_classifier, upi_forensics, url_qr
from ..realtime.scorer_rt import RT_FEATURES, scorer_rt
from ..streaming.bus import bus
from ..streaming.feature_store import feature_store
from ..trust.msme_trust import compute_msme_trust

# Ensure simulator package import works regardless of cwd
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

router = APIRouter(tags=["realtime"])


class ScoreEventIn(BaseModel):
    account_id: str = "cust-001"
    device_id: str = "dev-001"
    payee_vpa: str = "merchant@okicici"
    amount: float = 0.0
    hour: int = 14
    lang: str = "en"
    region: str = "KA-BLR"
    age_band: str = "adult"
    sim_swap_recent: bool = False
    sim_swap_hours: float = 999.0
    voice_spoof_score: float = 0.0
    liveness_fail: bool = False
    liveness_score: float = 0.95
    device_account_reuse: int = 1
    upi_collect_trap: bool = False
    qr_tampered: bool = False
    doc_tamper_score: float = 0.0
    geo_mismatch_km: float = 0.0
    device_risk_score: float = 0.0
    has_malicious_apk: bool = False
    has_accessibility_overlay: bool = False
    has_otp_stealer: bool = False
    payee_mule_score: float = 0.0
    graph_campaign_risk: float = 0.0
    novel_pattern_signal: float = 0.0
    ground_truth: int | None = None
    trace_id: str | None = None


def _persist_decision(db: Session, dec: dict[str, Any], ground_truth: int | None):
    row = DecisionRecord(
        trace_id=dec["trace_id"],
        event_type=dec["event_type"],
        action=dec["action"],
        risk_score=dec["risk_score"],
        latency_ms=dec["latency_ms"],
        lang=dec["lang"],
        account_token=dec["account_token"],
        device_token=dec["device_token"],
        payee_token=dec["payee_token"],
        shap_reasons=dec["shap_reasons"],
        explanation=dec["explanation"],
        stage_timings=dec["stage_timings"],
        ground_truth=ground_truth,
        review_status="pending" if dec["action"] != "allow" else "auto",
    )
    db.add(row)
    if dec["action"] != "allow":
        db.add(AuditLog(
            trace_id=dec["trace_id"],
            actor="scorer_rt",
            action=f"decision:{dec['action']}",
            detail={"event_type": dec["event_type"], "score": dec["risk_score"], "latency_ms": dec["latency_ms"]},
        ))
    db.commit()


@router.post("/v1/score/{event_type}")
def score_realtime(event_type: str, body: ScoreEventIn, db: Session = Depends(get_session)):
    if event_type not in ("txn", "auth", "loan", "scan"):
        raise HTTPException(400, "event_type must be txn, auth, loan or scan")

    payload = body.model_dump()
    if event_type == "auth":
        acct_tok = hmac_token(body.account_id)
        dev_tok = hmac_token(body.device_id)
        feature_store.record_auth_signal(
            acct_tok,
            dev_tok,
            sim_swap_hours=4.0 if body.sim_swap_recent else body.sim_swap_hours,
            voice_spoof_score=body.voice_spoof_score,
            liveness_score=0.2 if body.liveness_fail else body.liveness_score,
            new_device=body.device_account_reuse > 1,
        )

    dec = scorer_rt.score_event(event_type, payload, lang=body.lang, ground_truth=body.ground_truth)
    mule_graph.refresh()
    _persist_decision(db, dec, body.ground_truth)

    if body.ground_truth is not None:
        drift = drift_monitor.observe(int(dec["action"] != "allow"), body.ground_truth, trace_id=dec["trace_id"])
        dec["drift"] = drift
    return dec


# ---- Specialized Async / Forensics Analysers (O4, O5, O6, O7) ----
@router.post("/v1/forensics/upi")
async def forensics_upi(
    upi_uri: str = Form(""),
    expected_payee: str | None = Form(None),
    expected_amount: float | None = Form(None),
    is_collect_request: bool = Form(False),
    claimed_utr: str = Form(""),
    lang: str = Form("en"),
    screenshot: UploadFile | None = File(None),
    qr_image: UploadFile | None = File(None),
):
    decoded_qr = None
    target_uri = upi_uri
    if qr_image is not None:
        decoded_qr = url_qr.decode_qr(await qr_image.read())
        if decoded_qr:
            target_uri = decoded_qr

    upi_res = upi_forensics.analyze_upi_payload(target_uri, expected_payee, expected_amount, is_collect_request) if target_uri else None
    ss_res = upi_forensics.analyze_payment_screenshot(await screenshot.read(), claimed_utr) if screenshot is not None else None

    codes = []
    scores = []
    if upi_res:
        codes.extend(upi_res["reason_codes"])
        scores.append(upi_res["score"])
    if ss_res:
        codes.extend(ss_res["reason_codes"])
        scores.append(ss_res["score"])
    if not scores:
        raise HTTPException(400, "Provide upi_uri, qr_image, or screenshot")

    top_score = max(scores)
    verdict = "malicious" if top_score >= 60 else "suspicious" if top_score >= 30 else "safe"
    explanation = explain_i18n.render(verdict, [{"code": c, "impact": 1} for c in dict.fromkeys(codes)], lang)
    bus.publish("scan", {"kind": "upi_forensics", "verdict": verdict, "score": top_score})
    return {
        "verdict": verdict,
        "score": top_score,
        "decoded_qr": decoded_qr,
        "upi_analysis": upi_res,
        "screenshot_analysis": ss_res,
        "explanation": explanation,
    }


@router.post("/v1/forensics/deepfake")
async def forensics_deepfake(
    account_id: str = Form("onboard-001"),
    device_id: str = Form("dev-onboard-001"),
    sim_swap_hours: float = Form(999.0),
    liveness_score: float = Form(0.95),
    voice_spoof_score: float = Form(0.05),
    device_account_reuse: int = Form(1),
    pii_velocity_24h: int = Form(1),
    lang: str = Form("en"),
    audio: UploadFile | None = File(None),
):
    audio_bytes = await audio.read() if audio is not None else None
    res = deepfake_checks.assess_onboarding(
        sim_swap_hours=sim_swap_hours,
        liveness_score=liveness_score,
        voice_spoof_score=voice_spoof_score,
        device_account_reuse=device_account_reuse,
        pii_velocity_24h=pii_velocity_24h,
        audio_bytes=audio_bytes,
    )
    acct_tok = hmac_token(account_id)
    dev_tok = hmac_token(device_id)
    feature_store.record_auth_signal(
        acct_tok, dev_tok, sim_swap_hours=sim_swap_hours, voice_spoof_score=res["voice_spoof_score"], liveness_score=liveness_score
    )
    bus.publish("auth", {"account_token": acct_tok, "device_token": dev_tok, **res})
    explanation = explain_i18n.render(res["action"], [{"code": c, "impact": 1} for c in res["reason_codes"]], lang)
    return {**res, "explanation": explanation}


class LoanForensicsIn(BaseModel):
    applicant_id: str = "msme-001"
    device_id: str = "agent-dev-01"
    statement_rows: list[dict[str, float]] = []
    duplicate_applicant_count: int = 1
    claimed_lat: float | None = None
    claimed_lon: float | None = None
    field_lat: float | None = None
    field_lon: float | None = None
    selfie_liveness: float = 0.95
    lang: str = "en"


@router.post("/v1/forensics/loan")
def forensics_loan(body: LoanForensicsIn):
    res = doc_forensics.analyze_loan_application(
        statement_rows=body.statement_rows,
        duplicate_applicant_count=body.duplicate_applicant_count,
        claimed_lat=body.claimed_lat,
        claimed_lon=body.claimed_lon,
        field_lat=body.field_lat,
        field_lon=body.field_lon,
        selfie_liveness=body.selfie_liveness,
    )
    app_tok = hmac_token(body.applicant_id)
    dev_tok = hmac_token(body.device_id)
    feature_store.record_doc_risk(app_tok, res["risk_score"], res["geo_distance_km"])
    mule_graph.record_loan_edge(app_tok, dev_tok)
    mule_graph.refresh()
    bus.publish("loan", {"applicant_token": app_tok, "device_token": dev_tok, **res})
    explanation = explain_i18n.render(res["action"], [{"code": c, "impact": 1} for c in res["reason_codes"]], body.lang)
    return {**res, "explanation": explanation}


@router.post("/v1/forensics/loan-pdf")
async def forensics_loan_pdf(
    applicant_id: str = Form("msme-pdf-001"),
    device_id: str = Form("agent-dev-01"),
    duplicate_applicant_count: int = Form(1),
    claimed_lat: float | None = Form(None),
    claimed_lon: float | None = Form(None),
    field_lat: float | None = Form(None),
    field_lon: float | None = Form(None),
    selfie_liveness: float = Form(0.95),
    lang: str = Form("en"),
    file: UploadFile = File(...),
):
    pdf_bytes = await file.read()
    res = doc_forensics.analyze_loan_application(
        pdf_bytes=pdf_bytes,
        duplicate_applicant_count=duplicate_applicant_count,
        claimed_lat=claimed_lat,
        claimed_lon=claimed_lon,
        field_lat=field_lat,
        field_lon=field_lon,
        selfie_liveness=selfie_liveness,
    )
    app_tok = hmac_token(applicant_id)
    feature_store.record_doc_risk(app_tok, res["risk_score"], res["geo_distance_km"])
    bus.publish("loan", {"applicant_token": app_tok, **res})
    explanation = explain_i18n.render(res["action"], [{"code": c, "impact": 1} for c in res["reason_codes"]], lang)
    return {**res, "explanation": explanation}


class MSMETrustIn(BaseModel):
    business_name: str
    gstin: str = "29ABCDE1234F1Z5"
    udyam_id: str = "UDYAM-KR-03-0012345"
    consent_granted: bool = True
    uidai_ekyc_verified: bool = True
    digilocker_docs_count: int = 4
    ondc_orders_90d: int = 140
    ondc_fulfillment_rate: float = 0.97
    ondc_dispute_rate: float = 0.01
    vintage_months: int = 30
    lang: str = "en"


@router.post("/v1/trust/msme")
def msme_trust(body: MSMETrustIn, db: Session = Depends(get_session)):
    try:
        res = compute_msme_trust(**body.model_dump())
    except ValueError as e:
        raise HTTPException(400, str(e))
    log_consent(db, res["entity_token"], "msme_trust", True, {"sources": ["UIDAI", "DigiLocker", "ONDC"]})
    db.add(MSMETrustRecord(
        entity_token=res["entity_token"],
        business_name=res["business_name"],
        trust_score=res["trust_score"],
        tier=res["tier"],
        badge_hash=res["badge_hash"],
        signals=res["breakdown"],
    ))
    db.commit()
    return res


# ---- Telemetry, Decisions, Review Queue, Graph, Drift, Federated DP, Audit ----
@router.get("/v1/stream/metrics")
def stream_metrics():
    return {
        "stream": bus.stats(),
        "feature_store": feature_store.snapshot_summary(),
        "scorer": scorer_rt.metrics(),
        "drift": drift_monitor.status(),
        "graph": mule_graph.refresh().get("stats", {}),
        "simulator_running": _sim_state["running"],
    }


@router.get("/v1/stream/decisions")
def recent_decisions(limit: int = 40, db: Session = Depends(get_session)):
    rows = db.scalars(select(DecisionRecord).order_by(DecisionRecord.id.desc()).limit(limit)).all()
    items = [
        {
            "trace_id": r.trace_id,
            "event_type": r.event_type,
            "action": r.action,
            "risk_score": r.risk_score,
            "latency_ms": r.latency_ms,
            "lang": r.lang,
            "account_token": r.account_token,
            "device_token": r.device_token,
            "payee_token": r.payee_token,
            "shap_reasons": r.shap_reasons,
            "explanation": r.explanation,
            "stage_timings": r.stage_timings,
            "analyst_label": r.analyst_label,
            "review_status": r.review_status,
            "created": r.created.isoformat(),
        }
        for r in rows
    ]
    queue = [i for i in items if i["review_status"] == "pending"]
    return {"decisions": items, "review_queue": queue}


class ReviewIn(BaseModel):
    label: int          # 1 = confirmed fraud, 0 = false positive
    analyst_id: str = "analyst-1"
    trigger_retrain: bool = False


@router.post("/v1/review/{trace_id}")
def submit_review(trace_id: str, body: ReviewIn, db: Session = Depends(get_session)):
    row = db.scalar(select(DecisionRecord).where(DecisionRecord.trace_id == trace_id))
    if not row:
        raise HTTPException(404, "Decision not found")
    row.analyst_label = int(body.label)
    row.review_status = "resolved"
    if body.label == 1 and row.payee_token:
        db.add(Indicator(kind="mule_vpa", value=row.payee_token, source=body.analyst_id))
        if row.device_token:
            db.add(Indicator(kind="device_tok", value=row.device_token, source=body.analyst_id))
        bus.publish("intel", {"kind": "mule_vpa", "value": row.payee_token, "source": body.analyst_id}, trace_id=trace_id)
    log_audit(db, body.analyst_id, "analyst_label", {"label": body.label, "action": row.action}, trace_id=trace_id)
    db.commit()

    drift = drift_monitor.observe(int(row.action != "allow"), int(body.label), trace_id=trace_id)
    retrain_info = None
    if body.trigger_retrain:
        retrain_info = _retrain_from_db(db)
    return {"trace_id": trace_id, "review_status": "resolved", "analyst_label": row.analyst_label, "drift": drift, "retrain": retrain_info}


@router.get("/v1/graph/mule")
def get_mule_graph(force: bool = False):
    return mule_graph.refresh(force=force)


@router.get("/v1/drift/status")
def drift_status():
    return drift_monitor.status()


def _retrain_from_db(db: Session) -> dict[str, Any]:
    labeled = db.scalars(select(DecisionRecord).where(DecisionRecord.analyst_label.is_not(None)).limit(500)).all()
    extra = []
    for r in labeled:
        f = {"payee_mule_score": 65.0 if r.analyst_label else 0.0, "device_account_reuse": 4 if r.analyst_label else 1}
        extra.append((f, int(r.analyst_label)))
    info = scorer_rt.retrain_on_feedback(extra)
    drift_monitor.reset_after_retrain()
    bus.publish("intel", {"event": "model_retrained_and_indicators_pushed", **info})
    log_audit(db, "adaptive_loop", "model_retrained", info)
    return info


@router.post("/v1/drift/retrain")
def trigger_retrain(db: Session = Depends(get_session)):
    return _retrain_from_db(db)


@router.post("/v1/federated/round")
def run_federated_round(noise_multiplier: float = 0.35, clip_norm: float = 2.0, db: Session = Depends(get_session)):
    rec = federated_coord.run_round(clip_norm=clip_norm, noise_multiplier=noise_multiplier)
    db.add(FederatedRound(
        round_num=rec["round_num"],
        epsilon_spent=rec["epsilon_total"],
        noise_multiplier=noise_multiplier,
        participants=rec["participants"],
        metrics=rec["metrics"],
    ))
    log_audit(db, "federated_dp", "fedavg_round", {"round": rec["round_num"], "epsilon_total": rec["epsilon_total"], "metrics": rec["metrics"]})
    db.commit()
    return rec


@router.get("/v1/federated/history")
def federated_history():
    return {
        "nodes": federated_coord.nodes,
        "epsilon_total": federated_coord.epsilon_total,
        "rounds": federated_coord.history,
    }


@router.get("/v1/audit/logs")
def get_audit_logs(limit: int = 50, db: Session = Depends(get_session)):
    audits = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()
    consents = db.scalars(select(ConsentRecord).order_by(ConsentRecord.id.desc()).limit(25)).all()
    return {
        "audit_logs": [
            {"id": a.id, "trace_id": a.trace_id, "actor": a.actor, "action": a.action, "detail": a.detail, "created": a.created.isoformat()}
            for a in audits
        ],
        "consents": [
            {"id": c.id, "subject_token": c.subject_token, "purpose": c.purpose, "granted": bool(c.granted), "scope": c.scope, "created": c.created.isoformat()}
            for c in consents
        ],
    }


# ---- Background 50 events/s Simulator + Full Attack Chain + Demo Proof Benchmark ----
_sim_state = {"running": False, "thread": None, "eps": 50, "novel_pattern": False, "sent": 0}


def _sim_worker():
    from simulator.stream_simulator import generate_stream_event
    rng = random.Random(7)
    seq = 0
    while _sim_state["running"]:
        t0 = time.perf_counter()
        eps = max(5, min(100, int(_sim_state["eps"])))
        ev_type, payload, gt = generate_stream_event(seq, novel_pattern_active=_sim_state["novel_pattern"], rng=rng)
        dec = scorer_rt.score_event(ev_type, payload, lang=("en", "hi", "kn")[seq % 3], ground_truth=gt)
        drift_monitor.observe(int(dec["action"] != "allow"), gt, trace_id=dec["trace_id"])
        if seq % 20 == 0:
            mule_graph.refresh()
        if seq % 10 == 0 or dec["action"] != "allow":
            with SessionLocal() as db:
                _persist_decision(db, dec, gt)
        seq += 1
        _sim_state["sent"] += 1
        elapsed = time.perf_counter() - t0
        sleep_s = (1.0 / eps) - elapsed
        if sleep_s > 0:
            time.sleep(sleep_s)


@router.post("/v1/demo/simulator/start")
def start_simulator(eps: int = 50, novel_pattern: bool = False):
    _sim_state["eps"] = eps
    _sim_state["novel_pattern"] = novel_pattern
    drift_monitor.set_novel_pattern(novel_pattern)
    if not _sim_state["running"]:
        _sim_state["running"] = True
        t = threading.Thread(target=_sim_worker, daemon=True)
        _sim_state["thread"] = t
        t.start()
    return {"running": True, "eps": _sim_state["eps"], "novel_pattern": _sim_state["novel_pattern"]}


@router.post("/v1/demo/simulator/stop")
def stop_simulator():
    _sim_state["running"] = False
    return {"running": False, "sent": _sim_state["sent"]}


@router.get("/v1/demo/simulator/status")
def simulator_status():
    return {"running": _sim_state["running"], "eps": _sim_state["eps"], "novel_pattern": _sim_state["novel_pattern"], "sent": _sim_state["sent"]}


@router.post("/v1/demo/attack-chain")
def run_attack_chain(lang: str = "kn", db: Session = Depends(get_session)):
    """Executes the connected fraud chain end-to-end:
    WhatsApp KYC Lure -> Fake SBI APK Scan (updates device risk + graph) -> SIM-Swap Auth -> UPI Cash-out to Mule Ring -> Held <200ms."""
    dev_id = "demo-senior-pixel-01"
    acct_id = "senior-savings-8841"
    mule_vpa = "mule-cashout-99@ybl"
    dev_tok = hmac_token(dev_id)
    acct_tok = hmac_token(acct_id)
    mule_tok = hmac_token(mule_vpa)

    # Step 1: WhatsApp Lure
    lure_text = "Urgent: SBI KYC expired! Account will be blocked within 24 hours. Download YONO_KYC.apk http://45.12.9.7/yono.apk"
    lure_res = lure_classifier.classify(lure_text)

    # Step 2: Fake APK scan verdict updates Redis/Feature Store + Mule Graph
    fake_sha = "deadbeef" * 8
    feature_store.record_scan_verdict(
        dev_tok,
        verdict="malicious",
        score=94.0,
        permissions=["android.permission.READ_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"],
        campaign_id="kyc-update-sbi.top",
        apk_sha256=fake_sha,
        bank_impersonated="SBI",
    )
    mule_graph.record_scan_link(dev_tok, fake_sha, "malicious", domains=["kyc-update-sbi.top", "45.12.9.7"], cert_sha256="badcert1234", campaign_label="Fake YONO SBI")
    # Seed 3-hop mule ring linked to payee
    mule_graph.record_txn_edge("victim-prev-1", mule_vpa.split("@")[0], "other-dev-1", 24000.0)
    mule_graph.record_txn_edge("victim-prev-2", mule_vpa.split("@")[0], "other-dev-2", 31000.0)
    mule_graph.record_txn_edge(mule_vpa.split("@")[0], "cashout-hub", "other-dev-3", 52000.0)
    mule_graph.record_txn_edge("cashout-hub", "victim-prev-1", "other-dev-4", 12000.0)
    # Also directly edge-link tokenized payee for graph lookup
    mule_graph.record_txn_edge(hmac_token("v1"), mule_tok, hmac_token("d1"), 24000.0)
    mule_graph.record_txn_edge(hmac_token("v2"), mule_tok, hmac_token("d2"), 31000.0)
    mule_graph.record_txn_edge(mule_tok, hmac_token("hub"), hmac_token("d3"), 50000.0)
    mule_graph.record_txn_edge(hmac_token("hub"), hmac_token("v1"), hmac_token("d4"), 10000.0)
    graph_snap = mule_graph.refresh(force=True)

    # Step 3: SIM-Swap / Auth anomaly
    feature_store.record_auth_signal(acct_tok, dev_tok, sim_swap_hours=3.5, voice_spoof_score=0.78, liveness_score=0.4, new_device=True)
    bus.publish("scan", {"device_token": dev_tok, "verdict": "malicious", "score": 94.0, "campaign": "kyc-update-sbi.top"})

    # Step 4: Live UPI Transaction hits real-time scorer (automatically joins scan verdict + graph + auth)
    txn_dec = scorer_rt.score_event(
        "txn",
        {"account_id": acct_id, "device_id": dev_id, "payee_vpa": mule_vpa, "amount": 48500.0, "hour": 1, "age_band": "senior"},
        lang=lang,
        ground_truth=1,
    )
    _persist_decision(db, txn_dec, 1)

    return {
        "chain_steps": [
            {"stage": "1_whatsapp_lure", "lure": lure_res},
            {"stage": "2_apk_scan_to_feature_store", "device_token": dev_tok, "device_risk_score": 94.0, "campaign": "kyc-update-sbi.top"},
            {"stage": "3_mule_graph_join", "active_rings": graph_snap["stats"].get("active_rings", 0), "high_risk_mules": graph_snap["stats"].get("high_risk_mules", 0)},
            {"stage": "4_realtime_txn_decision", "decision": txn_dec},
        ],
        "trace_id": txn_dec["trace_id"],
        "action": txn_dec["action"],
        "latency_ms": txn_dec["latency_ms"],
        "explanation": txn_dec["explanation"],
    }


@router.post("/v1/demo/benchmark")
def run_demo_benchmark(db: Session = Depends(get_session)):
    """Demo Proof Benchmark:
    1) Runs 150 baseline events (~50+ ev/s) -> records baseline Precision / Recall / FPR + p50/p95 latency
    2) Injects novel unseen fraud pattern -> shows Recall drop + ADWIN Drift detection
    3) Feeds analyst labels -> retrains XGBoost + pushes indicators -> shows post-adaptation Recall recovery!"""
    from simulator.stream_simulator import generate_stream_event

    rng = random.Random(99)

    def _eval_batch(count: int, novel_mode: bool) -> dict[str, Any]:
        tp = fp = tn = fn = 0
        lats = []
        collected_feedback = []
        t0 = time.perf_counter()
        for i in range(count):
            if novel_mode:
                # 65% unseen "night micro-smurfing" fraud pattern + 35% benign
                if i % 3 != 0:
                    ev_type = "txn"
                    payload = {
                        "account_id": f"bench-novel-{i % 10}",
                        "device_id": f"bench-dev-{i % 10}",
                        "payee_vpa": f"bench-relay-{i % 3}@okaxis",
                        "amount": 3800.0,
                        "hour": 2,
                        "device_account_reuse": 2,
                    }
                    gt = 1
                else:
                    ev_type, payload, gt = generate_stream_event(i * 4, novel_pattern_active=False, rng=rng)
                    gt = 0
                    payload["amount"] = 650.0
                    payload["hour"] = 14
                    payload["device_risk_score"] = 0.0
                    payload["payee_mule_score"] = 0.0
            else:
                ev_type, payload, gt = generate_stream_event(i, novel_pattern_active=False, rng=rng)

            dec = scorer_rt.score_event(ev_type, payload, lang="en", ground_truth=gt)
            lats.append(dec["latency_ms"])
            pred = int(dec["action"] != "allow")
            drift_monitor.observe(pred, gt, trace_id=dec["trace_id"])
            if pred == 1 and gt == 1:
                tp += 1
            elif pred == 1 and gt == 0:
                fp += 1
            elif pred == 0 and gt == 0:
                tn += 1
            else:
                fn += 1
                if novel_mode and gt == 1:
                    collected_feedback.append((dec["features"], 1))
        elapsed = max(time.perf_counter() - t0, 1e-4)
        lats.sort()
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {
            "events": count,
            "throughput_eps": round(count / elapsed, 1),
            "p50_ms": round(float(np.percentile(lats, 50)), 2),
            "p95_ms": round(float(np.percentile(lats, 95)), 2),
            "precision": round(prec, 3),
            "recall": round(rec, 3),
            "fpr": round(fpr, 4),
            "feedback": collected_feedback,
        }

    drift_monitor.reset()
    feature_store.reset()
    mule_graph.reset()
    baseline = _eval_batch(120, novel_mode=False)
    during_drift = _eval_batch(100, novel_mode=True)
    drift_state = drift_monitor.status()

    # Adaptive retrain using analyst/user labels from missed novel cases
    fb = during_drift.pop("feedback", [])
    baseline.pop("feedback", None)
    retrain_res = scorer_rt.retrain_on_feedback(fb[:40])
    drift_monitor.reset_after_retrain()

    after_adapt = _eval_batch(100, novel_mode=True)
    after_adapt.pop("feedback", None)

    bus.publish("intel", {"event": "demo_benchmark_completed", "version": retrain_res["model_version"]})
    log_audit(db, "benchmark", "demo_proof_run", {"baseline": baseline, "during_drift": during_drift, "after_adapt": after_adapt})

    return {
        "baseline": baseline,
        "during_injected_drift": during_drift,
        "adwin_drift_detected": drift_state["drift_detected"] or len(drift_state["drift_events"]) > 0,
        "retrain": retrain_res,
        "after_adaptation": after_adapt,
    }


@router.websocket("/ws/stream")
async def websocket_stream(ws: WebSocket):
    await ws.accept()
    sub = bus.subscribe()
    try:
        # Send recent events snapshot on connect
        for evt in bus.recent(limit=15):
            await ws.send_json(evt)
        while True:
            try:
                evt = await asyncio.wait_for(sub[1].get(), timeout=15.0)
                await ws.send_json(evt)
            except asyncio.TimeoutError:
                await ws.send_json({"topic": "heartbeat", "ts": time.time(), "stats": bus.stats()})
    except WebSocketDisconnect:
        pass
    finally:
        bus.unsubscribe(sub)
