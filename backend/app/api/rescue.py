from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..db import get_session, Scan, DecisionRecord
from ..pipeline.orchestrator import RESCUE_STEPS
from ..report import evidence_pdf
from ..adaptive.audit import log_audit

router = APIRouter(prefix="/rescue", tags=["rescue"])


class RescueIn(BaseModel):
    scan_id: int | None = None
    trace_id: str | None = None
    incident_date: str | None = None
    user: dict = {}


def _five_day_window(incident_date: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    if incident_date:
        try:
            inc = datetime.fromisoformat(incident_date.replace("Z", "+00:00"))
            if inc.tzinfo is None:
                inc = inc.replace(tzinfo=timezone.utc)
        except Exception:
            inc = now
    else:
        inc = now
    deadline = inc + timedelta(days=5)
    remaining = max(0.0, round((deadline - now).total_seconds() / 86400.0, 2))
    return {
        "incident_at": inc.isoformat(),
        "rbi_5day_deadline": deadline.isoformat(),
        "days_remaining": remaining,
        "within_5_day_window": remaining > 0,
    }


def _build_rescue_context(db: Session, body: RescueIn) -> tuple[dict, str]:
    lang = "en"
    res: dict = {"rescue_steps": RESCUE_STEPS}
    if body.scan_id is not None:
        row = db.get(Scan, body.scan_id)
        if not row:
            raise HTTPException(404, "Scan not found")
        res.update(row.result)
        lang = row.lang
    elif body.trace_id:
        dec = db.scalar(select(DecisionRecord).where(DecisionRecord.trace_id == body.trace_id))
        if not dec:
            raise HTTPException(404, "Decision trace not found")
        lang = dec.lang
        res.update({
            "verdict": dec.action,
            "score": dec.risk_score,
            "trace_id": dec.trace_id,
            "event_type": dec.event_type,
            "explanation": dec.explanation,
            "shap_reasons": dec.shap_reasons,
            "static": {"package": "txn-linked-device", "label": dec.event_type, "sha256": dec.device_token or "", "domains": []},
        })
    else:
        res.update({"verdict": "hold", "score": 90.0, "explanation": {"reasons": ["Suspected digital payment / APK fraud reported via Rescue Mode."]}, "static": {}})
    return res, lang


@router.get("/steps")
def steps():
    return {
        "steps": RESCUE_STEPS,
        "helpline": "1930",
        "portal": "https://cybercrime.gov.in",
        "report_within_days": 5,
        **_five_day_window(),
    }


@router.post("/pack")
def rescue_pack(body: RescueIn, db: Session = Depends(get_session)):
    res, lang = _build_rescue_context(db, body)
    win = _five_day_window(body.incident_date)
    u = body.user or {}
    ncrp_prefill = {
        "helpline": "1930",
        "portal": "https://cybercrime.gov.in",
        "category": "Online Financial Fraud / Fake Banking APK / UPI Fraud",
        "complainant_name": u.get("name", ""),
        "bank_name": u.get("bank", ""),
        "account_last4": u.get("account_last4", ""),
        "amount_lost_inr": u.get("amount_lost", ""),
        "utr_or_txn_ids": u.get("txn_ids", ""),
        "suspect_vpa_or_url": u.get("suspect_vpa", ""),
        "trace_id": res.get("trace_id", ""),
        "apk_sha256": (res.get("static") or {}).get("sha256", ""),
        "reasons": (res.get("explanation") or {}).get("reasons", []),
        **win,
    }
    log_audit(db, "citizen", "rescue_pack_generated", {"scan_id": body.scan_id, "trace_id": body.trace_id}, trace_id=body.trace_id)
    return {
        "lang": lang,
        "rbi_window": win,
        "ncrp_1930_prefill": ncrp_prefill,
        "bank_dispute_summary": (
            f"URGENT RBI 5-Day Liability Claim: Report unauthorized/fraudulent payment "
            f"(Amount: INR {u.get('amount_lost', 'N/A')}, UTR: {u.get('txn_ids', 'N/A')}) "
            f"linked to trace {res.get('trace_id', body.scan_id)}. Evidence attached."
        ),
        "rescue_steps": RESCUE_STEPS,
    }


@router.post("/evidence.pdf")
def evidence(body: RescueIn, db: Session = Depends(get_session)):
    res, lang = _build_rescue_context(db, body)
    log_audit(db, "citizen", "rescue_pdf_downloaded", {"scan_id": body.scan_id, "trace_id": body.trace_id}, trace_id=body.trace_id)
    return Response(evidence_pdf.build(res, body.user, lang), media_type="application/pdf")
