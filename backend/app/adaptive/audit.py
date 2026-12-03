"""DPDP Act & RBI-aligned Consent & Audit Trail helpers (O9)."""
from __future__ import annotations

from sqlalchemy.orm import Session
from ..db import AuditLog, ConsentRecord
from ..graph.indicators import device_token as hmac_token


def log_consent(db: Session, subject_id: str, purpose: str, granted: bool, scope: dict | None = None) -> ConsentRecord:
    tok = hmac_token(subject_id)
    rec = ConsentRecord(subject_token=tok, purpose=purpose, granted=int(granted), scope=scope or {})
    db.add(rec)
    db.add(AuditLog(actor=tok, action=f"consent:{purpose}:{'grant' if granted else 'revoke'}", detail={"purpose": purpose, "granted": granted}))
    db.commit()
    return rec


def log_audit(db: Session, actor: str, action: str, detail: dict | None = None, trace_id: str | None = None) -> AuditLog:
    row = AuditLog(trace_id=trace_id, actor=actor, action=action, detail=detail or {})
    db.add(row)
    db.commit()
    return row
