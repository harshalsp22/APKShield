from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from ..db import get_session, Indicator, Sample, Scan
from ..graph import campaigns as cg
from ..graph.indicators import device_token
from .deps import bank_auth

router = APIRouter(prefix="/bank", tags=["bank"], dependencies=[Depends(bank_auth)])


class IndicatorIn(BaseModel):
    kind: str          # hash | cert | domain
    value: str
    source: str        # mock bank id


@router.get("/indicators")
def indicators(since_id: int = 0, db: Session = Depends(get_session)):
    rows = db.scalars(select(Indicator).where(Indicator.id > since_id).order_by(Indicator.id).limit(1000))
    return [{"id": r.id, "kind": r.kind, "value": r.value, "source": r.source, "created": r.created.isoformat()} for r in rows]


@router.post("/indicators")
def push(items: list[IndicatorIn], db: Session = Depends(get_session)):
    for i in items:
        db.add(Indicator(kind=i.kind, value=i.value, source=i.source))
    db.commit()
    return {"accepted": len(items)}


@router.get("/campaigns")
def campaigns(db: Session = Depends(get_session)):
    return cg.campaigns(db)


@router.get("/triage")
def triage(db: Session = Depends(get_session)):
    rows = db.scalars(select(Sample).order_by(Sample.first_seen.desc()).limit(100))
    return [{"id": s.id, "sha256": s.sha256, "package": s.package, "verdict": s.verdict, "first_seen": s.first_seen.isoformat()} for s in rows]


class DeviceIn(BaseModel):
    device_id: str
    installed_packages: list[str] = []


@router.post("/device-risk")
def device_risk(body: DeviceIn, db: Session = Depends(get_session)):
    """Bank sends its own device id + package list. We match packages against known-bad samples
    and return a step-up signal. The device id is HMAC-tokenised, never stored raw."""
    bad = set(db.scalars(select(Sample.package).where(Sample.verdict != "safe", Sample.package.is_not(None))))
    hit = sorted(set(body.installed_packages) & bad)
    return {"device_token": device_token(body.device_id), "risk": "high" if hit else "low",
            "matched_packages": hit, "action": "step_up_authentication" if hit else "none"}
