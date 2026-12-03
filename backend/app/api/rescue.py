from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session
from ..db import get_session, Scan
from ..pipeline.orchestrator import RESCUE_STEPS
from ..report import evidence_pdf

router = APIRouter(prefix="/rescue", tags=["rescue"])


class RescueIn(BaseModel):
    scan_id: int
    user: dict = {}


@router.get("/steps")
def steps():
    return {"steps": RESCUE_STEPS, "helpline": "1930", "portal": "https://cybercrime.gov.in", "report_within_days": 5}


@router.post("/evidence.pdf")
def evidence(body: RescueIn, db: Session = Depends(get_session)):
    row = db.get(Scan, body.scan_id)
    if not row:
        raise HTTPException(404)
    res = {**row.result, "rescue_steps": RESCUE_STEPS}
    return Response(evidence_pdf.build(res, body.user, row.lang), media_type="application/pdf")
