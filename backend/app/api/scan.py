import os, tempfile
from fastapi import APIRouter, UploadFile, File, Form, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..db import get_session, Scan, Sample, Indicator
from ..pipeline import orchestrator, url_qr
from ..security.upload_guard import check_apk
from ..graph.indicators import from_static
from ..explain import tts

router = APIRouter(prefix="/scan", tags=["scan"])


def _persist(db: Session, kind, lang, res, consent, static=None):
    sample_id = None
    if static and consent:   # indicators are stored ONLY with user consent
        s = db.scalar(select(Sample).where(Sample.sha256 == static["sha256"]))
        if not s:
            s = Sample(sha256=static["sha256"], package=static["package"], cert_sha256=static["cert_sha256"], verdict=res["verdict"])
            db.add(s); db.flush()
            for k, v in from_static(static):
                db.add(Indicator(kind=k, value=v, sample_id=s.id))
        sample_id = s.id
    # the stored result is trimmed: no file paths, no user text
    row = Scan(kind=kind, lang=lang, verdict=res["verdict"], score=res["score"],
               result={k: v for k, v in res.items() if k not in ("lure",)}, sample_id=sample_id, consent_share=int(consent))
    db.add(row); db.commit()
    return row.id


@router.post("")
async def scan(kind: str = Form("apk"), lang: str = Form("en"), consent_share: bool = Form(False),
               url: str | None = Form(None), text: str | None = Form(None),
               file: UploadFile | None = File(None), db: Session = Depends(get_session)):
    if kind == "apk":
        if not file:
            raise HTTPException(400, "file required")
        fd, path = tempfile.mkstemp(suffix=".apk")
        try:
            size = 0
            with os.fdopen(fd, "wb") as out:
                while chunk := await file.read(1 << 20):
                    size += len(chunk); out.write(chunk)
                    if size > 200 * 1024 * 1024:
                        raise HTTPException(413, "File too large")
            check_apk(path, size)
            res = orchestrator.scan_apk(path, lang, text)
            res["scan_id"] = _persist(db, "apk", lang, res, consent_share, res["static"])
        finally:
            if os.path.exists(path):
                os.remove(path)       # uploads are deleted immediately after analysis
        return res
    if kind == "qr":
        if not file:
            raise HTTPException(400, "image required")
        decoded = url_qr.decode_qr(await file.read())
        if not decoded:
            raise HTTPException(422, "Could not read a QR code from the image")
        res = orchestrator.scan_url(decoded, lang); res["decoded"] = decoded
    elif kind == "url":
        if not url:
            raise HTTPException(400, "url required")
        res = orchestrator.scan_url(url, lang)
    else:
        raise HTTPException(400, "kind must be apk, url or qr")
    res["scan_id"] = _persist(db, kind, lang, res, False)
    return res


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_session)):
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(404)
    return {"scan_id": row.id, **row.result}


@router.get("/{scan_id}/voice")
def voice(scan_id: int, db: Session = Depends(get_session)):
    from fastapi.responses import Response
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(404)
    ex = row.result["explanation"]
    audio = tts.speak(" ".join([ex["headline"], ex["action"]] + ex["reasons"][:3]), row.lang)
    if not audio:
        raise HTTPException(503, "TTS unavailable; use browser speech synthesis")
    return Response(audio, media_type="audio/mpeg")
