import os
import tempfile
from fastapi import APIRouter, UploadFile, File, Form, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..db import get_session, Scan, Sample, Indicator
from ..pipeline import orchestrator, url_qr, impersonation, lure_classifier, upi_forensics
from ..ml import features, scorer
from ..explain import reasons as explain_i18n, tts
from ..security.upload_guard import check_apk
from ..graph.indicators import from_static, device_token as hmac_token
from ..streaming.feature_store import feature_store
from ..streaming.bus import bus
from ..adaptive.audit import log_consent

router = APIRouter(prefix="/scan", tags=["scan"])


def _persist(db: Session, kind, lang, res, consent, static=None):
    sample_id = None
    if static and consent:   # indicators are stored ONLY with user consent
        s = db.scalar(select(Sample).where(Sample.sha256 == static["sha256"]))
        if not s:
            s = Sample(sha256=static["sha256"], package=static["package"], cert_sha256=static["cert_sha256"], verdict=res["verdict"])
            db.add(s)
            db.flush()
            for k, v in from_static(static):
                db.add(Indicator(kind=k, value=v, sample_id=s.id))
        sample_id = s.id
        log_consent(db, static["sha256"], "indicator_sharing", True, {"kind": kind})
    # the stored result is trimmed: no file paths, no user text
    row = Scan(
        kind=kind,
        lang=lang,
        verdict=res["verdict"],
        score=res["score"],
        result={k: v for k, v in res.items() if k not in ("lure",)},
        sample_id=sample_id,
        consent_share=int(consent),
    )
    db.add(row)
    db.commit()
    return row.id


@router.post("")
async def scan(
    kind: str = Form("apk"),
    lang: str = Form("en"),
    consent_share: bool = Form(False),
    url: str | None = Form(None),
    text: str | None = Form(None),
    device_id: str | None = Form(None),
    file: UploadFile | None = File(None),
    db: Session = Depends(get_session),
):
    if kind == "apk":
        if not file:
            raise HTTPException(400, "file required")
        fd, path = tempfile.mkstemp(suffix=".apk")
        try:
            size = 0
            with os.fdopen(fd, "wb") as out:
                while chunk := await file.read(1 << 20):
                    size += len(chunk)
                    out.write(chunk)
                    if size > 200 * 1024 * 1024:
                        raise HTTPException(413, "File too large")
            check_apk(path, size)
            res = orchestrator.scan_apk(path, lang, text, device_id=device_id)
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
        if decoded.lower().startswith("upi://"):
            upi_res = upi_forensics.analyze_upi_payload(decoded)
            exp = explain_i18n.render(upi_res["verdict"], [{"code": c, "impact": 1} for c in upi_res["reason_codes"]], lang)
            res = {"kind": "qr", "decoded": decoded, **upi_res, "explanation": exp}
        else:
            res = orchestrator.scan_url(decoded, lang, device_id=device_id)
            res["decoded"] = decoded
    elif kind == "url":
        if not url:
            raise HTTPException(400, "url required")
        res = orchestrator.scan_url(url, lang, device_id=device_id)
    else:
        raise HTTPException(400, "kind must be apk, url or qr")
    res["scan_id"] = _persist(db, kind, lang, res, False)
    return res


class OnDeviceScanIn(BaseModel):
    package: str = ""
    label: str = ""
    cert_sha256: str | None = None
    permissions: list[str] = []
    domains: list[str] = []
    lure_text: str | None = None
    device_id: str | None = None
    lang: str = "en"


@router.post("/on-device")
def on_device_scan(body: OnDeviceScanIn):
    """Sub-50 ms lightweight on-device manifest/permission metadata triage (O1)."""
    st = {
        "sha256": "ondev-" + hmac_token(f"{body.package}:{body.label}")[:16],
        "package": body.package,
        "label": body.label,
        "cert_sha256": body.cert_sha256,
        "permissions": body.permissions,
        "api_hits": [],
        "domains": body.domains,
        "ip_urls": 0,
        "webview_assets": 0,
        "packer": None,
    }
    imp = impersonation.check(body.package, body.label, body.cert_sha256)
    lure = lure_classifier.classify(body.lure_text) if body.lure_text else None
    feats = features.build(st, imp, lure)
    risk = scorer.score(feats, is_genuine=bool(imp["is_genuine"]))
    if body.device_id:
        dev_tok = hmac_token(body.device_id)
        feature_store.record_scan_verdict(
            dev_tok, risk["verdict"], risk["score"], permissions=body.permissions, bank_impersonated=imp.get("bank")
        )
        bus.publish("scan", {"device_token": dev_tok, "verdict": risk["verdict"], "score": risk["score"], "kind": "on_device"})
    return {
        "kind": "on_device",
        "verdict": risk["verdict"],
        "score": risk["score"],
        "impersonation": imp,
        "reasons": risk["reasons"],
        "explanation": explain_i18n.render(risk["verdict"], risk["reasons"], body.lang, imp.get("bank")),
    }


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
