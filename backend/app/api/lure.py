from fastapi import APIRouter
from pydantic import BaseModel
from ..pipeline import orchestrator

router = APIRouter(prefix="/lure", tags=["lure"])


class LureIn(BaseModel):
    text: str
    lang: str = "en"


@router.post("")
def lure(body: LureIn):
    return orchestrator.scan_lure(body.text, body.lang)   # text is NOT stored
