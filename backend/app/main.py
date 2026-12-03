from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .config import settings
from .db import init_db
from .api import scan, lure, rescue, bank

@asynccontextmanager
async def lifespan(_):
    settings.storage_dir.mkdir(exist_ok=True)
    init_db()
    yield


app = FastAPI(title="APKShield", version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.origins, allow_methods=["GET", "POST"], allow_headers=["*"])


@app.get("/health")
def health():
    return {"ok": True, "env": settings.app_env}


for r in (scan.router, lure.router, rescue.router, bank.router):
    app.include_router(r)
