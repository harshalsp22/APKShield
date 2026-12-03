from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .config import settings
from .db import init_db
from .api import scan, lure, rescue, bank, realtime


@asynccontextmanager
async def lifespan(_):
    settings.storage_dir.mkdir(exist_ok=True)
    init_db()
    yield


app = FastAPI(title="APKShield Track 1 (Real-Time Fraud Defence)", version="0.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.origins,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"ok": True, "env": settings.app_env, "version": "0.2.0"}


for r in (scan.router, lure.router, rescue.router, bank.router, realtime.router):
    app.include_router(r)
