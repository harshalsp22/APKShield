from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]  # repo root


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")
    app_env: str = "dev"
    db_url: str = "sqlite:///./apkshield.db"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    bank_api_keys: str = "demo-bank-key-1"
    indicator_salt: str = "change-me"
    max_upload_mb: int = 60
    adb_path: str = ""
    redis_url: str = ""                 # e.g. redis://localhost:6379/0 (optional; in-memory fallback)
    redpanda_brokers: str = ""          # e.g. localhost:9092 (optional; in-memory stream bus fallback)
    graph_window_sec: int = 3600        # sliding window for mule & campaign graph
    graph_refresh_sec: float = 2.0      # micro-batch graph refresh cadence
    latency_budget_ms: float = 200.0    # p95 SLA target
    rules_dir: Path = ROOT / "rules"
    data_dir: Path = ROOT / "data"
    assets_dir: Path = ROOT / "assets"
    storage_dir: Path = ROOT / "storage"

    @property
    def origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def bank_keys(self) -> set[str]:
        return {k.strip() for k in self.bank_api_keys.split(",") if k.strip()}


settings = Settings()
