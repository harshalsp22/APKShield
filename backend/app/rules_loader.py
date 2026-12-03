from functools import lru_cache
import yaml
from .config import settings


@lru_cache
def load(name: str):
    with open(settings.rules_dir / f"{name}.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


@lru_cache
def genuine_apps():
    with open(settings.data_dir / "genuine_apps.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)["apps"]
