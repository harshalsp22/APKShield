"""Privacy-safe indicators. Only attacker artefacts are stored/exported:
APK hash, signing-cert hash, C2 domains. Never user files, numbers, messages or device IDs."""
import hashlib, hmac
from ..config import settings
from ..rules_loader import load


def device_token(device_id: str) -> str:
    """Salted HMAC so banks can match a device across their own systems without learning raw IDs."""
    return hmac.new(settings.indicator_salt.encode(), device_id.encode(), hashlib.sha256).hexdigest()[:32]


def from_static(static: dict) -> list[tuple[str, str]]:
    allow = set(load("risky_apis")["domain_allowlist"])
    out = [("hash", static["sha256"])]
    if static.get("cert_sha256"):
        out.append(("cert", static["cert_sha256"]))
    for d in static.get("domains", []):
        if not any(d == a or d.endswith("." + a) for a in allow):
            out.append(("domain", d))
    return out
