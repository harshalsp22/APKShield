"""Static analysis. Uses androguard when installed; otherwise a zip-level fallback
(UTF-16 scan of the binary manifest) so the demo never hard-fails."""
import hashlib, re, zipfile
from ...rules_loader import load


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _manifest_perms_fallback(raw: bytes, known: list[str]) -> list[str]:
    return [p for p in known if p.encode("utf-16le") in raw or p.encode() in raw]


def analyze(path: str) -> dict:
    api_rules = load("risky_apis")
    ioc = load("ioc_patterns")
    out = {"sha256": _sha256(path), "package": None, "label": None, "cert_sha256": None,
           "permissions": [], "api_hits": [], "domains": [], "ip_urls": 0,
           "webview_assets": 0, "packer": None, "native_libs": [], "manifest_parsed": False}

    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        out["native_libs"] = [n for n in names if n.endswith(".so")][:50]
        out["webview_assets"] = sum(1 for n in names if n.startswith("assets/") and n.lower().endswith((".html", ".js")))
        for p in load("packers")["packers"]:
            if any(m in n for n in names for m in p["markers"]):
                out["packer"] = p["name"]; break

        blobs = []
        for n in names:
            if n.endswith(".dex") or (n.startswith("assets/") and n.lower().endswith((".html", ".js", ".json"))):
                blobs.append(z.read(n)[: 20 * 1024 * 1024])
        blob = b"\n".join(blobs)
        urls = set(re.findall(ioc["url"].encode(), blob))
        doms = set()
        for u in urls:
            m = re.match(rb"https?://([^/:?#]+)", u)
            if m:
                doms.add(m.group(1).decode(errors="ignore").lower())
        out["domains"] = sorted(doms)[:100]
        out["ip_urls"] = len(re.findall(ioc["ipv4_url"].encode(), blob))
        out["api_hits"] = [a for a in api_rules["api_strings"] if a.encode() in blob]
        raw_manifest = z.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""

    try:
        from androguard.core.apk import APK  # androguard >= 4
        apk = APK(path)
        out.update(package=apk.get_package(), label=apk.get_app_name(),
                   permissions=sorted(apk.get_permissions()), manifest_parsed=True)
        certs = apk.get_certificates()
        if certs:
            out["cert_sha256"] = certs[0].sha256_fingerprint.replace(" ", "").lower()
    except Exception:
        out["permissions"] = _manifest_perms_fallback(raw_manifest, list(api_rules["permissions"]))
    return out
