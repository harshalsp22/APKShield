"""Turns pipeline output into one feature dict. Feature names double as reason codes."""
from ..rules_loader import load

PERM_FEATURES = {
    "READ_SMS": "android.permission.READ_SMS",
    "RECEIVE_SMS": "android.permission.RECEIVE_SMS",
    "SEND_SMS": "android.permission.SEND_SMS",
    "ACCESSIBILITY": "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "OVERLAY": "android.permission.SYSTEM_ALERT_WINDOW",
    "DEVICE_ADMIN": "android.permission.BIND_DEVICE_ADMIN",
    "INSTALL_PKGS": "android.permission.REQUEST_INSTALL_PACKAGES",
    "CONTACTS": "android.permission.READ_CONTACTS",
}
OTHER = ["DYNAMIC_LOAD", "SMS_API", "WEBVIEW_BUNDLED", "RAW_IP_URL", "PACKED",
         "LABEL_CLONE", "PKG_LOOKALIKE", "CERT_MISMATCH", "LURE_HIGH"]
FEATURE_NAMES = list(PERM_FEATURES) + OTHER


def build(static: dict, imp: dict, lure: dict | None = None) -> dict:
    perms = set(static.get("permissions", []))
    f = {k: int(v in perms) for k, v in PERM_FEATURES.items()}
    api = static.get("api_hits", [])
    f["DYNAMIC_LOAD"] = int("Ldalvik/system/DexClassLoader;" in api)
    f["SMS_API"] = int("Landroid/telephony/SmsManager;" in api)
    f["WEBVIEW_BUNDLED"] = int(static.get("webview_assets", 0) > 0 and "Landroid/webkit/JavascriptInterface;" in api)
    f["RAW_IP_URL"] = int(static.get("ip_urls", 0) > 0)
    f["PACKED"] = int(bool(static.get("packer")))
    f["LABEL_CLONE"] = imp.get("label_clone", 0)
    f["PKG_LOOKALIKE"] = imp.get("package_lookalike", 0)
    f["CERT_MISMATCH"] = imp.get("cert_mismatch", 0)
    f["LURE_HIGH"] = int((lure or {}).get("level") == "high")
    return f


def weights() -> dict:
    r = load("risky_apis")
    w = {k: r["permissions"].get(v, 0) for k, v in PERM_FEATURES.items()}
    w.update(r["other_weights"])
    return w
