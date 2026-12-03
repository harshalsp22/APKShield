"""Builds 3 harmless synthetic 'campaign' APK-like zips sharing one C2 domain and scans them,
so the campaign graph has something to show. Contains NO real malware."""
import io, zipfile, httpx, sys
API = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
PERMS = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"]

def fake(i):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("AndroidManifest.xml", "".join(PERMS).encode("utf-16le"))
        z.writestr("classes.dex", b"Landroid/telephony/SmsManager; http://kyc-update-sbi.top/api http://45.12.9.7/g " + str(i).encode())
        z.writestr("assets/login.html", "<html></html>")
    return b.getvalue()

for i in range(3):
    r = httpx.post(f"{API}/scan", data={"kind": "apk", "lang": "en", "consent_share": "true"},
                   files={"file": (f"demo{i}.apk", fake(i))})
    print(i, r.json()["verdict"])
