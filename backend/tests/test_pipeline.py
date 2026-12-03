from .conftest import make_apk
from app.pipeline import impersonation, lure_classifier, url_qr
from app.ml import features, scorer
from app.explain import reasons

BAD = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
       "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"]


def test_scan_malicious_apk(client):
    r = client.post("/scan", data={"kind": "apk", "lang": "kn", "consent_share": "true"},
                    files={"file": ("a.apk", make_apk(BAD), "application/vnd.android.package-archive")})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["verdict"] == "malicious"
    assert "ACCESSIBILITY" in [x["code"] for x in j["reasons"]]
    assert any("ಒಟಿಪಿ" in s or "ಪರದೆ" in s for s in j["explanation"]["reasons"])  # Kannada


def test_rejects_non_apk(client):
    r = client.post("/scan", data={"kind": "apk"}, files={"file": ("a.apk", b"hello", "application/octet-stream")})
    assert r.status_code == 400


def test_campaign_linking_and_bank_api(client):
    for extra in ({"x": b"1"}, {"y": b"2"}):   # two different samples sharing the same C2 domain
        client.post("/scan", data={"kind": "apk", "consent_share": "true"}, files={"file": ("a.apk", make_apk(BAD, extra))})
    h = {"x-api-key": "demo-bank-key-1"}
    assert client.get("/bank/campaigns").status_code == 401
    camps = client.get("/bank/campaigns", headers=h).json()
    assert camps and camps[0]["sample_count"] == 2


def test_no_storage_without_consent(client):
    client.post("/scan", data={"kind": "apk"}, files={"file": ("a.apk", make_apk(BAD))})
    assert client.get("/bank/triage", headers={"x-api-key": "demo-bank-key-1"}).json() == []


def test_impersonation_label_clone():
    r = impersonation.check("com.fake.yono", "YONO SBI", "abc")
    assert r["label_clone"] == 1 and r["bank"] == "SBI"


def test_url_and_lure():
    assert url_qr.analyze_url("http://45.1.2.3/sbi-kyc.apk")["score"] >= 60
    assert lure_classifier.classify("Update your KYC or account blocked, download the app .apk http://x.y")["level"] == "high"


def test_rescue_pdf(client):
    r = client.post("/scan", data={"kind": "apk"}, files={"file": ("a.apk", make_apk(BAD))}).json()
    p = client.post("/rescue/evidence.pdf", json={"scan_id": r["scan_id"], "user": {"bank": "SBI"}})
    assert p.status_code == 200 and p.content[:4] == b"%PDF"
