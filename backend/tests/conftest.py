import os, sys, zipfile, io
os.environ["DB_URL"] = "sqlite:///./test.db"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from fastapi.testclient import TestClient


def make_apk(perms=(), extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        manifest = "".join(perms).encode("utf-16le")
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", b"Landroid/telephony/SmsManager; Landroid/webkit/JavascriptInterface; http://45.12.9.7/gate.php https://evil-c2.example.net/x")
        z.writestr("assets/index.html", "<html>login</html>")
        for k, v in (extra or {}).items():
            z.writestr(k, v)
    return buf.getvalue()


@pytest.fixture
def client():
    from app.main import app
    from app.db import Base, engine
    Base.metadata.drop_all(engine)
    with TestClient(app) as c:
        yield c
