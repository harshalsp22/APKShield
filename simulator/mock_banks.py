"""Simulates 3 banks exchanging hashed indicators through APKShield's bank API (for the demo dashboard).
Usage: python simulator/mock_banks.py [http://localhost:8000]"""
import sys, time, random, hashlib, httpx

API = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
H = {"x-api-key": "demo-bank-key-1"}
BANKS = ["mock-bank-A", "mock-bank-B", "mock-coop-C"]
C2 = ["kyc-update-sbi.top", "yono-reward.xyz", "45.12.9.7", "pmkisan-apk.site"]

with httpx.Client(base_url=API, headers=H, timeout=10) as c:
    for _ in range(12):
        b = random.choice(BANKS)
        dom = random.choice(C2)
        c.post("/bank/indicators", json=[{"kind": "domain", "value": dom, "source": b},
                                         {"kind": "hash", "value": hashlib.sha256(f"{b}{time.time()}".encode()).hexdigest(), "source": b}])
        print(f"{b} reported {dom}")
        time.sleep(0.4)
    print("pulled", len(c.get("/bank/indicators").json()), "indicators")
