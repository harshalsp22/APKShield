# APKShield
Explainable, vernacular, campaign-aware defence against fake banking/KYC APKs.

## Run
```
cd backend && pip install -r requirements.txt   # androguard etc. optional; fallbacks exist
make run          # API on :8000 (docs at /docs)
make test
make seed         # synthetic campaign
make simulate     # mock banks push indicators
cd frontend && npm install && npm run dev
```
## Before the demo (TODO list)
1. Fill `cert_sha256` and verify package names in `data/genuine_apps.yaml`.
2. Port APKsherlock's static analysers into `backend/app/pipeline/static/` (analyzer.py is a working baseline).
3. Add a real CSV and run `make train`.
4. Add Noto fonts to `assets/fonts/`.
5. Build the bank dashboard UI in `frontend/app/(bank)/`.
Copy `.env.example` to `.env` and change `INDICATOR_SALT` and `BANK_API_KEYS`.
