run:        ; cd backend && uvicorn app.main:app --reload --port 8000
test:       ; cd backend && python -m pytest -q
train:      ; cd backend && python -m app.ml.train
seed:       ; python scripts/seed_demo.py
simulate:   ; python simulator/mock_banks.py
up:         ; docker compose up --build
