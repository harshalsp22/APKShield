# Datasets
- Drebin: https://www.sec.cs.tu-bs.de/~danarp/drebin/ (request access)
- CICAndMal2017 / CIC-MalDroid2020: https://www.unb.ca/cic/datasets/
- Real samples for the demo: MalwareBazaar (abuse.ch), tag `apk`. Handle only in an isolated VM. Never commit samples.
Map columns to `backend/app/ml/features.py: FEATURE_NAMES`, add `label`, save as data/datasets/train.csv, run `make train`.
