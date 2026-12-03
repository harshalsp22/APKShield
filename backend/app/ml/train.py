"""Train XGBoost on a public dataset (Drebin / CICAndMal2017 / MalDroid).
Put a CSV in data/datasets/train.csv with columns = FEATURE_NAMES + `label` (0 benign, 1 malware).
Map dataset permission columns to FEATURE_NAMES in a small preprocessing step (see docs/ML.md).
If you have no mapped data yet, run with --synthetic for a smoke-test model (NOT for claims)."""
import sys
import numpy as np
from ..config import settings
from .features import FEATURE_NAMES
from .scorer import MODEL_PATH


def main():
    import joblib, pandas as pd
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report
    from xgboost import XGBClassifier

    if "--synthetic" in sys.argv:
        rng = np.random.default_rng(0)
        X = rng.integers(0, 2, size=(2000, len(FEATURE_NAMES)))
        y = (X[:, :8].sum(1) + 2 * X[:, -4:].sum(1) + rng.normal(0, 1, 2000) > 6).astype(int)
    else:
        df = pd.read_csv(settings.data_dir / "datasets" / "train.csv")
        X, y = df[FEATURE_NAMES].values, df["label"].values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=1, stratify=y)
    m = XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.1, eval_metric="logloss").fit(Xtr, ytr)
    print(classification_report(yte, m.predict(Xte)))
    joblib.dump(m, MODEL_PATH)
    print("saved", MODEL_PATH)


if __name__ == "__main__":
    main()
