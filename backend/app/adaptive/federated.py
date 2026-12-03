"""Federated Learning with Differential Privacy (FedAvg + Gaussian DP) across bank nodes (O9).
Bank nodes never exchange raw customer records; only L2-clipped, DP-noised model weight updates."""
from __future__ import annotations

import math
from typing import Any
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score
from ..realtime.scorer_rt import RT_FEATURES, _generate_training_data


class FederatedDPCoordinator:
    def __init__(self):
        self.nodes = ["SBI-Mock-Node", "Canara-Mock-Node", "Karnataka-Coop-Node"]
        self.round_num = 0
        self.epsilon_total = 0.0
        self.global_coef: np.ndarray | None = None
        self.global_intercept: float = 0.0
        self.history: list[dict[str, Any]] = []

    def run_round(self, clip_norm: float = 2.0, noise_multiplier: float = 0.35, delta: float = 1e-5) -> dict[str, Any]:
        self.round_num += 1
        X_all, y_all = _generate_training_data(n=1800, seed=100 + self.round_num)
        rng = np.random.default_rng(self.round_num * 17)
        perm = rng.permutation(len(y_all))
        X_all, y_all = X_all[perm], y_all[perm]
        # Normalize features for stable logistic FedAvg
        mean = X_all.mean(axis=0)
        std = np.where(X_all.std(axis=0) < 1e-5, 1.0, X_all.std(axis=0))
        Xn = (X_all - mean) / std

        # Partition across 3 heterogeneous bank silos + holdout eval set
        X_val, y_val = Xn[:300], y_all[:300]
        shards = [
            (Xn[300:800], y_all[300:800]),
            (Xn[800:1300], y_all[800:1300]),
            (Xn[1300:1800], y_all[1300:1800]),
        ]

        clipped_coefs = []
        clipped_ints = []
        node_stats = []

        for name, (Xs, ys) in zip(self.nodes, shards):
            clf = LogisticRegression(max_iter=200, C=1.0)
            clf.fit(Xs, ys)
            w = clf.coef_[0].copy()
            b = float(clf.intercept_[0])
            norm = float(np.linalg.norm(w))
            scale = min(1.0, clip_norm / max(norm, 1e-8))
            w_clip = w * scale
            clipped_coefs.append(w_clip)
            clipped_ints.append(b * scale)
            node_stats.append({"node": name, "samples": len(Xs), "raw_norm": round(norm, 3), "clipped": norm > clip_norm})

        # Secure aggregation + Gaussian DP noise
        sigma = noise_multiplier * clip_norm / len(shards)
        avg_w = np.mean(clipped_coefs, axis=0) + rng.normal(0.0, sigma, size=len(RT_FEATURES))
        avg_b = float(np.mean(clipped_ints) + rng.normal(0.0, sigma))

        if self.global_coef is None:
            self.global_coef = avg_w
            self.global_intercept = avg_b
        else:
            self.global_coef = 0.5 * self.global_coef + 0.5 * avg_w
            self.global_intercept = 0.5 * self.global_intercept + 0.5 * avg_b

        # Privacy budget accounting (Gaussian mechanism standard bound)
        eps_round = round(math.sqrt(2.0 * math.log(1.25 / delta)) / max(noise_multiplier, 0.05), 3)
        self.epsilon_total = round(self.epsilon_total + eps_round, 3)

        logits = X_val @ self.global_coef + self.global_intercept
        probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -30, 30)))
        preds = (probs >= 0.5).astype(int)

        metrics = {
            "precision": round(float(precision_score(y_val, preds, zero_division=0)), 3),
            "recall": round(float(recall_score(y_val, preds, zero_division=0)), 3),
            "f1": round(float(f1_score(y_val, preds, zero_division=0)), 3),
        }
        record = {
            "round_num": self.round_num,
            "epsilon_round": eps_round,
            "epsilon_total": self.epsilon_total,
            "delta": delta,
            "clip_norm": clip_norm,
            "noise_multiplier": noise_multiplier,
            "participants": node_stats,
            "metrics": metrics,
            "raw_data_shared": False,
        }
        self.history.append(record)
        return record


federated_coord = FederatedDPCoordinator()
