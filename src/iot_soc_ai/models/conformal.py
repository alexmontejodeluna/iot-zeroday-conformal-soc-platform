"""Marginal and Mondrian split conformal prediction."""

from __future__ import annotations

import math

import numpy as np


def _q(scores: np.ndarray, alpha: float) -> float:
    n = len(scores)
    return 1.0 if n == 0 else float(np.sort(scores)[min(n, max(1, int(math.ceil((n + 1) * (1.0 - alpha))))) - 1])


class SplitConformalClassifier:
    def __init__(self, alpha: float = 0.05, mondrian: bool = True) -> None:
        self.alpha, self.mondrian = float(alpha), bool(mondrian)
        self.q0_, self.q1_ = 1.0, 1.0

    def fit(self, cal_probs: np.ndarray, cal_y: np.ndarray) -> "SplitConformalClassifier":
        if not self.mondrian:
            q = _q(np.where(cal_y == 1, 1.0 - cal_probs, cal_probs), self.alpha)
            self.q0_ = self.q1_ = q
        else:
            self.q0_ = _q(cal_probs[cal_y == 0], self.alpha)
            self.q1_ = _q(1.0 - cal_probs[cal_y == 1], self.alpha)
        return self

    def predict_sets(self, probs: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        return probs <= self.q0_, (1.0 - probs) <= self.q1_

    def evaluate(self, probs: np.ndarray, y: np.ndarray) -> dict[str, float | bool]:
        i0, i1 = self.predict_sets(probs)
        cov = np.where(y == 1, i1, i0)
        return {
            "alpha": self.alpha,
            "target_coverage": round(1.0 - self.alpha, 4),
            "mondrian": self.mondrian,
            "q0": round(self.q0_, 4),
            "q1": round(self.q1_, 4),
            "marginal_coverage": round(float(np.mean(cov)), 4),
            "coverage_y0": round(float(np.mean(cov[y == 0])), 4) if np.any(y == 0) else 0.0,
            "coverage_y1": round(float(np.mean(cov[y == 1])), 4) if np.any(y == 1) else 0.0,
            "abstain_hitl_pct": round(float(np.mean(i0 & i1) * 100.0), 2),
            "empty_set_pct": round(float(np.mean((~i0) & (~i1)) * 100.0), 2),
        }
