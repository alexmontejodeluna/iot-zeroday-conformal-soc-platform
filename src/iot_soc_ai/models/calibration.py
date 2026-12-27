"""Damped Platt scaling, PAVA isotonic calibration & uniform reliability bins."""

from __future__ import annotations

import numpy as np


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -35.0, 35.0)))


def _logit(p: np.ndarray) -> np.ndarray:
    pc = np.clip(p, 1e-6, 1.0 - 1e-6)
    return np.log(pc / (1.0 - pc))


class PlattCalibrator:
    def __init__(self, l2: float = 1e-2, max_iter: int = 50, min_a: float = 0.05) -> None:
        self.l2, self.max_iter, self.min_a = float(l2), int(max_iter), float(min_a)
        self.a_, self.b_ = 1.0, 0.0

    def _loss(self, s: np.ndarray, y: np.ndarray, a: float, b: float) -> float:
        z = np.clip(a * s + b, -35.0, 35.0)
        return float(np.sum(np.logaddexp(0.0, z) - y * z)) + 0.5 * self.l2 * ((a - 1.0) ** 2 + b * b)

    def fit(self, probs: np.ndarray, y: np.ndarray) -> "PlattCalibrator":
        s, yf = _logit(probs), y.astype(np.float64)
        a, b = 1.0, 0.0
        cur = self._loss(s, yf, a, b)
        for _ in range(self.max_iter):
            p = _sigmoid(a * s + b)
            d = p - yf
            wt = np.maximum(p * (1.0 - p), 1e-6)
            ga, gb = float(np.sum(d * s) + self.l2 * (a - 1.0)), float(np.sum(d) + self.l2 * b)
            Haa, Hab, Hbb = float(np.sum(wt * s * s) + self.l2), float(np.sum(wt * s)), float(np.sum(wt) + self.l2)
            det = Haa * Hbb - Hab * Hab
            if abs(det) < 1e-12:
                break
            da, db = (Hbb * ga - Hab * gb) / det, (-Hab * ga + Haa * gb) / det
            alpha, ok = 1.0, False
            while alpha >= 1e-4:
                na, nb = max(self.min_a, a - alpha * da), b - alpha * db
                nl = self._loss(s, yf, na, nb)
                if nl < cur - 1e-9:
                    a, b, cur, ok = na, nb, nl, True
                    break
                alpha *= 0.5
            if not ok or abs(alpha * da) + abs(alpha * db) < 1e-6:
                break
        self.a_, self.b_ = float(a), float(b)
        return self

    def predict_proba(self, probs: np.ndarray) -> np.ndarray:
        return _sigmoid(self.a_ * _logit(probs) + self.b_)

    def to_dict(self) -> dict[str, float]:
        return {"a": self.a_, "b": self.b_}


class IsotonicPAVACalibrator:
    def __init__(self) -> None:
        self.x_: np.ndarray | None = None
        self.y_: np.ndarray | None = None

    def fit(self, probs: np.ndarray, y: np.ndarray) -> "IsotonicPAVACalibrator":
        order = np.argsort(probs)
        bs, bc, bx = [], [], []
        for xv, yv in zip(probs[order], y[order]):
            bs.append(float(yv)); bc.append(1.0); bx.append(float(xv))
            while len(bs) >= 2 and (bs[-2] / bc[-2]) > (bs[-1] / bc[-1]):
                bs[-2] += bs[-1]; bc[-2] += bc[-1]; bx[-2] = bx[-1]
                bs.pop(); bc.pop(); bx.pop()
        self.x_, self.y_ = np.asarray(bx), np.asarray([s / c for s, c in zip(bs, bc)])
        return self

    def predict_proba(self, probs: np.ndarray) -> np.ndarray:
        assert self.x_ is not None and self.y_ is not None
        return np.clip(self.y_[np.clip(np.searchsorted(self.x_, probs, side="left"), 0, len(self.y_) - 1)], 0.0, 1.0)


def expected_calibration_error(y: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece, n = 0.0, len(y)
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (probs >= lo) & (probs < hi if hi < 1.0 else probs <= hi)
        if np.any(m):
            ece += (float(np.sum(m)) / n) * abs(float(np.mean(probs[m])) - float(np.mean(y[m])))
    return float(ece)


def reliability_bins(y: np.ndarray, probs: np.ndarray, n_bins: int = 10, min_count: int = 5) -> list[dict[str, float]]:
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    out = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (probs >= lo) & (probs < hi if hi < 1.0 else probs <= hi)
        cnt = int(np.sum(m))
        if cnt >= min_count:
            out.append({"mean_pred": round(float(np.mean(probs[m])), 4), "empirical_rate": round(float(np.mean(y[m])), 4), "count": cnt})
    return out
