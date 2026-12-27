"""Damped Armijo IRLS L2 logistic regression."""

from __future__ import annotations

import numpy as np


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -35.0, 35.0)))


class IRLSLogisticRegression:
    def __init__(self, l2: float = 10.0, max_iter: int = 35, tol: float = 1e-6, max_step: float = 8.0) -> None:
        self.l2, self.max_iter, self.tol, self.max_step = float(l2), int(max_iter), float(tol), float(max_step)
        self.coef_: np.ndarray | None = None
        self.intercept_: float = 0.0

    def _nll(self, Xb: np.ndarray, y: np.ndarray, w: np.ndarray, reg: np.ndarray) -> float:
        z = np.clip(Xb @ w, -35.0, 35.0)
        return float(np.sum(np.logaddexp(0.0, z) - y * z)) + 0.5 * float(np.sum(reg * w * w))

    def fit(self, X: np.ndarray, y: np.ndarray) -> "IRLSLogisticRegression":
        n, d = X.shape
        Xb = np.column_stack([np.ones(n), X.astype(np.float64)])
        yf = y.astype(np.float64)
        w = np.zeros(d + 1)
        p0 = float(np.clip(yf.mean(), 1e-4, 1.0 - 1e-4))
        w[0] = np.log(p0 / (1.0 - p0))
        reg = np.full(d + 1, self.l2)
        reg[0] = 1e-6
        cur = self._nll(Xb, yf, w, reg)
        for _ in range(self.max_iter):
            p = _sigmoid(Xb @ w)
            grad = Xb.T @ (p - yf) + reg * w
            wt = np.maximum(p * (1.0 - p), 1e-6)
            H = (Xb.T * wt) @ Xb
            H[np.diag_indices(d + 1)] += reg
            step = np.linalg.lstsq(H, grad, rcond=None)[0]
            sn = float(np.linalg.norm(step))
            if sn > self.max_step:
                step *= self.max_step / sn
            slope = float(np.dot(grad, step))
            if slope <= 1e-12:
                break
            alpha = 1.0
            ok = False
            while alpha >= 1e-4:
                wn = w - alpha * step
                nl = self._nll(Xb, yf, wn, reg)
                if nl <= cur - 1e-4 * alpha * slope:
                    w, cur, ok = wn, nl, True
                    break
                alpha *= 0.5
            if not ok or alpha * float(np.linalg.norm(step)) < self.tol:
                break
        self.intercept_, self.coef_ = float(w[0]), w[1:].copy()
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        assert self.coef_ is not None
        return _sigmoid(self.intercept_ + X @ self.coef_)

    def explain_row(self, z_row: np.ndarray) -> np.ndarray:
        assert self.coef_ is not None
        return z_row * self.coef_

    def to_dict(self) -> dict[str, object]:
        assert self.coef_ is not None
        return {"intercept": self.intercept_, "coef": self.coef_.tolist(), "l2": self.l2}
