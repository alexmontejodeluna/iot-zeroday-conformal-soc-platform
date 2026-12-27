"""Pure-NumPy benign-only SVD PCA + Mahalanobis & reconstruction-error anomaly detector."""

from __future__ import annotations

import numpy as np


class BenignPCAMahalanobisDetector:
    def __init__(self, n_components: int = 12, ridge: float = 1e-3, slope: float = 1.5) -> None:
        self.n_components = int(n_components)
        self.ridge = float(ridge)
        self.slope = float(slope)
        self.mean_: np.ndarray | None = None
        self.components_: np.ndarray | None = None
        self.var_: np.ndarray | None = None
        self.threshold_: float = 1.0

    def fit(self, Z_benign_train: np.ndarray) -> "BenignPCAMahalanobisDetector":
        mu = np.mean(Z_benign_train, axis=0)
        Zc = Z_benign_train - mu
        _, S, Vt = np.linalg.svd(Zc, full_matrices=False)
        k = min(self.n_components, Vt.shape[0])
        self.mean_ = mu
        self.components_ = Vt[:k].T.copy()  # (d, k)
        self.var_ = (S[:k] ** 2) / max(1, len(Z_benign_train) - 1) + self.ridge
        return self

    def raw_score(self, Z: np.ndarray) -> np.ndarray:
        assert self.mean_ is not None and self.components_ is not None and self.var_ is not None
        Zc = Z - self.mean_
        proj = Zc @ self.components_
        mahal_sq = np.sum((proj ** 2) / self.var_, axis=1)
        recon = Zc - proj @ self.components_.T
        recon_sq = np.sum(recon ** 2, axis=1)
        return np.log1p(np.maximum(0.0, mahal_sq + recon_sq))

    def calibrate_threshold(self, Z_benign_cal: np.ndarray, quantile: float = 0.95) -> float:
        scores = self.raw_score(Z_benign_cal)
        self.threshold_ = float(np.quantile(scores, np.clip(quantile, 0.50, 0.999)))
        return self.threshold_

    def anomaly_proba(self, Z: np.ndarray, threshold: float | None = None) -> np.ndarray:
        thr = self.threshold_ if threshold is None else float(threshold)
        sc = self.raw_score(Z)
        z = np.clip((sc - thr) * self.slope, -35.0, 35.0)
        return 1.0 / (1.0 + np.exp(-z))

    def to_dict(self) -> dict[str, object]:
        assert self.mean_ is not None and self.components_ is not None and self.var_ is not None
        return {
            "mean": self.mean_.tolist(),
            "components": self.components_.tolist(),
            "var": self.var_.tolist(),
            "threshold": self.threshold_,
            "slope": self.slope,
        }
