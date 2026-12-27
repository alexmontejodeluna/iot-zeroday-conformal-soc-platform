"""Signed-log robust scaler fitted strictly on training data."""

from __future__ import annotations

import numpy as np


class SignedLogRobustScaler:
    def __init__(self, clip: float = 8.0) -> None:
        self.clip = float(clip)
        self.median_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "SignedLogRobustScaler":
        S = np.sign(X) * np.log1p(np.abs(X))
        med = np.median(S, axis=0)
        scale = np.quantile(S, 0.75, axis=0) - np.quantile(S, 0.25, axis=0)
        std = np.std(S, axis=0)
        self.median_ = med
        self.scale_ = np.where(scale > 1e-6, scale, np.where(std > 1e-6, std, 1.0))
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        assert self.median_ is not None and self.scale_ is not None
        S = np.sign(X) * np.log1p(np.abs(X))
        return np.clip((S - self.median_) / self.scale_, -self.clip, self.clip)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)

    def to_dict(self) -> dict[str, object]:
        assert self.median_ is not None and self.scale_ is not None
        return {"clip": self.clip, "median": self.median_.tolist(), "scale": self.scale_.tolist()}
