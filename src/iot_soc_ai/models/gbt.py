"""Fast histogram-binned (uint8) Gradient Boosted Trees in pure NumPy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import numpy as np


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -35.0, 35.0)))


@dataclass
class _Node:
    is_leaf: bool
    value: float = 0.0
    feat: int = -1
    thresh: int = -1
    left: Optional["_Node"] = None
    right: Optional["_Node"] = None


class FastBinnedGBTClassifier:
    def __init__(self, n_estimators: int = 55, max_depth: int = 3, learning_rate: float = 0.08, min_leaf: int = 30, n_bins: int = 32, l2_leaf: float = 2.5) -> None:
        self.n_estimators, self.max_depth, self.learning_rate = int(n_estimators), int(max_depth), float(learning_rate)
        self.min_leaf, self.n_bins, self.l2_leaf = int(min_leaf), int(n_bins), float(l2_leaf)
        self.edges_: list[np.ndarray] = []
        self.trees_: list[_Node] = []
        self.base_score_: float = 0.0
        self.used_features_: set[int] = set()

    def _fit_bins(self, X: np.ndarray) -> np.ndarray:
        n, d = X.shape
        Xb = np.empty((n, d), dtype=np.uint8)
        qs = np.linspace(0.0, 1.0, self.n_bins + 1)[1:-1]
        self.edges_ = []
        for j in range(d):
            e = np.unique(np.quantile(X[:, j], qs))
            self.edges_.append(e)
            Xb[:, j] = np.searchsorted(e, X[:, j], side="right").astype(np.uint8)
        return Xb

    def _bin(self, X: np.ndarray) -> np.ndarray:
        n, d = X.shape
        Xb = np.empty((n, d), dtype=np.uint8)
        for j in range(d):
            Xb[:, j] = np.searchsorted(self.edges_[j], X[:, j], side="right").astype(np.uint8) if len(self.edges_[j]) else 0
        return Xb

    def _build(self, Xb: np.ndarray, g: np.ndarray, h: np.ndarray, idx: np.ndarray, depth: int) -> _Node:
        gi, hi = g[idx], h[idx]
        if depth >= self.max_depth or len(idx) < 2 * self.min_leaf:
            return _Node(is_leaf=True, value=float(-np.sum(gi) / (np.sum(hi) + self.l2_leaf)))
        G, H = float(np.sum(gi)), float(np.sum(hi))
        base = G * G / (H + self.l2_leaf)
        best_g, best_f, best_t = 1e-6, -1, -1
        for j in range(Xb.shape[1]):
            mb = len(self.edges_[j]) + 1
            if mb <= 1:
                continue
            col = Xb[idx, j]
            gl = np.cumsum(np.bincount(col, weights=gi, minlength=mb)[:-1])
            hl = np.cumsum(np.bincount(col, weights=hi, minlength=mb)[:-1])
            cl = np.cumsum(np.bincount(col, minlength=mb)[:-1])
            valid = (cl >= self.min_leaf) & ((len(idx) - cl) >= self.min_leaf)
            if not np.any(valid):
                continue
            gain = np.where(valid, gl * gl / (hl + self.l2_leaf) + (G - gl) ** 2 / (H - hl + self.l2_leaf) - base, -1.0)
            t = int(np.argmax(gain))
            if float(gain[t]) > best_g:
                best_g, best_f, best_t = float(gain[t]), j, t
        if best_f < 0:
            return _Node(is_leaf=True, value=float(-G / (H + self.l2_leaf)))
        self.used_features_.add(best_f)
        m = Xb[idx, best_f] <= best_t
        return _Node(False, feat=best_f, thresh=best_t, left=self._build(Xb, g, h, idx[m], depth + 1), right=self._build(Xb, g, h, idx[~m], depth + 1))

    def _pred_tree(self, node: _Node, Xb: np.ndarray, idx: np.ndarray, out: np.ndarray) -> None:
        if node.is_leaf or len(idx) == 0:
            out[idx] = node.value
            return
        m = Xb[idx, node.feat] <= node.thresh
        self._pred_tree(node.left, Xb, idx[m], out)  # type: ignore[arg-type]
        self._pred_tree(node.right, Xb, idx[~m], out)  # type: ignore[arg-type]

    def fit(self, X: np.ndarray, y: np.ndarray) -> "FastBinnedGBTClassifier":
        yf = y.astype(np.float64)
        Xb = self._fit_bins(X)
        p0 = float(np.clip(yf.mean(), 1e-4, 1.0 - 1e-4))
        self.base_score_ = float(np.log(p0 / (1.0 - p0)))
        F = np.full(len(yf), self.base_score_)
        self.trees_, self.used_features_ = [], set()
        all_idx = np.arange(len(yf), dtype=np.int64)
        for _ in range(self.n_estimators):
            p = _sigmoid(F)
            tree = self._build(Xb, p - yf, np.maximum(p * (1.0 - p), 1e-5), all_idx, 0)
            pred = np.zeros(len(yf))
            self._pred_tree(tree, Xb, all_idx, pred)
            F += self.learning_rate * pred
            self.trees_.append(tree)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        Xb = self._bin(X)
        F = np.full(len(X), self.base_score_)
        all_idx = np.arange(len(X), dtype=np.int64)
        pred = np.empty(len(X))
        for tree in self.trees_:
            self._pred_tree(tree, Xb, all_idx, pred)
            F += self.learning_rate * pred
        return _sigmoid(F)
