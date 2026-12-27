"""Unit tests for pure-NumPy ML, Benign PCA+Mahal anomaly & conformal primitives."""

import numpy as np

from iot_soc_ai.models.anomaly import BenignPCAMahalanobisDetector
from iot_soc_ai.models.calibration import PlattCalibrator
from iot_soc_ai.models.conformal import SplitConformalClassifier
from iot_soc_ai.models.logistic import IRLSLogisticRegression
from iot_soc_ai.models.preprocessing import SignedLogRobustScaler


def test_pca_mahalanobis_detects_outlier() -> None:
    rng = np.random.default_rng(7)
    Z_ben = rng.normal(0.0, 0.5, size=(200, 10))
    Z_cal = rng.normal(0.0, 0.5, size=(100, 10))
    Z_atk = rng.normal(4.0, 0.5, size=(50, 10))
    det = BenignPCAMahalanobisDetector(n_components=5).fit(Z_ben)
    det.calibrate_threshold(Z_cal, quantile=0.95)
    assert float(np.mean(det.anomaly_proba(Z_atk) >= 0.50)) > 0.95
    assert float(np.mean(det.anomaly_proba(Z_cal) >= 0.50)) < 0.15


def test_irls_and_platt_fit_separable() -> None:
    rng = np.random.default_rng(11)
    X = rng.normal(size=(240, 4))
    y = (X[:, 0] + 0.8 * X[:, 1] > 0).astype(np.int32)
    Z = SignedLogRobustScaler().fit_transform(X)
    m = IRLSLogisticRegression(l2=2.0).fit(Z, y)
    pl = PlattCalibrator().fit(m.predict_proba(Z), y)
    assert float(np.mean((pl.predict_proba(m.predict_proba(Z)) >= 0.5) == y)) > 0.90


def test_mondrian_conformal_returns_valid_dict() -> None:
    rng = np.random.default_rng(13)
    y = (rng.random(300) < 0.9).astype(np.int32)
    p = np.clip(0.15 + 0.7 * y + rng.normal(0, 0.12, size=300), 0.01, 0.99)
    ev = SplitConformalClassifier(alpha=0.05, mondrian=True).fit(p[:150], y[:150]).evaluate(p[150:], y[150:])
    assert 0.85 <= ev["coverage_y0"] <= 1.0
    assert 0.85 <= ev["coverage_y1"] <= 1.0
