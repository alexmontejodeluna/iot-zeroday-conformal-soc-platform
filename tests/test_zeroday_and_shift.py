"""Tests for Leave-4-Zero-Days-Out, Mondrian 95% & Wipro_bulb onboarding."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METRICS = json.loads((ROOT / "results" / "metrics.json").read_text(encoding="utf-8"))


def test_hybrid_rescues_zeroday_recall() -> None:
    det = METRICS["benchmark"]["zeroday_benchmark"]["detectors"]
    gbt_zd = det["supervised_behav_gbt"]["zeroday_recall_pct"]
    hyb_zd = det["hybrid_gbt_plus_pca"]["zeroday_recall_pct"]
    assert hyb_zd - gbt_zd > 35.0
    assert det["hybrid_gbt_plus_pca"]["known_recall_pct"] >= 99.0


def test_mondrian_rescues_benign_y0_coverage() -> None:
    cf = METRICS["benchmark"]["conformal"]
    assert cf["mondrian"]["coverage_y0"] > cf["marginal"]["coverage_y0"]
    assert cf["mondrian"]["coverage_y0"] >= 0.93
    assert cf["mondrian"]["empty_set_policy"] == "ESCALATE_TO_SOC_HITL"


def test_wipro_bulb_unseen_device_risk_recorded() -> None:
    wp = METRICS["benchmark"]["wipro_onboarding"]
    assert wp["unseen_flows"] > 100
    assert wp["behavioral_gbt_fpr_pct"] > 30.0
