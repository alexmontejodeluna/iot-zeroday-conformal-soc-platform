"""Tests for defensive SOC loss, device/protocol consistency & explanation."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METRICS = json.loads((ROOT / "results" / "metrics.json").read_text(encoding="utf-8"))


def test_soc_loss_hybrid_beats_supervised_and_allow_all() -> None:
    ec = METRICS["economics"]
    assert "ilustrativas" in ec["disclaimer"].lower()
    pols = ec["policies"]
    assert pols["hybrid_gbt_pca_autoblock"]["total_loss_eur"] < pols["supervised_behav_gbt"]["total_loss_eur"]
    assert pols["supervised_behav_gbt"]["total_loss_eur"] < pols["allow_all"]["total_loss_eur"]
    assert len(ec["pca_quantile_sweep"]) == 11


def test_device_and_protocol_audit_present() -> None:
    fq = METRICS["fairness"]
    assert len(fq["by_benign_device"]["groups"]) == 3
    assert len(fq["by_protocol"]) == 3
    assert len(fq["zero_day_family_audit"]["hybrid_gbt_plus_pca"]) == 4


def test_explainability_case_study() -> None:
    ex = METRICS["explainability"]
    assert len(ex["permutation_ranking"]) == 29
    assert ex["case_study"]["pca_mahal_prob"] > ex["case_study"]["supervised_gbt_prob"]
