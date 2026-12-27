"""Illustrative defensive NIS2 / IoT SOC loss modeling on Zero-Day holdout stream."""

from __future__ import annotations

from typing import Any

import numpy as np

from iot_soc_ai.config import FN_INTRUSION_EUR, FP_IOT_BLOCK_EUR, HITL_TRIAGE_EUR


def _loss_pol(name: str, y: np.ndarray, block_mask: np.ndarray, hitl_mask: np.ndarray | None = None) -> dict[str, Any]:
    if hitl_mask is None:
        hitl_mask = np.zeros(len(y), dtype=bool)
    auto = block_mask & (~hitl_mask)
    auto_fn = float(np.sum((~auto) & (~hitl_mask) & (y == 1)))
    auto_fp = float(np.sum(auto & (y == 0)))
    # L2 SOC HITL on PCA-only alerts clears 85% of benign FPs and confirms 90% of zero-day hits
    h_pos = float(np.sum(hitl_mask & (y == 1)))
    h_neg = float(np.sum(hitl_mask & (y == 0)))
    eff_fn = auto_fn + 0.10 * h_pos
    eff_fp = auto_fp + 0.15 * h_neg
    nh = int(np.sum(hitl_mask))
    fn_cost = eff_fn * FN_INTRUSION_EUR
    fp_cost = eff_fp * FP_IOT_BLOCK_EUR
    h_cost = nh * HITL_TRIAGE_EUR
    tot = fn_cost + fp_cost + h_cost
    return {
        "policy": name,
        "missed_attacks_fn": round(eff_fn, 1),
        "false_blocks_fp": round(eff_fp, 1),
        "hitl_reviewed": nh,
        "fn_cost_eur": round(fn_cost, 2),
        "fp_cost_eur": round(fp_cost, 2),
        "hitl_cost_eur": round(h_cost, 2),
        "total_loss_eur": round(tot, 2),
    }


def evaluate_economics(
    y_zd: np.ndarray,
    p_syn: np.ndarray,
    p_gbt: np.ndarray,
    p_irls: np.ndarray,
    p_pca: np.ndarray,
    p_hyb: np.ndarray,
    ben_cal_raw: np.ndarray,
    te_zd_raw: np.ndarray,
) -> dict[str, Any]:
    pca_only_hitl = (p_gbt < 0.50) & (p_pca >= 0.50)
    pols = {
        "allow_all": _loss_pol("allow_all", y_zd, np.zeros(len(y_zd), dtype=bool)),
        "syn_flood_rule": _loss_pol("syn_flood_rule", y_zd, p_syn >= 0.50),
        "supervised_behav_gbt": _loss_pol("supervised_behav_gbt", y_zd, p_gbt >= 0.50),
        "supervised_behav_irls": _loss_pol("supervised_behav_irls", y_zd, p_irls >= 0.50),
        "hybrid_gbt_pca_autoblock": _loss_pol("hybrid_gbt_pca_autoblock", y_zd, p_hyb >= 0.50),
        "hybrid_gbt_pca_hitl_triage": _loss_pol("hybrid_gbt_pca_hitl_triage", y_zd, p_gbt >= 0.50, pca_only_hitl),
    }
    sweep = []
    for q in (0.85, 0.88, 0.90, 0.92, 0.94, 0.95, 0.96, 0.97, 0.98, 0.99, 0.995):
        thr = float(np.quantile(ben_cal_raw, q))
        p_pc_q = 1.0 / (1.0 + np.exp(-np.clip((te_zd_raw - thr) * 1.5, -35.0, 35.0)))
        blk = (p_gbt >= 0.50) | (p_pc_q >= 0.50)
        res = _loss_pol("sw", y_zd, blk)
        bfpr = float(np.mean(blk[y_zd == 0]) * 100.0)
        sweep.append({"quantile": q, "benign_fpr_pct": round(bfpr, 2), "total_loss_eur": res["total_loss_eur"]})

    return {
        "disclaimer": (
            f"Tarifas defensivas SOC/NIS2 100 % ilustrativas (pedagógicas): "
            f"ataque IoT no detectado FN €{int(FN_INTRUSION_EUR)}, bloqueo falso de sensor FP €{int(FP_IOT_BLOCK_EUR)}, "
            f"triaje analista L2 HITL €{int(HITL_TRIAGE_EUR)} (descarta 85% FP, confirma 90% zero-days)."
        ),
        "assumptions": {
            "fn_intrusion_eur": FN_INTRUSION_EUR,
            "fp_iot_block_eur": FP_IOT_BLOCK_EUR,
            "hitl_triage_eur": HITL_TRIAGE_EUR,
            "zeroday_test_rows": int(len(y_zd)),
            "zeroday_test_attacks": int(np.sum(y_zd == 1)),
        },
        "policies": pols,
        "pca_quantile_sweep": sweep,
    }
