"""Global permutation importance & real Zero-Day flow explanation (hybrid PCA+Mahal)."""

from __future__ import annotations

from typing import Any

import numpy as np

from iot_soc_ai.config import FEATURE_NAMES
from iot_soc_ai.evaluation.benchmark import roc_auc_score


def compute_explainability(
    X_te_zd: np.ndarray, y_te_zd: np.ndarray, att_te_zd: np.ndarray, fids_te_zd: list[str],
    scaler_zd: Any, irls_zd: Any, pca_det: Any, p_beh_zd: np.ndarray, p_pca_zd: np.ndarray, p_hyb_zd: np.ndarray,
    seed: int = 2026,
) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    # Use a balanced subsample up to 6,000 rows for crisp, fast permutation ranking
    if len(y_te_zd) > 6000:
        idx_s = rng.choice(len(y_te_zd), size=6000, replace=False)
        Xs, ys = X_te_zd[idx_s], y_te_zd[idx_s]
    else:
        Xs, ys = X_te_zd, y_te_zd
    Zs = scaler_zd.transform(Xs)
    base_roc = roc_auc_score(ys, pca_det.anomaly_proba(Zs))
    ranking = []
    for j, name in enumerate(FEATURE_NAMES):
        Zp = Zs.copy()
        Zp[:, j] = rng.permutation(Zp[:, j])
        drop = max(0.0, base_roc - roc_auc_score(ys, pca_det.anomaly_proba(Zp)))
        ranking.append({"feature": name, "roc_auc_drop": round(float(drop), 5)})
    ranking.sort(key=lambda r: r["roc_auc_drop"], reverse=True)

    # Pick a concrete unseen Zero-Day flow MISSED by supervised GBT (<0.30) but CAUGHT by Hybrid PCA (>=0.70)!
    cands = np.where((att_te_zd == "DDOS_Slowloris") & (p_beh_zd < 0.30) & (p_pca_zd >= 0.70))[0]
    if cands.size == 0:
        cands = np.where((y_te_zd == 1) & (p_beh_zd < 0.40) & (p_pca_zd >= 0.55))[0]
    idx = int(cands[0]) if cands.size else int(np.where(y_te_zd == 1)[0][0])

    z_row = scaler_zd.transform(X_te_zd[idx : idx + 1])[0]
    # Show top absolute benign-baseline z-score deviations (explaining why PCA+Mahal flagged it!)
    devs = [
        {"feature": FEATURE_NAMES[j], "raw_value": round(float(X_te_zd[idx, j]), 4), "benign_z": round(float(z_row[j] - pca_det.mean_[j]), 3)}
        for j in range(len(FEATURE_NAMES))
    ]
    devs.sort(key=lambda r: abs(r["benign_z"]), reverse=True)

    return {
        "detector": "benign_pca_mahal",
        "sample_size": int(len(ys)),
        "baseline_roc_auc": round(float(base_roc), 4),
        "permutation_ranking": ranking,
        "case_study": {
            "flow_id": fids_te_zd[idx],
            "attack_type": str(att_te_zd[idx]),
            "supervised_gbt_prob": round(float(p_beh_zd[idx]), 4),
            "pca_mahal_prob": round(float(p_pca_zd[idx]), 4),
            "hybrid_prob": round(float(p_hyb_zd[idx]), 4),
            "deviation_top10": devs[:10],
            "features": {FEATURE_NAMES[j]: round(float(X_te_zd[idx, j]), 4) for j in range(len(FEATURE_NAMES))},
        },
    }
