"""Device & protocol operational consistency audit (benign devices + TCP/UDP/ICMP)."""

from __future__ import annotations

from typing import Any

import numpy as np

from iot_soc_ai.config import BENIGN_CLASSES, PROTO_GROUPS
from iot_soc_ai.evaluation.benchmark import roc_auc_score


def evaluate_operational_equity(
    y_cal: np.ndarray, p_cal: np.ndarray, att_cal: np.ndarray,
    y_te: np.ndarray, p_te: np.ndarray, att_te: np.ndarray, proto_te: np.ndarray,
    zd_detectors: dict[str, Any],
) -> dict[str, Any]:
    target_fpr = float(np.mean(p_cal[y_cal == 0] >= 0.50)) if np.any(y_cal == 0) else 0.05
    dev_rows, rfs, mfs = [], [], []
    for dev in BENIGN_CLASSES:
        mc = att_cal == dev
        mt = att_te == dev
        if not np.any(mt):
            continue
        # One-sided FPR cap: raise threshold only for over-flagged devices (never lower into benign tie clusters like MQTT_Publish!)
        raw_tg = float(np.quantile(p_cal[mc], np.clip(1.0 - target_fpr, 0.01, 0.99))) if np.any(mc) else 0.50
        tg = max(0.50, raw_tg)
        rf = float(np.mean(p_te[mt] >= 0.50) * 100.0)
        mf = float(np.mean(p_te[mt] >= tg) * 100.0)
        rfs.append(rf); mfs.append(mf)
        dev_rows.append({
            "device": dev,
            "cal_rows": int(np.sum(mc)),
            "test_rows": int(np.sum(mt)),
            "raw_fpr_pct": round(rf, 2),
            "mit_fpr_pct": round(mf, 2),
            "device_threshold": round(tg, 4),
        })
    rd = round(max(rfs) - min(rfs), 2) if rfs else 0.0
    md = round(max(mfs) - min(mfs), 2) if mfs else 0.0

    proto_rows = []
    for pr in PROTO_GROUPS:
        mp = proto_te == pr
        if not np.any(mp):
            continue
        yt = y_te[mp]
        fpr = float(np.mean((p_te[mp] >= 0.50)[yt == 0]) * 100.0) if np.any(yt == 0) else 0.0
        tpr = float(np.mean((p_te[mp] >= 0.50)[yt == 1]) * 100.0) if np.any(yt == 1) else 0.0
        proto_rows.append({
            "protocol": pr,
            "test_rows": int(np.sum(mp)),
            "attack_pct": round(float(np.mean(yt) * 100.0), 2),
            "roc_auc": round(roc_auc_score(yt, p_te[mp]), 4),
            "benign_fpr_pct": round(fpr, 2),
            "attack_tpr_pct": round(tpr, 2),
            "small_sample_note": bool(np.sum(mp) < 50),
        })

    return {
        "target_benign_fpr_pct": round(target_fpr * 100.0, 2),
        "by_benign_device": {
            "raw_delta_fpr_pp": rd,
            "raw_verdict": "PASS" if rd <= 5.0 else "REVIEW_REQUIRED" if rd <= 10.0 else "FAIL",
            "mit_delta_fpr_pp": md,
            "mit_verdict": "PASS" if md <= 5.0 else "REVIEW_REQUIRED" if md <= 10.0 else "FAIL",
            "groups": dev_rows,
        },
        "by_protocol": proto_rows,
        "zero_day_family_audit": {
            k: zd_detectors[k]["per_zeroday_recall_pct"]
            for k in ("supervised_behav_gbt", "benign_pca_mahal", "hybrid_gbt_plus_pca")
        },
    }
