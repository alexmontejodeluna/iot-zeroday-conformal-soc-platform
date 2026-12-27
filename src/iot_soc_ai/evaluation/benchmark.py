"""Benchmarking: IID illusion, Leave-4-Zero-Days-Out, Benign PCA+Mahal hybrid, Conformal 95% & Wipro shift."""

from __future__ import annotations

from typing import Any

import numpy as np

from iot_soc_ai.config import CONFORMAL_ALPHA, FEATURE_NAMES, SEED, ZERO_DAY_CLASSES
from iot_soc_ai.models.anomaly import BenignPCAMahalanobisDetector
from iot_soc_ai.models.calibration import (
    IsotonicPAVACalibrator,
    PlattCalibrator,
    expected_calibration_error,
    reliability_bins,
)
from iot_soc_ai.models.conformal import SplitConformalClassifier
from iot_soc_ai.models.gbt import FastBinnedGBTClassifier
from iot_soc_ai.models.logistic import IRLSLogisticRegression
from iot_soc_ai.models.preprocessing import SignedLogRobustScaler


def roc_auc_score(y: np.ndarray, p: np.ndarray) -> float:
    pos = y == 1
    n_pos = int(np.sum(pos))
    n_neg = int(len(y) - n_pos)
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(p)
    ranks = np.empty_like(order, dtype=np.float64)
    ranks[order] = np.arange(1, len(p) + 1, dtype=np.float64)
    sp = p[order]
    i = 0
    while i < len(sp):
        j = i
        while j + 1 < len(sp) and sp[j + 1] == sp[i]:
            j += 1
        if j > i:
            ranks[order[i : j + 1]] = 0.5 * (i + j) + 1.0
        i = j + 1
    return float((np.sum(ranks[pos]) - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def pr_auc_score(y: np.ndarray, p: np.ndarray) -> float:
    n_pos = int(np.sum(y == 1))
    if n_pos == 0:
        return 0.0
    order = np.argsort(-p)
    ys = y[order]
    tp = np.cumsum(ys)
    fp = np.cumsum(1 - ys)
    prec = tp / np.maximum(tp + fp, 1)
    rec = tp / n_pos
    rec_prev = np.concatenate([[0.0], rec[:-1]])
    return float(np.sum((rec - rec_prev) * prec))


def eval_binary(y: np.ndarray, p: np.ndarray, thr: float = 0.5) -> dict[str, Any]:
    pred = (p >= thr).astype(np.int32)
    tp = int(np.sum((pred == 1) & (y == 1)))
    fp = int(np.sum((pred == 1) & (y == 0)))
    fn = int(np.sum((pred == 0) & (y == 1)))
    tn = int(np.sum((pred == 0) & (y == 0)))
    tpr = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    prec = tp / max(1, tp + fp)
    f1 = 2 * prec * tpr / max(1e-9, prec + tpr)
    return {
        "roc_auc": round(roc_auc_score(y, p), 4),
        "pr_auc": round(pr_auc_score(y, p), 4),
        "brier": round(float(np.mean((p - y) ** 2)), 4),
        "ece": round(expected_calibration_error(y, p), 4),
        "tpr": round(float(tpr), 4),
        "fpr": round(float(fpr), 4),
        "precision": round(float(prec), 4),
        "f1": round(float(f1), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def _stratified_kfold_cv(X: np.ndarray, y: np.ndarray, sample_n: int = 30000, n_splits: int = 5, seed: int = SEED) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    if len(y) > sample_n:
        pos_ix = np.where(y == 1)[0]
        neg_ix = np.where(y == 0)[0]
        n_neg = min(len(neg_ix), max(500, int(sample_n * len(neg_ix) / len(y))))
        n_pos = min(len(pos_ix), sample_n - n_neg)
        sel = np.concatenate([rng.choice(neg_ix, n_neg, replace=False), rng.choice(pos_ix, n_pos, replace=False)])
        X, y = X[sel], y[sel]

    folds = np.empty(len(y), dtype=np.int32)
    for cls in (0, 1):
        idx = np.where(y == cls)[0]
        rng.shuffle(idx)
        for pos, i in enumerate(idx):
            folds[i] = pos % n_splits

    ir_r, ir_p, gb_r, gb_p = [], [], [], []
    for k in range(n_splits):
        va = folds == k; tr = ~va
        sc = SignedLogRobustScaler().fit(X[tr])
        mi = IRLSLogisticRegression(l2=10.0).fit(sc.transform(X[tr]), y[tr])
        pi = mi.predict_proba(sc.transform(X[va]))
        mg = FastBinnedGBTClassifier(n_estimators=45, max_depth=3, learning_rate=0.08, min_leaf=30, n_bins=32, l2_leaf=2.5).fit(X[tr], y[tr])
        pg = mg.predict_proba(X[va])
        ir_r.append(roc_auc_score(y[va], pi)); ir_p.append(pr_auc_score(y[va], pi))
        gb_r.append(roc_auc_score(y[va], pg)); gb_p.append(pr_auc_score(y[va], pg))
    return {
        "n_splits": n_splits,
        "sample_rows": int(len(y)),
        "irls_roc_mean": round(float(np.mean(ir_r)), 4),
        "irls_roc_std": round(float(np.std(ir_r)), 4),
        "irls_pr_mean": round(float(np.mean(ir_p)), 4),
        "gbt_roc_mean": round(float(np.mean(gb_r)), 4),
        "gbt_roc_std": round(float(np.std(gb_r)), 4),
        "gbt_pr_mean": round(float(np.mean(gb_p)), 4),
    }


def _zd_metrics(name: str, y_t: np.ndarray, att_t: np.ndarray, p: np.ndarray, zd_set: set[str]) -> dict[str, Any]:
    ben_m = y_t == 0
    kn_m = (y_t == 1) & (~np.isin(att_t, list(zd_set)))
    un_m = np.isin(att_t, list(zd_set))
    per_zd = {z: round(float(np.mean(p[att_t == z] >= 0.50) * 100.0), 2) for z in sorted(zd_set) if np.any(att_t == z)}
    return {
        "detector": name,
        "roc_auc": round(roc_auc_score(y_t, p), 4),
        "pr_auc": round(pr_auc_score(y_t, p), 4),
        "benign_fpr_pct": round(float(np.mean(p[ben_m] >= 0.50) * 100.0), 2),
        "known_recall_pct": round(float(np.mean(p[kn_m] >= 0.50) * 100.0), 2),
        "zeroday_recall_pct": round(float(np.mean(p[un_m] >= 0.50) * 100.0), 2),
        "per_zeroday_recall_pct": per_zd,
    }


def run_benchmark(ds: dict[str, Any]) -> dict[str, Any]:
    Xb, Xp, y = ds["X_beh"], ds["X_port"], ds["y"]
    att, splits = ds["attack_types"], ds["splits"]
    tr, ca, te = splits == "train", splits == "cal", splits == "test"

    syn_i = FEATURE_NAMES.index("flow_syn_flag_count")
    bwd_i = FEATURE_NAMES.index("bwd_pkts_tot")
    syn_rule_fn = lambda X: np.where((X[:, syn_i] >= 1.0) & (X[:, bwd_i] <= 1.0), 0.90, 0.08)

    # ── EXP 1: IID Holdout (n_te = 23,588) ──
    sc = SignedLogRobustScaler().fit(Xb[tr])
    Z_tr, Z_ca, Z_te = sc.transform(Xb[tr]), sc.transform(Xb[ca]), sc.transform(Xb[te])
    irls = IRLSLogisticRegression(l2=10.0).fit(Z_tr, y[tr])
    p_i_ca_r, p_i_te_r = irls.predict_proba(Z_ca), irls.predict_proba(Z_te)
    pl_i = PlattCalibrator().fit(p_i_ca_r, y[ca])
    pa_i = IsotonicPAVACalibrator().fit(p_i_ca_r, y[ca])
    p_i_te, p_i_pava = pl_i.predict_proba(p_i_te_r), pa_i.predict_proba(p_i_te_r)

    gbt = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30, n_bins=32, l2_leaf=2.5).fit(Xb[tr], y[tr])
    p_g_ca_r, p_g_te_r = gbt.predict_proba(Xb[ca]), gbt.predict_proba(Xb[te])
    pl_g = PlattCalibrator().fit(p_g_ca_r, y[ca])
    pa_g = IsotonicPAVACalibrator().fit(p_g_ca_r, y[ca])
    p_g_ca, p_g_te, p_g_pava = pl_g.predict_proba(p_g_ca_r), pl_g.predict_proba(p_g_te_r), pa_g.predict_proba(p_g_te_r)

    gbt_port = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30, n_bins=32, l2_leaf=2.5).fit(Xp[tr], y[tr])
    pl_port = PlattCalibrator().fit(gbt_port.predict_proba(Xp[ca]), y[ca])
    p_port_te = pl_port.predict_proba(gbt_port.predict_proba(Xp[te]))

    iid_models = {
        "syn_flood_rule": eval_binary(y[te], syn_rule_fn(Xb[te]), 0.5),
        "behav_29_irls_raw": eval_binary(y[te], p_i_te_r, 0.5),
        "behav_29_irls_platt": eval_binary(y[te], p_i_te, 0.5),
        "behav_29_irls_pava": eval_binary(y[te], p_i_pava, 0.5),
        "behav_29_gbt_raw": eval_binary(y[te], p_g_te_r, 0.5),
        "behav_29_gbt_platt": eval_binary(y[te], p_g_te, 0.5),
        "behav_29_gbt_pava": eval_binary(y[te], p_g_pava, 0.5),
        "port_leaky_31_gbt_platt": eval_binary(y[te], p_port_te, 0.5),
    }

    cv5 = _stratified_kfold_cv(Xb[tr | ca], y[tr | ca])

    # Conformal 95% on IID champion (clean behavioral GBT+Platt)
    cf_marg = SplitConformalClassifier(alpha=CONFORMAL_ALPHA, mondrian=False).fit(p_g_ca, y[ca])
    cf_mond = SplitConformalClassifier(alpha=CONFORMAL_ALPHA, mondrian=True).fit(p_g_ca, y[ca])
    marg_ev = cf_marg.evaluate(p_g_te, y[te])
    mond_ev = cf_mond.evaluate(p_g_te, y[te])
    marg_ev["empty_set_policy"] = "ESCALATE_TO_SOC_HITL"
    mond_ev["empty_set_policy"] = "ESCALATE_TO_SOC_HITL"

    # ── EXP 2: LEAVE-4-ZERO-DAYS-OUT ──
    zd_set = set(ZERO_DAY_CLASSES)
    zd_mask = np.isin(att, list(zd_set))
    tr_zd = tr & (~zd_mask)
    te_zd = (te & (~zd_mask)) | zd_mask

    gbt_port_zd = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30).fit(Xp[tr_zd], y[tr_zd])
    gbt_beh_zd = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30).fit(Xb[tr_zd], y[tr_zd])
    sc_zd = SignedLogRobustScaler().fit(Xb[tr_zd])
    irls_zd = IRLSLogisticRegression(l2=10.0).fit(sc_zd.transform(Xb[tr_zd]), y[tr_zd])
    pca_det = BenignPCAMahalanobisDetector(n_components=12, ridge=1e-3, slope=1.5).fit(sc_zd.transform(Xb[tr_zd & (y == 0)]))
    pca_det.calibrate_threshold(sc_zd.transform(Xb[ca & (y == 0)]), quantile=0.95)

    p_syn_zd = syn_rule_fn(Xb[te_zd])
    p_port_zd = gbt_port_zd.predict_proba(Xp[te_zd])
    p_beh_zd = gbt_beh_zd.predict_proba(Xb[te_zd])
    p_irls_zd = irls_zd.predict_proba(sc_zd.transform(Xb[te_zd]))
    Z_te_zd = sc_zd.transform(Xb[te_zd])
    p_pca_zd = pca_det.anomaly_proba(Z_te_zd)
    p_hyb_zd = np.maximum(p_beh_zd, p_pca_zd)

    zd_bench = {
        "test_rows": int(np.sum(te_zd)),
        "zeroday_flows": int(np.sum(zd_mask)),
        "held_out_families": list(ZERO_DAY_CLASSES),
        "pca_q95_threshold": round(pca_det.threshold_, 4),
        "detectors": {
            "syn_flood_rule": _zd_metrics("syn_flood_rule", y[te_zd], att[te_zd], p_syn_zd, zd_set),
            "port_leaky_gbt": _zd_metrics("port_leaky_gbt", y[te_zd], att[te_zd], p_port_zd, zd_set),
            "supervised_behav_gbt": _zd_metrics("supervised_behav_gbt", y[te_zd], att[te_zd], p_beh_zd, zd_set),
            "supervised_behav_irls": _zd_metrics("supervised_behav_irls", y[te_zd], att[te_zd], p_irls_zd, zd_set),
            "benign_pca_mahal": _zd_metrics("benign_pca_mahal", y[te_zd], att[te_zd], p_pca_zd, zd_set),
            "hybrid_gbt_plus_pca": _zd_metrics("hybrid_gbt_plus_pca", y[te_zd], att[te_zd], p_hyb_zd, zd_set),
        },
    }

    # ── EXP 3: UNSEEN BENIGN IoT DEVICE ONBOARDING (Wipro_bulb) ──
    wipro_m = att == "Wipro_bulb"
    tr_nw = tr & (~wipro_m)
    gbt_nw = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30).fit(Xb[tr_nw], y[tr_nw])
    gbt_port_nw = FastBinnedGBTClassifier(n_estimators=60, max_depth=3, learning_rate=0.08, min_leaf=30).fit(Xp[tr_nw], y[tr_nw])
    wipro_shift = {
        "device": "Wipro_bulb",
        "unseen_flows": int(np.sum(wipro_m)),
        "port_leaky_gbt_fpr_pct": round(float(np.mean(gbt_port_nw.predict_proba(Xp[wipro_m]) >= 0.50) * 100.0), 2),
        "behavioral_gbt_fpr_pct": round(float(np.mean(gbt_nw.predict_proba(Xb[wipro_m]) >= 0.50) * 100.0), 2),
    }

    return {
        "iid_champion": "behav_29_gbt_platt",
        "iid_models": iid_models,
        "cv_5fold": cv5,
        "calibration_curves": {
            "raw": reliability_bins(y[te], p_g_te_r, n_bins=10, min_count=15),
            "platt": reliability_bins(y[te], p_g_te, n_bins=10, min_count=15),
            "pava": reliability_bins(y[te], p_g_pava, n_bins=10, min_count=15),
        },
        "conformal": {
            "model": "behav_29_gbt_platt",
            "marginal": marg_ev,
            "mondrian": mond_ev,
        },
        "zeroday_benchmark": zd_bench,
        "wipro_onboarding": wipro_shift,
        "_artifacts": {
            "scaler_iid": sc, "irls_iid": irls, "platt_irls_iid": pl_i,
            "cf_mond": cf_mond,
            "p_g_ca": p_g_ca, "p_g_te": p_g_te,
            "scaler_zd": sc_zd, "irls_zd": irls_zd, "pca_det": pca_det,
            "te_zd": te_zd, "p_syn_zd": p_syn_zd, "p_beh_zd": p_beh_zd,
            "p_irls_zd": p_irls_zd, "p_pca_zd": p_pca_zd, "p_hyb_zd": p_hyb_zd,
            "ben_cal_pca_raw": pca_det.raw_score(sc_zd.transform(Xb[ca & (y == 0)])),
            "te_zd_pca_raw": pca_det.raw_score(Z_te_zd),
            "train_medians": np.median(Xb[tr], axis=0).tolist(),
        },
    }
