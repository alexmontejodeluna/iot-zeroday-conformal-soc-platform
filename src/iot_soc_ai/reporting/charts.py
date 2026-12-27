"""Generate 3 publication-grade 4-panel PNG charts for UCI #942 RT-IoT2022 SOC platform."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.titlesize": 10.1,
    "axes.titleweight": "bold",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.facecolor": "#FFFFFF",
    "axes.facecolor": "#F8FAFC",
    "axes.edgecolor": "#CBD5E1",
    "grid.color": "#E2E8F0",
    "grid.linestyle": "--",
    "grid.linewidth": 0.7,
})

BLUE, TEAL, AMBER, RED, SLATE, PURPLE = "#1D4ED8", "#0F766E", "#D97706", "#DC2626", "#475569", "#6D28D9"


def generate_charts(metrics: dict[str, Any], assets_dir: Path) -> list[str]:
    assets_dir.mkdir(parents=True, exist_ok=True)
    bm, ec, eq, ex = metrics["benchmark"], metrics["economics"], metrics["fairness"], metrics["explainability"]
    zd = bm["zeroday_benchmark"]

    # ── Chart 1: Leave-4-Zero-Days-Out & Defensive SOC Cost ──
    fig, axes = plt.subplots(2, 2, figsize=(13.6, 8.8), dpi=160)
    fig.suptitle(
        "RT-IoT2022 Defensive SOC (123,117 Real Flows, 0 Synthetic): Zero-Day Recall & Illustrative Loss",
        fontsize=12.0, fontweight="bold", y=0.975,
    )

    ax = axes[0, 0]
    dkeys = ["syn_flood_rule", "supervised_behav_gbt", "supervised_behav_irls", "benign_pca_mahal", "hybrid_gbt_plus_pca"]
    dlabs = ["SYN Flood\nRule", "Behav.\nGBT", "Behav.\nIRLS", "Benign\nPCA/Mahal", "Hybrid\nGBT+PCA"]
    xd = np.arange(len(dkeys)); w = 0.36
    b1 = ax.bar(xd - w / 2, [zd["detectors"][k]["known_recall_pct"] for k in dkeys], w, color=BLUE, label="Known Attacks")
    b2 = ax.bar(xd + w / 2, [zd["detectors"][k]["zeroday_recall_pct"] for k in dkeys], w, color=TEAL, label="4 Unseen Zero-Days")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.1f}%", ha="center", fontsize=7.0, fontweight="bold")
    ax.set_xticks(xd); ax.set_xticklabels(dlabs, fontsize=7.8)
    ax.set_ylim(0, 120); ax.set_ylabel("Recall (%)")
    ax.set_title("A. Leave-4-Zero-Days-Out Recall (8,222 Unseen Flows)")
    ax.legend(loc="upper left", ncol=2, fontsize=7.4, frameon=True, facecolor="white"); ax.grid(axis="y")

    ax = axes[0, 1]
    fams = zd["held_out_families"]
    flabs = ["ARP\nPoisioning*", "Slowloris\nDDoS", "SSH\nBruteForce", "NMAP\nFIN Scan"]
    xf = np.arange(len(fams))
    g_rec = [zd["detectors"]["supervised_behav_gbt"]["per_zeroday_recall_pct"][f] for f in fams]
    h_rec = [zd["detectors"]["hybrid_gbt_plus_pca"]["per_zeroday_recall_pct"][f] for f in fams]
    b1 = ax.bar(xf - 0.19, g_rec, 0.36, color=RED, label="Supervised GBT")
    b2 = ax.bar(xf + 0.19, h_rec, 0.36, color=TEAL, label="Hybrid GBT+PCA")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.1f}%", ha="center", fontsize=7.2, fontweight="bold")
    ax.set_xticks(xf); ax.set_xticklabels(flabs, fontsize=7.9)
    ax.set_ylim(0, 118); ax.set_ylabel("Recall (%)")
    ax.set_title("B. Per-Family Zero-Day Recall (*UCI spelling)")
    ax.legend(loc="upper left", fontsize=7.4, frameon=True, facecolor="white"); ax.grid(axis="y")

    ax = axes[1, 0]
    pkeys = ["allow_all", "syn_flood_rule", "supervised_behav_gbt", "supervised_behav_irls", "hybrid_gbt_pca_autoblock", "hybrid_gbt_pca_hitl_triage"]
    plabs = ["Allow All", "SYN Rule", "Sup. GBT", "Sup. IRLS", "Hybrid Block", "Hybrid+HITL"]
    losses = [ec["policies"][k]["total_loss_eur"] / 1000.0 for k in pkeys]
    pcols = [RED if k == "allow_all" else (TEAL if "hybrid" in k else BLUE) for k in pkeys]
    bars = ax.barh(plabs, losses, color=pcols, height=0.62)
    mx = max(losses)
    for bar, v in zip(bars, losses):
        ax.text(v + mx * 0.02, bar.get_y() + bar.get_height() / 2, f"€{v:,.0f}k", va="center", fontsize=7.5, fontweight="bold")
    ax.set_xlim(0, mx * 1.24); ax.invert_yaxis()
    ax.set_xlabel("Illustrative SOC Total Loss (€k, n=30,164)")
    ax.set_title("C. NIS2 Defensive Loss (€180 FN / €35 FP / €12 HITL)")
    ax.grid(axis="x")

    ax = axes[1, 1]
    sw = ec["pca_quantile_sweep"]
    qs = [r["quantile"] for r in sw]
    ls = [r["total_loss_eur"] / 1000.0 for r in sw]
    fp_r = [r["benign_fpr_pct"] for r in sw]
    l1 = ax.plot(qs, ls, color=BLUE, marker="o", markersize=4, linewidth=2, label="Total SOC Loss (€k)")
    ax.set_xlabel("Benign PCA Calibration Quantile (q)")
    ax.set_ylabel("Total SOC Loss (€k)", color=BLUE)
    ax.set_ylim(0, max(ls) * 1.18)
    ax2 = ax.twinx(); ax2.spines["top"].set_visible(False)
    l2 = ax2.plot(qs, fp_r, color=RED, marker="s", markersize=4, linewidth=2, label="Benign IoT FPR (%)")
    ax2.set_ylabel("Benign IoT FPR (%)", color=RED); ax2.set_ylim(0, max(fp_r) * 1.25 + 2)
    lv = ax.axvline(0.95, color=PURPLE, linestyle="--", linewidth=1.2, label="q=0.95 operating pt")
    ax.legend(l1 + l2 + [lv], [l.get_label() for l in l1 + l2] + [lv.get_label()], loc="upper center", fontsize=7.2, frameon=True, facecolor="white")
    ax.set_title("D. PCA Threshold Sweep: Loss vs Benign FPR")
    ax.grid(True)

    plt.tight_layout(rect=[0, 0.01, 1, 0.945])
    c1 = "iot_zeroday_and_soc_cost.png"
    fig.savefig(assets_dir / c1, dpi=160); plt.close(fig)

    # ── Chart 2: Calibration, Conformal 95%, Wipro_bulb Onboarding & 5-Fold CV ──
    fig, axes = plt.subplots(2, 2, figsize=(13.6, 8.8), dpi=160)
    fig.suptitle(
        "IoT Telemetry Reliability: Calibration, Mondrian (95%), Unseen Wipro_bulb & 5-Fold CV",
        fontsize=12.0, fontweight="bold", y=0.975,
    )

    ax = axes[0, 0]
    ax.plot([0, 1], [0, 1], "--", color="#64748B", linewidth=1.1, label="Perfect")
    for suffix, name, col, lbl in [("_raw", "raw", RED, "Raw"), ("_platt", "platt", BLUE, "Platt"), ("_pava", "pava", TEAL, "PAVA")]:
        bins = bm["calibration_curves"][name]
        if bins:
            ece = bm["iid_models"]["behav_29_gbt" + suffix]["ece"]
            ax.plot([b["mean_pred"] for b in bins], [b["empirical_rate"] for b in bins], marker="o", linewidth=1.8, color=col, label=f"{lbl} (ECE {ece:.4f})")
    ax.set_xlabel("Predicted Attack Probability"); ax.set_ylabel("Empirical Attack Rate")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1.05); ax.set_title("A. IID Reliability Diagram (n=23,588)")
    ax.legend(loc="upper left", fontsize=7.5, frameon=True, facecolor="white"); ax.grid(True)

    ax = axes[0, 1]
    cm, cd = bm["conformal"]["marginal"], bm["conformal"]["mondrian"]
    xc = np.arange(3)
    b1 = ax.bar(xc - 0.18, [cm["coverage_y0"] * 100, cm["coverage_y1"] * 100, cm["empty_set_pct"]], 0.36, color=AMBER, label="Marginal (95%)")
    b2 = ax.bar(xc + 0.18, [cd["coverage_y0"] * 100, cd["coverage_y1"] * 100, cd["empty_set_pct"]], 0.36, color=TEAL, label="Mondrian (95%)")
    ax.axhline(95.0, color=RED, linestyle="--", linewidth=1.2, label="95% Target")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 2.0, f"{h:.1f}%", ha="center", fontsize=7.3, fontweight="bold", bbox={"boxstyle": "round,pad=0.1", "facecolor": "#F8FAFC", "edgecolor": "none", "alpha": 0.85})
    ax.set_xticks(xc); ax.set_xticklabels(["Coverage y=0\n(Benign IoT)", "Coverage y=1\n(Attack)", "Empty → HITL\n(% Flows)"])
    ax.set_ylim(0, 122); ax.set_title("B. Split Conformal (α=0.05, Empty→HITL)")
    ax.legend(loc="upper right", fontsize=7.3, frameon=True, facecolor="white"); ax.grid(axis="y")

    ax = axes[1, 0]
    dev_g = eq["by_benign_device"]["groups"]
    wp = bm["wipro_onboarding"]
    wcats = [g["device"] + "\n(IID)" for g in dev_g] + ["Wipro_bulb\n(Unseen)"]
    wvals = [g["raw_fpr_pct"] for g in dev_g] + [wp["behavioral_gbt_fpr_pct"]]
    wcols = [TEAL if v < 10 else (AMBER if v < 45 else RED) for v in wvals]
    b = ax.bar(np.arange(len(wcats)), wvals, color=wcols, width=0.52)
    for bar, v in zip(b, wvals):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=8.0, fontweight="bold")
    ax.set_xticks(np.arange(len(wcats))); ax.set_xticklabels(wcats, fontsize=8.0)
    ax.set_ylim(0, max(wvals) + 14)
    ax.set_ylabel("False Block Rate on Benign IoT (%)")
    ax.set_title("C. Rare & Unseen IoT Device False-Block Risk")
    ax.grid(axis="y")

    ax = axes[1, 1]
    cv = bm["cv_5fold"]
    cv_cats = ["IRLS ROC\n(5-Fold)", "GBT ROC\n(5-Fold)", "IRLS PR\n(5-Fold)", "GBT PR\n(5-Fold)"]
    cv_vals = [cv["irls_roc_mean"], cv["gbt_roc_mean"], cv["irls_pr_mean"], cv["gbt_pr_mean"]]
    cv_errs = [cv["irls_roc_std"], cv["gbt_roc_std"], 0.0, 0.0]
    b = ax.bar(np.arange(4), cv_vals, yerr=cv_errs, capsize=5, color=[BLUE, TEAL, BLUE, TEAL], width=0.54)
    for bar, v, e in zip(b, cv_vals, cv_errs):
        ax.text(bar.get_x() + bar.get_width() / 2, v + e + 0.022, f"{v:.4f}", ha="center", fontsize=8.0, fontweight="bold")
    ax.set_xticks(np.arange(4)); ax.set_xticklabels(cv_cats, fontsize=8.0)
    ax.set_ylim(0, 1.13); ax.set_title(f"D. 5-Fold CV (Stratified Sample n={cv['sample_rows']:,})")
    ax.grid(axis="y")

    plt.tight_layout(rect=[0, 0.01, 1, 0.945])
    c2 = "iot_conformal_and_wipro_shift.png"
    fig.savefig(assets_dir / c2, dpi=160); plt.close(fig)

    # ── Chart 3: Device Consistency, Protocol Slices & Zero-Day Explanation ──
    fig, axes = plt.subplots(2, 2, figsize=(13.6, 8.8), dpi=160)
    fig.suptitle(
        "IoT SOC Governance: Device FPR Calibration, Protocol Slices & Hybrid PCA Explanation",
        fontsize=12.0, fontweight="bold", y=0.975,
    )

    ax = axes[0, 0]
    dg = eq["by_benign_device"]["groups"]
    x0 = np.arange(len(dg))
    b1 = ax.bar(x0 - 0.19, [g["raw_fpr_pct"] for g in dg], 0.36, color=RED, label=f"Global (Δ{eq['by_benign_device']['raw_delta_fpr_pp']}pp)")
    b2 = ax.bar(x0 + 0.19, [g["mit_fpr_pct"] for g in dg], 0.36, color=TEAL, label=f"Per-Device (Δ{eq['by_benign_device']['mit_delta_fpr_pp']}pp)")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.1f}%", ha="center", fontsize=7.5, fontweight="bold")
    ax.set_xticks(x0); ax.set_xticklabels([g["device"] for g in dg], fontsize=8.3)
    ax.set_ylim(0, max(max(g["raw_fpr_pct"] for g in dg), max(g["mit_fpr_pct"] for g in dg)) + 14)
    ax.set_ylabel("Benign FPR (%)"); ax.set_title("A. Benign IoT Device FPR Before vs After Calib.")
    ax.legend(loc="upper left", fontsize=7.4, frameon=True, facecolor="white"); ax.grid(axis="y")

    ax = axes[0, 1]
    pr_rows = eq["by_protocol"]
    xp = np.arange(len(pr_rows))
    b1 = ax.bar(xp - 0.19, [r["roc_auc"] * 100 for r in pr_rows], 0.36, color=BLUE, label="ROC-AUC (×100)")
    b2 = ax.bar(xp + 0.19, [r["benign_fpr_pct"] for r in pr_rows], 0.36, color=AMBER, label="Benign FPR (%)")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.6, f"{h:.1f}", ha="center", fontsize=7.5, fontweight="bold")
    ax.set_xticks(xp); ax.set_xticklabels([f"{r['protocol'].upper()}\n(n={r['test_rows']:,})" for r in pr_rows], fontsize=8.0)
    ax.set_ylim(0, 120); ax.set_title("B. Protocol Slice Audit (TCP / UDP / ICMP)")
    ax.legend(loc="upper right", fontsize=7.3, frameon=True, facecolor="white"); ax.grid(axis="y")

    ax = axes[1, 0]
    top = ex["permutation_ranking"][:10]
    t_vals = [r["roc_auc_drop"] for r in top]
    bars = ax.barh([r["feature"] for r in top], t_vals, color=BLUE, height=0.62)
    mx_t = max(0.01, max(t_vals))
    for bar, v in zip(bars, t_vals):
        ax.text(v + mx_t * 0.025, bar.get_y() + bar.get_height() / 2, f"{v:.4f}", va="center", fontsize=7.2, fontweight="bold")
    ax.set_xlim(0, mx_t * 1.28); ax.invert_yaxis()
    ax.set_xlabel("ROC-AUC Drop (Permutation, PCA+Mahal)")
    ax.set_title("C. Top-10 Behavioral Zero-Day Features (No Ports)")
    ax.grid(axis="x")

    ax = axes[1, 1]
    cs = ex["case_study"]
    dv = cs["deviation_top10"][:8]
    vals = [r["benign_z"] for r in dv]
    bars = ax.barh([r["feature"] for r in dv], vals, color=[TEAL if v >= 0 else RED for v in vals], height=0.62)
    lim = max(1.0, max(abs(v) for v in vals) * 1.32)
    for bar, v in zip(bars, vals):
        off = lim * 0.022 if v >= 0 else -lim * 0.022
        ax.text(v + off, bar.get_y() + bar.get_height() / 2, f"{v:+.2f}σ", va="center", ha="left" if v >= 0 else "right", fontsize=7.2, fontweight="bold")
    ax.axvline(0, color="#334155", linewidth=1.0); ax.invert_yaxis()
    ax.set_xlim(-lim, lim); ax.set_xlabel("Deviation vs Benign IoT Baseline (scaled σ)")
    ax.set_title(f"D. Caught {cs['attack_type']}: GBT {cs['supervised_gbt_prob']*100:.1f}% vs PCA {cs['pca_mahal_prob']*100:.1f}%")
    ax.grid(axis="x")

    plt.tight_layout(rect=[0, 0.01, 1, 0.945])
    c3 = "iot_device_equity_and_explain.png"
    fig.savefig(assets_dir / c3, dpi=160); plt.close(fig)
    return [c1, c2, c3]
