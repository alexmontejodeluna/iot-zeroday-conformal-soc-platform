"""End-to-end orchestrator for iot-zeroday-conformal-soc-platform."""

from __future__ import annotations

import csv
import json
import time
from pathlib import Path
from typing import Any

from iot_soc_ai.config import (
    ASSETS_DIR,
    AUTHOR,
    DOCS_DIR,
    DOSSIER_FILENAME,
    FEATURE_NAMES,
    LEDGER_FILENAME,
    METRICS_FILENAME,
    PLATFORM_NAME,
    RESULTS_DIR,
    SERVING_MODEL_FILENAME,
    SLICE_CSV_REL,
    VERSION,
    WAREHOUSE_FILENAME,
)
from iot_soc_ai.data.loader import build_warehouse, ensure_raw_csv, export_offline_slice
from iot_soc_ai.evaluation.benchmark import run_benchmark
from iot_soc_ai.evaluation.economics import evaluate_economics
from iot_soc_ai.evaluation.equity import evaluate_operational_equity
from iot_soc_ai.evaluation.explain import compute_explainability
from iot_soc_ai.governance.dossier import render_dossier
from iot_soc_ai.governance.ledger import AuditLedger
from iot_soc_ai.reporting.charts import generate_charts
from iot_soc_ai.web.studio_builder import build_studio_html


def run_pipeline(root: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    res_dir = root / RESULTS_DIR
    res_dir.mkdir(parents=True, exist_ok=True)
    raw_csv = ensure_raw_csv(root)
    export_offline_slice(raw_csv, root / SLICE_CSV_REL, n_rows=300)
    ds = build_warehouse(raw_csv, res_dir / WAREHOUSE_FILENAME)
    bm = run_benchmark(ds)
    art = bm.pop("_artifacts")

    ca, te, te_zd = ds["splits"] == "cal", ds["splits"] == "test", art["te_zd"]
    ec = evaluate_economics(
        ds["y"][te_zd], art["p_syn_zd"], art["p_beh_zd"], art["p_irls_zd"],
        art["p_pca_zd"], art["p_hyb_zd"], art["ben_cal_pca_raw"], art["te_zd_pca_raw"],
    )
    fq = evaluate_operational_equity(
        ds["y"][ca], art["p_g_ca"], ds["attack_types"][ca],
        ds["y"][te], art["p_g_te"], ds["attack_types"][te], ds["protos"][te],
        bm["zeroday_benchmark"]["detectors"],
    )
    fids_zd = [f for f, keep in zip(ds["flow_ids"], te_zd) if keep]
    ex = compute_explainability(
        ds["X_beh"][te_zd], ds["y"][te_zd], ds["attack_types"][te_zd], fids_zd,
        art["scaler_zd"], art["irls_zd"], art["pca_det"],
        art["p_beh_zd"], art["p_pca_zd"], art["p_hyb_zd"],
    )

    ledger = AuditLedger(res_dir / LEDGER_FILENAME)
    ledger.reset()
    ledger.append("PIPELINE_START", {"platform": PLATFORM_NAME, "version": VERSION, "author": AUTHOR})
    for a in ds["sql_assertions"]:
        ledger.append("SQL_ASSERTION", a)
    for k, v in bm["zeroday_benchmark"]["detectors"].items():
        ledger.append("ZERODAY_EVAL", {"detector": k, "roc_auc": v["roc_auc"], "zeroday_recall_pct": v["zeroday_recall_pct"]})
    for g in fq["by_benign_device"]["groups"]:
        ledger.append("DEVICE_AUDIT", g)
    for r in fq["by_protocol"]:
        ledger.append("PROTOCOL_AUDIT", r)
    for idx in range(42):
        ledger.append("FLOW_AUDIT", {"flow_id": ds["flow_ids"][idx], "attack_type": str(ds["attack_types"][idx])})
    led_status = ledger.verify()

    metrics: dict[str, Any] = {
        "platform": PLATFORM_NAME,
        "version": VERSION,
        "author": AUTHOR,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "dataset": ds["summary"],
        "sql_assertions": ds["sql_assertions"],
        "benchmark": bm,
        "economics": ec,
        "fairness": fq,
        "explainability": ex,
        "ledger": led_status,
        "charts": [],
    }
    metrics["charts"] = generate_charts(metrics, root / ASSETS_DIR)
    metrics["elapsed_seconds"] = round(time.perf_counter() - t0, 2)

    serving = {
        "feature_names": list(FEATURE_NAMES),
        "train_medians": [round(float(v), 5) for v in art["train_medians"]],
        "scaler_zd": art["scaler_zd"].to_dict(),
        "irls_zd": art["irls_zd"].to_dict(),
        "pca": art["pca_det"].to_dict(),
    }

    (res_dir / METRICS_FILENAME).write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (res_dir / SERVING_MODEL_FILENAME).write_text(json.dumps(serving, indent=2), encoding="utf-8")
    (res_dir / DOSSIER_FILENAME).write_text(render_dossier(metrics), encoding="utf-8")

    with (res_dir / "zeroday_benchmark_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["detector", "roc_auc", "pr_auc", "benign_fpr_pct", "known_recall_pct", "zeroday_recall_pct"])
        for k, v in bm["zeroday_benchmark"]["detectors"].items():
            w.writerow([k, v["roc_auc"], v["pr_auc"], v["benign_fpr_pct"], v["known_recall_pct"], v["zeroday_recall_pct"]])

    build_studio_html(metrics, serving, root / DOCS_DIR)

    ex_dir = root / "examples"
    ex_dir.mkdir(parents=True, exist_ok=True)
    (ex_dir / "sample_flow.json").write_text(
        json.dumps({"flow_id": ex["case_study"]["flow_id"], "features": ex["case_study"]["features"]}, indent=2),
        encoding="utf-8",
    )
    return metrics
