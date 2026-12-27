"""CLI entrypoint (iot-soc-ops) with 8 subcommands."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import numpy as np

from iot_soc_ai.config import LEDGER_FILENAME, METRICS_FILENAME, RESULTS_DIR, SERVING_MODEL_FILENAME
from iot_soc_ai.governance.ledger import AuditLedger
from iot_soc_ai.pipeline import run_pipeline


def main() -> None:
    p = argparse.ArgumentParser(prog="iot-soc-ops")
    sub = p.add_subparsers(dest="cmd", required=True)
    for c in ("run", "verify-saved", "summary", "zeroday", "wipro-shift", "equity", "economics"):
        sub.add_parser(c)
    ps = sub.add_parser("score")
    ps.add_argument("json_path", type=Path)
    args = p.parse_args()
    root = Path.cwd()

    if args.cmd == "run":
        m = run_pipeline(root)
        zd = m["benchmark"]["zeroday_benchmark"]["detectors"]["hybrid_gbt_plus_pca"]
        print(json.dumps({"status": "ok", "raw_rows": m["dataset"]["total_raw_rows"], "unique_flows": m["dataset"]["unique_flows"], "hybrid_roc": zd["roc_auc"], "zeroday_recall_pct": zd["zeroday_recall_pct"], "ledger_rows": m["ledger"]["rows"]}, indent=2))
        return

    m = json.loads((root / RESULTS_DIR / METRICS_FILENAME).read_text(encoding="utf-8"))
    if args.cmd == "verify-saved":
        led = AuditLedger(root / RESULTS_DIR / LEDGER_FILENAME).verify()
        assert m["dataset"]["synthetic_rows"] == 0 and m["dataset"]["total_raw_rows"] == 123117 and m["dataset"]["unique_flows"] == 117922
        assert all(a["passed"] for a in m["sql_assertions"]) and led["valid"] and led["rows"] >= 60
        for ch in m["charts"]:
            assert (root / "assets" / ch).exists()
        assert (root / "docs" / "index.html").exists()
        print(json.dumps({"verified": True, "ledger": led}, indent=2))
    elif args.cmd == "summary":
        print(json.dumps(m["benchmark"]["iid_models"]["behav_29_gbt_platt"], indent=2))
    elif args.cmd == "zeroday":
        print(json.dumps(m["benchmark"]["zeroday_benchmark"], indent=2))
    elif args.cmd == "wipro-shift":
        print(json.dumps(m["benchmark"]["wipro_onboarding"], indent=2))
    elif args.cmd == "equity":
        print(json.dumps(m["fairness"], indent=2))
    elif args.cmd == "economics":
        print(json.dumps(m["economics"], indent=2))
    elif args.cmd == "score":
        art = json.loads((root / RESULTS_DIR / SERVING_MODEL_FILENAME).read_text(encoding="utf-8"))
        feats = json.loads(args.json_path.read_text(encoding="utf-8"))["features"]
        x = np.asarray([float(feats.get(n, art["train_medians"][i])) for i, n in enumerate(art["feature_names"])])
        z = np.clip((np.sign(x) * np.log1p(np.abs(x)) - np.asarray(art["scaler_zd"]["median"])) / np.asarray(art["scaler_zd"]["scale"]), -float(art["scaler_zd"]["clip"]), float(art["scaler_zd"]["clip"]))
        zc = z - np.asarray(art["pca"]["mean"])
        comp = np.asarray(art["pca"]["components"])
        proj = zc @ comp
        msq = float(np.sum((proj ** 2) / np.asarray(art["pca"]["var"])))
        rsq = float(np.sum((zc - proj @ comp.T) ** 2))
        p_pca = 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, (math.log1p(max(0.0, msq + rsq)) - float(art["pca"]["threshold"])) * float(art["pca"]["slope"])))))
        print(json.dumps({"pca_mahal_prob": round(p_pca, 4)}, indent=2))


if __name__ == "__main__":
    main()
