"""FastAPI service (15 endpoints) for defensive RT-IoT2022 SOC platform."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from iot_soc_ai.config import LEDGER_FILENAME, METRICS_FILENAME, RESULTS_DIR, SERVING_MODEL_FILENAME
from iot_soc_ai.governance.ledger import AuditLedger

app = FastAPI(title="RT-IoT2022 Defensive Zero-Day SOC API", version="1.0.0")
_BASE = Path(__file__).resolve().parents[3]


def _load(name: str) -> dict[str, Any]:
    p = _BASE / RESULTS_DIR / name
    if not p.exists():
        raise HTTPException(status_code=503, detail=f"Missing {name}")
    return json.loads(p.read_text(encoding="utf-8"))


class FlowReq(BaseModel):
    flow_id: str = Field("IOT-DEMO")
    features: dict[str, float]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": "1.0.0", "author": "Alejandro Montejo de Luna"}


@app.get("/dataset/summary")
def ds_sum() -> dict[str, Any]: return _load(METRICS_FILENAME)["dataset"]


@app.get("/dataset/assertions")
def ds_ass() -> list[dict[str, Any]]: return _load(METRICS_FILENAME)["sql_assertions"]


@app.get("/models/iid-benchmark")
def iid_bm() -> dict[str, Any]: return _load(METRICS_FILENAME)["benchmark"]["iid_models"]


@app.get("/models/zeroday-benchmark")
def zd_bm() -> dict[str, Any]: return _load(METRICS_FILENAME)["benchmark"]["zeroday_benchmark"]


@app.get("/models/cv-5fold")
def cv() -> dict[str, Any]: return _load(METRICS_FILENAME)["benchmark"]["cv_5fold"]


@app.get("/models/wipro-onboarding")
def wp() -> dict[str, Any]: return _load(METRICS_FILENAME)["benchmark"]["wipro_onboarding"]


@app.get("/conformal/summary")
def cf() -> dict[str, Any]: return _load(METRICS_FILENAME)["benchmark"]["conformal"]


@app.get("/economics/soc-loss")
def ec() -> dict[str, Any]: return _load(METRICS_FILENAME)["economics"]


@app.get("/equity/devices")
def eq_d() -> dict[str, Any]: return _load(METRICS_FILENAME)["fairness"]["by_benign_device"]


@app.get("/equity/protocols")
def eq_p() -> list[dict[str, Any]]: return _load(METRICS_FILENAME)["fairness"]["by_protocol"]


@app.get("/explain/global")
def ex_g() -> dict[str, Any]: return {"ranking": _load(METRICS_FILENAME)["explainability"]["permutation_ranking"]}


@app.get("/explain/case")
def ex_c() -> dict[str, Any]: return _load(METRICS_FILENAME)["explainability"]["case_study"]


@app.get("/ledger/verify")
def lv() -> dict[str, Any]: return AuditLedger(_BASE / RESULTS_DIR / LEDGER_FILENAME).verify()


@app.post("/predict/flow")
def predict_flow(req: FlowReq) -> dict[str, Any]:
    if not req.features:
        raise HTTPException(status_code=422, detail="features required")
    art = _load(SERVING_MODEL_FILENAME)
    x = np.asarray([float(req.features.get(n, art["train_medians"][i])) for i, n in enumerate(art["feature_names"])])
    z = np.clip((np.sign(x) * np.log1p(np.abs(x)) - np.asarray(art["scaler_zd"]["median"])) / np.asarray(art["scaler_zd"]["scale"]), -float(art["scaler_zd"]["clip"]), float(art["scaler_zd"]["clip"]))
    rl = float(art["irls_zd"]["intercept"] + z @ np.asarray(art["irls_zd"]["coef"]))
    p_irls = 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, rl))))
    zc = z - np.asarray(art["pca"]["mean"])
    comp = np.asarray(art["pca"]["components"])
    proj = zc @ comp
    msq = float(np.sum((proj ** 2) / np.asarray(art["pca"]["var"])))
    rsq = float(np.sum((zc - proj @ comp.T) ** 2))
    p_pca = 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, (math.log1p(max(0.0, msq + rsq)) - float(art["pca"]["threshold"])) * float(art["pca"]["slope"])))))
    p_hyb = max(p_irls, p_pca)
    act = "BLOCK_KNOWN_SIGNATURE" if p_irls >= 0.50 else ("ESCALATE_SOC_HITL" if p_pca >= 0.50 else "ALLOW_NORMAL")
    return {"flow_id": req.flow_id, "irls_prob": round(p_irls, 4), "pca_mahal_prob": round(p_pca, 4), "hybrid_prob": round(p_hyb, 4), "action": act}
