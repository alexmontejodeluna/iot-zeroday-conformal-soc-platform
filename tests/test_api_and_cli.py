"""Tests for 15-endpoint FastAPI service and iot-soc-ops CLI."""

import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from iot_soc_ai.api.app import app

ROOT = Path(__file__).resolve().parents[1]
client = TestClient(app)


def test_read_endpoints_ok() -> None:
    for ep in (
        "/health", "/dataset/summary", "/dataset/assertions",
        "/models/iid-benchmark", "/models/zeroday-benchmark", "/models/cv-5fold",
        "/models/wipro-onboarding", "/conformal/summary", "/economics/soc-loss",
        "/equity/devices", "/equity/protocols", "/explain/global", "/explain/case", "/ledger/verify",
    ):
        r = client.get(ep)
        assert r.status_code == 200, f"{ep} -> {r.status_code}"


def test_predict_flow_endpoint() -> None:
    sample = json.loads((ROOT / "examples" / "sample_flow.json").read_text(encoding="utf-8"))
    r = client.post("/predict/flow", json=sample)
    assert r.status_code == 200
    body = r.json()
    assert 0.0 <= body["hybrid_prob"] <= 1.0
    assert body["action"] in {"BLOCK_KNOWN_SIGNATURE", "ESCALATE_SOC_HITL", "ALLOW_NORMAL"}


def test_predict_flow_empty_422() -> None:
    r = client.post("/predict/flow", json={"flow_id": "BAD", "features": {}})
    assert r.status_code == 422


def test_cli_verify_saved() -> None:
    cp = subprocess.run([sys.executable, "-m", "iot_soc_ai.cli.main", "verify-saved"], cwd=ROOT, capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    assert json.loads(cp.stdout)["verified"] is True


def test_cli_score_sample() -> None:
    cp = subprocess.run(
        [sys.executable, "-m", "iot_soc_ai.cli.main", "score", "examples/sample_flow.json"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert cp.returncode == 0, cp.stderr
    assert 0.0 <= json.loads(cp.stdout)["pca_mahal_prob"] <= 1.0
