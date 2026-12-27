"""Tests for SHA-256 ledger integrity, charts, dossier & offline Studio HTML."""

import json
from pathlib import Path

from iot_soc_ai.config import DOSSIER_FILENAME, LEDGER_FILENAME, RESULTS_DIR
from iot_soc_ai.governance.ledger import AuditLedger

ROOT = Path(__file__).resolve().parents[1]
METRICS = json.loads((ROOT / RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))


def test_ledger_chain_valid_and_populated() -> None:
    ver = AuditLedger(ROOT / RESULTS_DIR / LEDGER_FILENAME).verify()
    assert ver["valid"] is True
    assert ver["rows"] >= 60


def test_charts_and_dossier_exist() -> None:
    assert len(METRICS["charts"]) == 3
    for ch in METRICS["charts"]:
        p = ROOT / "assets" / ch
        assert p.exists() and p.stat().st_size > 20_000
    dos = ROOT / RESULTS_DIR / DOSSIER_FILENAME
    assert dos.exists() and "NIS2" in dos.read_text(encoding="utf-8")


def test_offline_studio_html_has_7_tabs() -> None:
    html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert html.count('class="panel') == 7
    assert "Simulador Flujo IoT" in html
    assert "Leave-4-Zero-Days-Out" in html
