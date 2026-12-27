"""Offline tests for UCI #942 Medallion SQLite warehouse (300-row real slice)."""

from pathlib import Path

from iot_soc_ai.config import FEATURE_NAMES, SLICE_CSV_REL
from iot_soc_ai.data.loader import build_warehouse

ROOT = Path(__file__).resolve().parents[1]


def test_offline_slice_warehouse_and_assertions(tmp_path: Path) -> None:
    ds = build_warehouse(ROOT / SLICE_CSV_REL, tmp_path / "wh.sqlite")
    assert ds["summary"]["synthetic_rows"] == 0
    assert ds["summary"]["total_raw_rows"] == 300
    assert ds["summary"]["exact_duplicates_quarantined"] >= 1
    assert len(ds["sql_assertions"]) == 8
    assert all(a["passed"] for a in ds["sql_assertions"])


def test_behavioral_features_exclude_raw_ports(tmp_path: Path) -> None:
    ds = build_warehouse(ROOT / SLICE_CSV_REL, tmp_path / "wh2.sqlite")
    assert ds["X_beh"].shape[1] == 29
    assert ds["X_port"].shape[1] == 31
    assert not any("orig_p" in n or "resp_p" in n for n in FEATURE_NAMES)


def test_all_12_real_classes_present_in_slice(tmp_path: Path) -> None:
    ds = build_warehouse(ROOT / SLICE_CSV_REL, tmp_path / "wh3.sqlite")
    assert len(ds["summary"]["class_counts_unique"]) == 12
    assert set(ds["splits"].tolist()) == {"train", "cal", "test"}
