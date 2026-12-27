"""Real-data ETL for UCI #942 RT-IoT2022 (123,117 real Zeek flows, CC BY 4.0).

Zero synthetic rows! Strictly defensive network telemetry analysis (no attack payloads).
Audits constant dead column bwd_URG_flag_count, upstream 'ARP_poisioning' typo, unmapped
service '-', quarantines exact duplicate flows, and exports a 300-row real slice
covering all 12 classes for offline CI tests.
"""

from __future__ import annotations

import csv
import io
import sqlite3
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

from iot_soc_ai.config import (
    BEHAV_RAW_COLS,
    BENIGN_CLASSES,
    FEATURE_NAMES,
    PROTO_GROUPS,
    RAW_CSV_REL,
    SEED,
    UCI_ZIP_URL,
)


def ensure_raw_csv(root: Path, url: str = UCI_ZIP_URL) -> Path:
    dest = root / RAW_CSV_REL
    if dest.exists() and dest.stat().st_size > 10_000_000:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    data = urllib.request.urlopen(req, timeout=60).read()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        raw_bytes = zf.read("RT_IOT2022")
    dest.write_bytes(raw_bytes)
    return dest


def export_offline_slice(raw_csv: Path, slice_csv: Path, n_rows: int = 300, seed: int = SEED) -> Path:
    """Export 300 verbatim real rows covering all 12 classes, icmp, and exact duplicates."""
    slice_csv.parent.mkdir(parents=True, exist_ok=True)
    with raw_csv.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        hdr = next(reader)
        rows = list(reader)

    by_cls: dict[str, list[int]] = defaultdict(list)
    sig_groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    proto_i = hdr.index("proto")
    icmp_idxs: list[int] = []
    for i, r in enumerate(rows):
        by_cls[r[-1]].append(i)
        sig_groups[tuple(r[1:])].append(i)
        if r[proto_i] == "icmp":
            icmp_idxs.append(i)

    rng = np.random.default_rng(seed)
    selected: list[int] = []
    chosen: set[int] = set()

    # 1. Include 8 genuine exact-duplicate pairs (16 rows)
    dupe_sigs = [s for s, idxs in sig_groups.items() if len(idxs) >= 2]
    for k in rng.permutation(len(dupe_sigs))[:8]:
        for idx in sig_groups[dupe_sigs[int(k)]][:2]:
            if idx not in chosen:
                selected.append(idx); chosen.add(idx)

    # 2. Ensure all 12 Attack_type classes have >= 12 rows (or all available)
    for cls_name in sorted(by_cls.keys()):
        cands = [i for i in by_cls[cls_name] if i not in chosen]
        take = min(14, len(cands))
        for idx in rng.choice(cands, size=take, replace=False):
            selected.append(int(idx)); chosen.add(int(idx))

    # 3. Ensure >= 5 icmp flows
    icmp_cands = [i for i in icmp_idxs if i not in chosen]
    for idx in rng.choice(icmp_cands, size=min(5, len(icmp_cands)), replace=False):
        selected.append(int(idx)); chosen.add(int(idx))

    # 4. Top up to exact n_rows
    pool = [i for i in range(len(rows)) if i not in chosen]
    if len(selected) < n_rows:
        for idx in rng.choice(pool, size=n_rows - len(selected), replace=False):
            selected.append(int(idx)); chosen.add(int(idx))

    selected = sorted(selected[:n_rows])
    with slice_csv.open("w", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        w.writerow(hdr)
        for i in selected:
            w.writerow(rows[i])
    return slice_csv


def build_warehouse(csv_path: Path, warehouse_path: Path, seed: int = SEED) -> dict[str, Any]:
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        hdr = next(reader)
        raw_rows = list(reader)

    cidx = [hdr.index(c) for c in BEHAV_RAW_COLS]
    p_orig_i = hdr.index("id.orig_p")
    p_resp_i = hdr.index("id.resp_p")
    proto_i = hdr.index("proto")
    serv_i = hdr.index("service")
    urg_i = hdr.index("bwd_URG_flag_count")
    dur_i = hdr.index("flow_duration")
    syn_i = hdr.index("flow_SYN_flag_count")

    n_raw = len(raw_rows)
    seen: set[tuple[str, ...]] = set()
    benign_set = set(BENIGN_CLASSES)

    bronze_rows: list[tuple[Any, ...]] = []
    dupe_rows: list[tuple[Any, ...]] = []
    silver_rows: list[tuple[Any, ...]] = []

    bwd_urg_nonzero = 0
    unmapped_service = 0
    arp_typo_rows = 0

    flow_ids: list[str] = []
    X_beh_l: list[list[float]] = []
    X_port_l: list[list[float]] = []
    y_l: list[int] = []
    att_l: list[str] = []
    proto_l: list[str] = []
    serv_l: list[str] = []

    for row_num, r in enumerate(raw_rows, start=1):
        fid = f"IOT-{row_num:06d}"
        pr = r[proto_i]
        sv = r[serv_i]
        atk = r[-1]
        if float(r[urg_i]) != 0.0:
            bwd_urg_nonzero += 1
        if sv == "-":
            unmapped_service += 1
        if atk == "ARP_poisioning":
            arp_typo_rows += 1
        bronze_rows.append((fid, pr, sv, float(r[dur_i]), int(float(r[syn_i])), atk))

        sig = tuple(r[1:])
        if sig in seen:
            dupe_rows.append((fid, pr, atk, "EXACT_DUPLICATE_FLOW"))
            continue
        seen.add(sig)

        vals = [float(r[j]) for j in cidx]
        p_oh = [1.0 if pr == "tcp" else 0.0, 1.0 if pr == "udp" else 0.0, 1.0 if pr == "icmp" else 0.0]
        tgt = 0 if atk in benign_set else 1

        flow_ids.append(fid)
        X_beh_l.append(vals + p_oh)
        X_port_l.append(vals + p_oh + [float(r[p_orig_i]), float(r[p_resp_i])])
        y_l.append(tgt)
        att_l.append(atk)
        proto_l.append(pr)
        serv_l.append(sv)
        silver_rows.append((fid, pr, sv, vals[0], vals[1], vals[2], vals[12], atk, tgt))

    X_beh = np.asarray(X_beh_l, dtype=np.float64)
    X_port = np.asarray(X_port_l, dtype=np.float64)
    y = np.asarray(y_l, dtype=np.int32)
    att_arr = np.asarray(att_l, dtype=object)
    proto_arr = np.asarray(proto_l, dtype=object)
    serv_arr = np.asarray(serv_l, dtype=object)

    # Deterministic 60 / 20 / 20 split stratified by Attack_type
    rng = np.random.default_rng(seed)
    splits = np.empty(len(y), dtype=object)
    for cls_name in sorted(set(att_l)):
        idx = np.where(att_arr == cls_name)[0]
        rng.shuffle(idx)
        n = len(idx)
        if n < 3:
            splits[idx] = "train"
        else:
            c1 = max(1, int(0.60 * n))
            c2 = max(c1 + 1, int(0.80 * n))
            c2 = min(c2, n - 1)
            splits[idx[:c1]] = "train"
            splits[idx[c1:c2]] = "cal"
            splits[idx[c2:]] = "test"

    if warehouse_path.exists():
        warehouse_path.unlink()
    warehouse_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(warehouse_path))
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE bronze_raw_flows (
            flow_id TEXT PRIMARY KEY,
            proto TEXT,
            service TEXT,
            flow_duration REAL,
            syn_count INTEGER,
            attack_type TEXT
        );
        CREATE TABLE bronze_duplicate_quarantine (
            flow_id TEXT PRIMARY KEY,
            proto TEXT,
            attack_type TEXT,
            reason TEXT
        );
        CREATE TABLE silver_unique_flows (
            flow_id TEXT PRIMARY KEY,
            proto TEXT,
            service TEXT,
            flow_duration REAL,
            fwd_pkts_tot REAL,
            bwd_pkts_tot REAL,
            syn_flag_count REAL,
            attack_type TEXT,
            is_attack INTEGER
        );
        CREATE TABLE gold_splits (
            flow_id TEXT PRIMARY KEY,
            split TEXT,
            is_attack INTEGER
        );
        """
    )
    cur.executemany("INSERT INTO bronze_raw_flows VALUES (?,?,?,?,?,?)", bronze_rows)
    cur.executemany("INSERT INTO bronze_duplicate_quarantine VALUES (?,?,?,?)", dupe_rows)
    cur.executemany("INSERT INTO silver_unique_flows VALUES (?,?,?,?,?,?,?,?,?)", silver_rows)
    cur.executemany("INSERT INTO gold_splits VALUES (?,?,?)", [(flow_ids[i], str(splits[i]), int(y[i])) for i in range(len(y))])
    con.commit()

    bronze_n = cur.execute("SELECT COUNT(*) FROM bronze_raw_flows").fetchone()[0]
    quar_n = cur.execute("SELECT COUNT(*) FROM bronze_duplicate_quarantine").fetchone()[0]
    sil_n = cur.execute("SELECT COUNT(*) FROM silver_unique_flows").fetchone()[0]
    sp_n = cur.execute("SELECT COUNT(DISTINCT split) FROM gold_splits").fetchone()[0]
    ben_dev_n = cur.execute(
        "SELECT COUNT(DISTINCT attack_type) FROM silver_unique_flows WHERE attack_type IN ('Thing_Speak','MQTT_Publish','Wipro_bulb')"
    ).fetchone()[0]
    bad_n = cur.execute(
        "SELECT COUNT(*) FROM silver_unique_flows WHERE flow_duration IS NULL OR attack_type IS NULL OR attack_type = ''"
    ).fetchone()[0]
    con.close()

    port_bad = sum(1 for n in FEATURE_NAMES if "orig_p" in n or "resp_p" in n)
    is_full = n_raw > 10_000
    assertions = [
        {"name": "bronze_rows_ingested", "value": int(bronze_n), "passed": (bronze_n == 123117 if is_full else bronze_n >= 250)},
        {"name": "exact_duplicates_quarantined", "value": int(quar_n), "passed": (quar_n == 5195 if is_full else quar_n >= 1)},
        {"name": "silver_unique_flows_clean", "value": int(sil_n), "passed": (sil_n == 117922 if is_full else sil_n >= 200)},
        {"name": "dead_constant_col_bwd_urg_verified", "value": int(bwd_urg_nonzero), "passed": bwd_urg_nonzero == 0},
        {"name": "zero_port_columns_in_behav_X", "value": int(port_bad), "passed": port_bad == 0},
        {"name": "three_disjoint_splits", "value": int(sp_n), "passed": sp_n == 3},
        {"name": "all_three_benign_iot_devices_present", "value": int(ben_dev_n), "passed": ben_dev_n == 3},
        {"name": "zero_null_or_nan_duration_or_label", "value": int(bad_n), "passed": bad_n == 0},
    ]

    cls_counts = Counter(att_l)
    return {
        "X_beh": X_beh,
        "X_port": X_port,
        "y": y,
        "attack_types": att_arr,
        "protos": proto_arr,
        "services": serv_arr,
        "splits": splits,
        "flow_ids": flow_ids,
        "sql_assertions": assertions,
        "summary": {
            "source": "UCI ML Repository #942 — RT-IoT2022 (Sharmila & Nagapadma 2023, CC BY 4.0). Defensive Zeek flow telemetry only (zero attack payloads).",
            "synthetic_rows": 0,
            "total_raw_rows": int(n_raw),
            "unique_flows": int(len(y)),
            "exact_duplicates_quarantined": int(quar_n),
            "duplicate_pct": round(float(quar_n / max(1, n_raw) * 100.0), 2),
            "dead_constant_col_dropped": "bwd_URG_flag_count",
            "unmapped_service_dash_rows": int(unmapped_service),
            "upstream_arp_typo_rows": int(arp_typo_rows),
            "benign_flows": int(np.sum(y == 0)),
            "benign_pct": round(float(np.mean(y == 0) * 100.0), 2),
            "attack_flows": int(np.sum(y == 1)),
            "attack_pct": round(float(np.mean(y == 1) * 100.0), 2),
            "class_counts_unique": {k: int(v) for k, v in cls_counts.most_common()},
            "protos": {p: int(np.sum(proto_arr == p)) for p in PROTO_GROUPS},
            "splits": {
                sp: {"rows": int(np.sum(splits == sp)), "benign": int(np.sum((splits == sp) & (y == 0))), "attacks": int(np.sum((splits == sp) & (y == 1)))}
                for sp in ("train", "cal", "test")
            },
        },
    }
