"""Append-only SQLite SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLedger:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(self.db_path)
        con.execute("CREATE TABLE IF NOT EXISTS ledger_events (seq_id INTEGER PRIMARY KEY AUTOINCREMENT, event_ts TEXT, event_type TEXT, payload_json TEXT, prev_hash TEXT, event_hash TEXT)")
        con.commit(); con.close()

    def reset(self) -> None:
        if self.db_path.exists():
            self.db_path.unlink()
        con = sqlite3.connect(self.db_path)
        con.execute("CREATE TABLE IF NOT EXISTS ledger_events (seq_id INTEGER PRIMARY KEY AUTOINCREMENT, event_ts TEXT, event_type TEXT, payload_json TEXT, prev_hash TEXT, event_hash TEXT)")
        con.commit(); con.close()

    @staticmethod
    def _d(seq: int, ts: str, et: str, pj: str, ph: str) -> str:
        return hashlib.sha256(f"{seq}|{ts}|{et}|{pj}|{ph}".encode("utf-8")).hexdigest()

    def append(self, event_type: str, payload: dict[str, Any]) -> str:
        con = sqlite3.connect(self.db_path)
        r = con.execute("SELECT seq_id, event_hash FROM ledger_events ORDER BY seq_id DESC LIMIT 1").fetchone()
        ph, ns = (r[1], r[0] + 1) if r else ("GENESIS", 1)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pj = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        eh = self._d(ns, ts, event_type, pj, ph)
        con.execute("INSERT INTO ledger_events VALUES (?,?,?,?,?,?)", (ns, ts, event_type, pj, ph, eh))
        con.commit(); con.close()
        return eh

    def verify(self) -> dict[str, Any]:
        con = sqlite3.connect(self.db_path)
        rows = con.execute("SELECT seq_id, event_ts, event_type, payload_json, prev_hash, event_hash FROM ledger_events ORDER BY seq_id ASC").fetchall()
        con.close()
        exp = "GENESIS"
        for seq, ts, et, pj, ph, eh in rows:
            if ph != exp or self._d(seq, ts, et, pj, ph) != eh:
                return {"valid": False, "rows": len(rows), "broken_seq_id": seq}
            exp = eh
        return {"valid": True, "rows": len(rows), "head_hash": exp}
