"""SQLite-backed scan history. Stores results and a SHA-256 of the code, never the code itself
(unless the result contains repaired code, which the caller decides)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from typing import Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           TEXT PRIMARY KEY,
    created_at   TEXT NOT NULL,
    kind         TEXT NOT NULL,
    filename     TEXT NOT NULL,
    code_sha256  TEXT NOT NULL,
    issue_count  INTEGER NOT NULL,
    max_severity TEXT,
    score        REAL,
    status       TEXT,
    result_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC);
"""

_SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def max_severity(issues: list[dict]) -> Optional[str]:
    found = [i.get("severity") for i in issues if i.get("severity") in _SEVERITY_ORDER]
    return max(found, key=_SEVERITY_ORDER.index) if found else None


class ScanStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            if self.path != ":memory:":
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            self._conn = sqlite3.connect(self.path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SCHEMA)
        return self._conn

    def add(self, kind: str, filename: str, code_sha256: str, issues: list[dict],
            score: Optional[float], status: Optional[str], result: dict) -> dict:
        row = {
            "id": uuid.uuid4().hex,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": kind,
            "filename": filename,
            "code_sha256": code_sha256,
            "issue_count": len(issues),
            "max_severity": max_severity(issues),
            "score": score,
            "status": status,
        }
        with self._lock:
            conn = self._connect()
            conn.execute(
                "INSERT INTO scans VALUES (:id, :created_at, :kind, :filename, :code_sha256,"
                " :issue_count, :max_severity, :score, :status, :result_json)",
                {**row, "result_json": json.dumps(result, default=str)})
            conn.commit()
        return row

    def list(self, limit: int = 20, offset: int = 0) -> list[dict]:
        with self._lock:
            rows = self._connect().execute(
                "SELECT id, created_at, kind, filename, code_sha256, issue_count, max_severity,"
                " score, status FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def get(self, scan_id: str) -> Optional[dict]:
        with self._lock:
            r = self._connect().execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if r is None:
            return None
        d = dict(r)
        d["result"] = json.loads(d.pop("result_json"))
        return d

    def close(self):
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
