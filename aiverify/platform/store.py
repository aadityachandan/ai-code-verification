"""SQLite storage for projects, scans and findings. The scanned source is kept, compressed, for the latest
finished scan of each project only: fixes are checked against it."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
import zlib
from datetime import datetime, timezone

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,
    UNIQUE (owner, name));
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL, step TEXT, error TEXT,
    branch TEXT, sha TEXT, files INTEGER, lines INTEGER,
    critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, new INTEGER, gone INTEGER, sources BLOB);
CREATE INDEX IF NOT EXISTS runs_project ON runs(project_id, created_at);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    path TEXT NOT NULL, line INTEGER, type TEXT NOT NULL, severity TEXT NOT NULL, score REAL,
    message TEXT, cwe TEXT, fingerprint TEXT NOT NULL, is_new INTEGER NOT NULL,
    detail TEXT NOT NULL, fix TEXT, pull_request TEXT);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);
"""
SEVERITIES = ("critical", "high", "medium", "low")
_RUN = "id, project_id, created_at, finished_at, status, step, error, branch, sha, files, lines, " \
       "critical, high, medium, low, new, gone"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Store:
    def __init__(self, path: str):
        self.path, self._lock, self._db = path, threading.RLock(), None

    def _connect(self) -> sqlite3.Connection:
        if self._db is None:
            if self.path != ":memory:":
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            self._db = sqlite3.connect(self.path, check_same_thread=False)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.executescript(_SCHEMA)
        return self._db

    def _all(self, sql: str, *args) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._connect().execute(sql, args)]

    def _one(self, sql: str, *args) -> dict | None:
        return next(iter(self._all(sql, *args)), None)

    def _do(self, sql: str, *args) -> int:
        with self._lock:
            db = self._connect()
            with db:
                return db.execute(sql, args).rowcount

    def close(self):
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    # projects
    def add_project(self, owner: str, name: str) -> dict:
        self._do("INSERT OR IGNORE INTO projects VALUES (?, ?, ?, ?)", uuid.uuid4().hex, owner.lower(), name.lower(), now())
        return self._one("SELECT * FROM projects WHERE owner = ? AND name = ?", owner.lower(), name.lower())

    def project(self, pid: str) -> dict | None:
        return self._one("SELECT * FROM projects WHERE id = ?", pid)

    def projects(self) -> list[dict]:
        out = self._all("SELECT * FROM projects ORDER BY created_at DESC")
        for p in out:
            p["latest"] = self._one(f"SELECT {_RUN} FROM runs WHERE project_id = ? ORDER BY created_at DESC LIMIT 1", p["id"])
            p["result"] = self.latest_done(p["id"])
        return out

    def delete_project(self, pid: str) -> bool:
        return self._do("DELETE FROM projects WHERE id = ?", pid) > 0

    # scans
    def add_run(self, pid: str) -> dict:
        """Queue a scan, or return the one already waiting or running."""
        with self._lock:
            active = self._one(f"SELECT {_RUN} FROM runs WHERE project_id = ? AND status IN ('queued', 'running')", pid)
            if active:
                return active
            rid = uuid.uuid4().hex
            self._do("INSERT INTO runs (id, project_id, created_at, status) VALUES (?, ?, ?, 'queued')", rid, pid, now())
            return self.run(rid)

    def run(self, rid: str) -> dict | None:
        return self._one(f"SELECT {_RUN} FROM runs WHERE id = ?", rid)

    def runs(self, pid: str, limit: int = 50) -> list[dict]:
        return self._all(f"SELECT {_RUN} FROM runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?", pid, limit)

    def waiting(self) -> int:
        return self._one("SELECT count(*) AS n FROM runs WHERE status = 'queued'")["n"]

    def latest_done(self, pid: str) -> dict | None:
        return self._one(f"SELECT {_RUN} FROM runs WHERE project_id = ? AND status = 'done' "
                         "ORDER BY created_at DESC LIMIT 1", pid)

    def next_queued(self) -> dict | None:
        with self._lock:
            run = self._one(f"SELECT {_RUN} FROM runs WHERE status = 'queued' ORDER BY created_at LIMIT 1")
            if run:
                self._do("UPDATE runs SET status = 'running' WHERE id = ?", run["id"])
            return run

    def step(self, rid: str, step: str, **values):
        assert set(values) <= {"branch", "sha", "files", "lines"}
        self._do(f"UPDATE runs SET step = ?{''.join(f', {k} = ?' for k in values)} WHERE id = ?",
                 step, *values.values(), rid)

    def fail(self, rid: str, error: str):
        self._do("UPDATE runs SET status = 'failed', error = ?, finished_at = ? WHERE id = ?", error, now(), rid)

    def fail_interrupted(self):
        self._do("UPDATE runs SET status = 'failed', error = 'The server stopped during this scan', finished_at = ? "
                 "WHERE status = 'running'", now())

    def finish(self, rid: str, findings: list[dict], sources: dict[str, str]):
        with self._lock:
            db, run = self._connect(), self.run(rid)
            if run is None:  # the project was deleted meanwhile
                return
            last = self.latest_done(run["project_id"])
            before = {r["fingerprint"] for r in self._all("SELECT fingerprint FROM findings WHERE run_id = ?", last["id"])} \
                if last else None
            count = dict.fromkeys(SEVERITIES, 0)
            with db:
                for f in findings:
                    count[f["severity"].lower()] += 1
                    db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                               (uuid.uuid4().hex, rid, f["path"], f["line"], f["type"], f["severity"], f["score"],
                                f["message"], f["cwe"], f["fingerprint"],
                                before is not None and f["fingerprint"] not in before, json.dumps(f["detail"])))
                now_there = {f["fingerprint"] for f in findings}
                db.execute("UPDATE runs SET sources = NULL WHERE project_id = ?", (run["project_id"],))
                db.execute("UPDATE runs SET status = 'done', step = NULL, finished_at = ?, critical = ?, high = ?, medium = ?, "
                           "low = ?, new = ?, gone = ?, sources = ? WHERE id = ?",
                           (now(), *count.values(), None if before is None else len(now_there - before),
                            None if before is None else len(before - now_there),
                            zlib.compress(json.dumps(sources).encode("utf-8")), rid))

    def sources(self, rid: str) -> dict[str, str] | None:
        row = self._one("SELECT sources FROM runs WHERE id = ?", rid)
        return json.loads(zlib.decompress(row["sources"])) if row and row["sources"] else None

    # findings
    def findings(self, rid: str) -> list[dict]:
        return self._all("SELECT id, path, line, type, severity, score, message, cwe, is_new, pull_request FROM findings "
                         "WHERE run_id = ? ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
                         "WHEN 'MEDIUM' THEN 2 ELSE 3 END, score DESC, path, line", rid)

    def finding(self, fid: str) -> dict | None:
        f = self._one("SELECT * FROM findings WHERE id = ?", fid)
        if f:
            f["detail"], f["fix"] = json.loads(f["detail"]), json.loads(f["fix"]) if f["fix"] else None
        return f

    def save_fix(self, fid: str, fix: dict):
        self._do("UPDATE findings SET fix = ? WHERE id = ?", json.dumps(fix), fid)

    def save_pull_request(self, fid: str, url: str | None):
        self._do("UPDATE findings SET pull_request = ? WHERE id = ?", url, fid)
