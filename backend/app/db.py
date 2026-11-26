"""SQLite persistence (stdlib only)."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from .checks import CANNOT_SCAN, FAIL, PASS, SEVERITY_ORDER
from .engine import Finding, score

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, status TEXT NOT NULL, started_at TEXT NOT NULL,
  finished_at TEXT, account_ids TEXT NOT NULL, error TEXT);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL REFERENCES scans(id),
  check_id TEXT NOT NULL, title TEXT NOT NULL, provider TEXT NOT NULL, account_id TEXT NOT NULL,
  region TEXT, resource_id TEXT, status TEXT NOT NULL, severity TEXT NOT NULL, details TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
"""

FINDING_COLUMNS = "id, scan_id, check_id, title, provider, account_id, region, resource_id, status, severity, details"
ORDER_BY = """ORDER BY CASE status WHEN 'FAIL' THEN 0 WHEN 'CANNOT_SCAN' THEN 1 ELSE 2 END,
  CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
  check_id, COALESCE(resource_id, ''), account_id, id"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    path = os.environ.get("DATABASE_PATH", "data/gauntlet.db")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(SCHEMA)
        with conn:  # one transaction: commit on success, roll back on error
            yield conn
    finally:
        conn.close()


def create_scan(account_ids: list[str]) -> str:
    scan_id = uuid.uuid4().hex
    with db() as c:
        c.execute("INSERT INTO scans (id, status, started_at, account_ids) VALUES (?, 'RUNNING', ?, ?)",
                  (scan_id, now_iso(), json.dumps(account_ids)))  # fmt: skip
    return scan_id


def complete_scan(scan_id: str, findings: list[Finding]) -> None:
    """Store findings and flip to COMPLETED in one transaction."""
    with db() as c:
        c.executemany(
            "INSERT INTO findings (scan_id, check_id, title, provider, account_id, region, resource_id,"
            " status, severity, details) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(scan_id, f["check_id"], f["title"], f["provider"], f["account_id"], f["region"],
              f["resource_id"], f["status"], f["severity"], f["details"]) for f in findings],
        )  # fmt: skip
        c.execute("UPDATE scans SET status='COMPLETED', finished_at=? WHERE id=?", (now_iso(), scan_id))


def fail_scan(scan_id: str, error: str) -> None:
    with db() as c:
        c.execute("UPDATE scans SET status='FAILED', finished_at=?, error=? WHERE id=? AND status='RUNNING'",
                  (now_iso(), error[:500], scan_id))  # fmt: skip


def fail_interrupted() -> None:
    """A scan still RUNNING at startup was killed by a restart."""
    with db() as c:
        c.execute("UPDATE scans SET status='FAILED', finished_at=?, error='Interrupted by a restart'"
                  " WHERE status='RUNNING'", (now_iso(),))  # fmt: skip


def _summaries(c: sqlite3.Connection, rows: list[sqlite3.Row], detail: bool) -> list[dict[str, Any]]:
    ids = [r["id"] for r in rows]
    stats: dict[str, list[sqlite3.Row]] = {i: [] for i in ids}
    if ids:
        marks = ",".join("?" * len(ids))
        for s in c.execute(
            f"SELECT scan_id, account_id, provider, status, severity, COUNT(*) AS n FROM findings"
            f" WHERE scan_id IN ({marks}) GROUP BY scan_id, account_id, provider, status, severity", ids):  # fmt: skip
            stats[s["scan_id"]].append(s)
    out = []
    for r in rows:
        counts = {PASS: 0, FAIL: 0, CANNOT_SCAN: 0}
        by_sev = {s: 0 for s in SEVERITY_ORDER}
        per_acc: dict[str, dict[str, Any]] = {}
        for a in json.loads(r["account_ids"]):
            per_acc[a] = {"account_id": a, "provider": None, "counts": {PASS: 0, FAIL: 0, CANNOT_SCAN: 0}}
        for s in stats[r["id"]]:
            counts[s["status"]] += s["n"]
            if s["status"] == FAIL:
                by_sev[s["severity"]] += s["n"]
            acc = per_acc.setdefault(
                s["account_id"],
                {"account_id": s["account_id"], "provider": None, "counts": {PASS: 0, FAIL: 0, CANNOT_SCAN: 0}},
            )
            acc["provider"] = s["provider"]
            acc["counts"][s["status"]] += s["n"]
        item: dict[str, Any] = {
            "id": r["id"], "status": r["status"], "started_at": r["started_at"],
            "finished_at": r["finished_at"], "account_ids": json.loads(r["account_ids"]),
            "counts": counts, "score": score(counts[PASS], counts[FAIL]),
        }  # fmt: skip
        if detail:
            item["error"] = r["error"]
            item["fail_by_severity"] = by_sev
            item["accounts"] = [{**a, "score": score(a["counts"][PASS], a["counts"][FAIL])} for a in per_acc.values()]
        out.append(item)
    return out


def list_scans() -> list[dict[str, Any]]:
    with db() as c:
        return _summaries(c, c.execute("SELECT * FROM scans ORDER BY rowid DESC").fetchall(), False)


def get_scan(scan_id: str) -> dict[str, Any] | None:
    with db() as c:
        rows = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchall()
        return _summaries(c, rows, True)[0] if rows else None


def list_findings(scan_id: str, filters: dict[str, str | None], page: int, page_size: int) -> dict[str, Any]:
    where, params = ["scan_id = ?"], [scan_id]
    for column, value in filters.items():
        if value:
            where.append(f"LOWER({column}) = ?")
            params.append(value.strip().lower())
    clause = " AND ".join(where)
    with db() as c:
        total = c.execute(f"SELECT COUNT(*) FROM findings WHERE {clause}", params).fetchone()[0]
        rows = c.execute(
            f"SELECT {FINDING_COLUMNS} FROM findings WHERE {clause} {ORDER_BY} LIMIT ? OFFSET ?",
            [*params, page_size, (page - 1) * page_size],
        ).fetchall()
    return {"items": [dict(r) for r in rows], "total": total, "page": page, "page_size": page_size}
