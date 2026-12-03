"""SQLite persistence for scans, resources, findings and resolutions."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from pydantic import TypeAdapter

from .exceptions import StorageError
from .lifecycle import StateRow
from .models import AnyResource, Finding, ResolvedFinding, ScanRecord, ScanResult, SuppressedFinding

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_uid TEXT NOT NULL UNIQUE,
    scope_key TEXT NOT NULL,
    source TEXT NOT NULL,
    account_id TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_scope ON scans(scope_key, id);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    resource_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resources_scan ON resources(scan_id);
CREATE TABLE IF NOT EXISTS resolutions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resolutions_scan ON resolutions(scan_id);
CREATE TABLE IF NOT EXISTS finding_state (
    scope_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    first_seen_scan_id INTEGER,
    last_seen_at TEXT NOT NULL,
    last_seen_scan_id INTEGER,
    reopened_count INTEGER NOT NULL DEFAULT 0,
    unverified_since_scan_id INTEGER,
    resolved_at TEXT,
    payload TEXT,
    PRIMARY KEY (scope_key, fingerprint)
);
CREATE TABLE IF NOT EXISTS suppressions (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    payload TEXT NOT NULL
);
"""

_RESOURCE_ADAPTER = TypeAdapter(AnyResource)


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        try:
            if str(self.path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self._conn() as c:
                c.executescript(SCHEMA)
            if self.path.exists():
                os.chmod(self.path, 0o600)  # scan data describes security weaknesses; keep it private
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"Cannot open scan database {self.path}: {exc}") from exc

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(str(exc)) from exc
        finally:
            conn.close()

    # ---------------------------------------------------------------- write
    def save_scan(self, result: ScanResult, state_rows: list[StateRow] | None = None) -> int:
        rec = result.scan
        with self._conn() as c:
            cur = c.execute(
                "INSERT INTO scans (scan_uid, scope_key, source, account_id, started_at, finished_at, record) "
                "VALUES (?,?,?,?,?,?,?)",
                (rec.scan_uid, rec.scope_key, rec.source, rec.account_id, rec.started_at.isoformat(),
                 rec.finished_at.isoformat(), rec.model_dump_json()),
            )
            scan_id = int(cur.lastrowid)
            rec.scan_id = scan_id
            for f in result.findings:  # findings first detected in this scan carry this scan's id
                if f.first_seen_scan_id is None:
                    f.first_seen_scan_id = scan_id
            c.execute("UPDATE scans SET record=? WHERE id=?", (rec.model_dump_json(), scan_id))
            c.executemany(
                "INSERT INTO findings (scan_id, fingerprint, rule_id, severity, status, resource_id, payload) VALUES (?,?,?,?,?,?,?)",
                [(scan_id, f.fingerprint, f.rule_id, f.severity.value, f.status.value, f.resource_id, f.model_dump_json())
                 for f in result.findings],
            )
            c.executemany(
                "INSERT INTO resources (scan_id, resource_id, resource_type, payload) VALUES (?,?,?,?)",
                [(scan_id, r.resource_id, r.resource_type, r.model_dump_json()) for r in result.resources],
            )
            c.executemany(
                "INSERT INTO resolutions (scan_id, fingerprint, state, payload) VALUES (?,?,?,?)",
                [(scan_id, r.fingerprint, r.state, r.model_dump_json()) for r in (*result.resolved, *result.unverified)],
            )
            c.executemany("INSERT INTO suppressions (scan_id, payload) VALUES (?,?)", [(scan_id, x.model_dump_json()) for x in result.suppressed])
            for row in state_rows or []:
                fsid = row.first_seen_scan_id if row.first_seen_scan_id is not None else scan_id
                lsid = scan_id if row.status in ("OPEN", "SUPPRESSED") else row.last_seen_scan_id
                payload = row.finding.model_copy(update={"first_seen_scan_id": fsid}).model_dump_json() if row.finding else None
                c.execute(
                    "INSERT OR REPLACE INTO finding_state (scope_key, fingerprint, status, first_seen_at, first_seen_scan_id, last_seen_at, "
                    "last_seen_scan_id, reopened_count, unverified_since_scan_id, resolved_at, payload) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (rec.scope_key, row.fingerprint, row.status, row.first_seen_at.isoformat(), fsid, row.last_seen_at.isoformat(), lsid,
                     row.reopened_count, row.unverified_since_scan_id, row.resolved_at.isoformat() if row.resolved_at else None, payload))
        return scan_id

    def load_state(self, scope_key: str) -> dict[str, StateRow]:
        """Lifecycle state for a scope. Databases created by v1.x are migrated from their latest scan on first use."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM finding_state WHERE scope_key=?", (scope_key,)).fetchall()
            if not rows:
                last = c.execute("SELECT id FROM scans WHERE scope_key=? ORDER BY id DESC LIMIT 1", (scope_key,)).fetchone()
                if last:
                    return self._migrate_v1_state(c, scope_key, int(last["id"]))
        out = {}
        for r in rows:
            out[r["fingerprint"]] = StateRow(
                r["fingerprint"], r["status"], datetime.fromisoformat(r["first_seen_at"]), r["first_seen_scan_id"],
                datetime.fromisoformat(r["last_seen_at"]), r["last_seen_scan_id"], r["reopened_count"], r["unverified_since_scan_id"],
                datetime.fromisoformat(r["resolved_at"]) if r["resolved_at"] else None,
                Finding.model_validate_json(r["payload"]) if r["payload"] else None)
        return out

    @staticmethod
    def _migrate_v1_state(c: sqlite3.Connection, scope_key: str, scan_id: int) -> dict[str, StateRow]:
        out = {}
        for r in c.execute("SELECT payload FROM findings WHERE scan_id=?", (scan_id,)).fetchall():
            f = Finding.model_validate_json(r["payload"])
            f.regional = f.regional or f.resource_type == "security_group"
            out[f.fingerprint] = StateRow(f.fingerprint, "OPEN", f.first_seen_at, f.first_seen_scan_id or scan_id, f.last_seen_at, scan_id, 0, None, None, f)
        return out

    def reset_state(self, scope_key: str) -> int:
        """Forget lifecycle history for a scope (the next scan reports everything as New)."""
        with self._conn() as c:
            return c.execute("DELETE FROM finding_state WHERE scope_key=?", (scope_key,)).rowcount

    def delete_scan(self, scan_id: int) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount > 0

    # ----------------------------------------------------------------- read
    def latest_scan(self, scope_key: str) -> ScanRecord | None:
        with self._conn() as c:
            row = c.execute("SELECT record FROM scans WHERE scope_key=? ORDER BY id DESC LIMIT 1", (scope_key,)).fetchone()
        return ScanRecord.model_validate_json(row["record"]) if row else None

    def list_scans(self, limit: int = 50, scope_key: str | None = None) -> list[ScanRecord]:
        sql, args = "SELECT record FROM scans", []
        if scope_key:
            sql += " WHERE scope_key=?"
            args.append(scope_key)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        with self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [ScanRecord.model_validate_json(r["record"]) for r in rows]

    def get_record(self, scan_id: int) -> ScanRecord | None:
        with self._conn() as c:
            row = c.execute("SELECT record FROM scans WHERE id=?", (scan_id,)).fetchone()
        return ScanRecord.model_validate_json(row["record"]) if row else None

    def findings_for(self, scan_id: int) -> list[Finding]:
        with self._conn() as c:
            rows = c.execute("SELECT payload FROM findings WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
        return [Finding.model_validate_json(r["payload"]) for r in rows]

    def _suppressed_rows(self, scan_id: int):
        with self._conn() as c:
            return c.execute("SELECT payload FROM suppressions WHERE scan_id=?", (scan_id,)).fetchall()

    def get_scan(self, scan_id: int) -> ScanResult | None:
        record = self.get_record(scan_id)
        if record is None:
            return None
        with self._conn() as c:
            res_rows = c.execute("SELECT payload FROM resources WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
            resolved_rows = c.execute("SELECT state, payload FROM resolutions WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
        resolutions = [ResolvedFinding.model_validate_json(r["payload"]) for r in resolved_rows]
        return ScanResult(
            scan=record,
            findings=self.findings_for(scan_id),
            suppressed=[SuppressedFinding.model_validate_json(r["payload"]) for r in self._suppressed_rows(scan_id)],
            resolved=[r for r in resolutions if r.state == "RESOLVED"],
            unverified=[r for r in resolutions if r.state == "UNVERIFIED"],
            resources=[_RESOURCE_ADAPTER.validate_python(json.loads(r["payload"])) for r in res_rows],
        )
