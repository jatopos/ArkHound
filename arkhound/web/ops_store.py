"""Operational SQLite WAL store for ArkHound Combat Console.

Tracks console-launched tasks, global live activity stream, and human-in-the-loop
submission approval queue (`runs/.arkhound_console.db`).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any


CONSOLE_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS console_tasks (
    task_id         TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    kind            TEXT NOT NULL,
    repo            TEXT NOT NULL,
    ws_id           TEXT NOT NULL,
    config_json     TEXT NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'running',
    exit_code       INTEGER,
    created_at      REAL NOT NULL,
    finished_at     REAL
);

CREATE TABLE IF NOT EXISTS submission_approvals (
    approval_id     TEXT PRIMARY KEY,
    ws_id           TEXT NOT NULL,
    finding_id      TEXT NOT NULL,
    repo            TEXT NOT NULL,
    game_id         INTEGER NOT NULL,
    challenge_id    INTEGER NOT NULL,
    level           INTEGER NOT NULL,
    track_id        TEXT,
    answer          TEXT NOT NULL,
    title           TEXT NOT NULL,
    cwe_id          TEXT,
    confidence      REAL NOT NULL DEFAULT 0.5,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    response_json   TEXT NOT NULL DEFAULT '{}',
    created_at      REAL NOT NULL,
    decided_at      REAL
);

CREATE TABLE IF NOT EXISTS activity_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL DEFAULT 'info',
    title           TEXT NOT NULL,
    detail          TEXT NOT NULL DEFAULT '',
    ref_id          TEXT NOT NULL DEFAULT '',
    created_at      REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_events (created_at DESC);
"""


class ConsoleOpsStore:
    """Thread-safe store for tasks, approval gates, and activity stream."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(CONSOLE_SCHEMA_SQL)
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(console_tasks)").fetchall()}
            if "archived" not in cols:
                self._conn.execute("ALTER TABLE console_tasks ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Tasks
    # ------------------------------------------------------------------
    def create_task(
        self,
        *,
        task_id: str,
        title: str,
        kind: str,
        repo: str,
        ws_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO console_tasks (
                    task_id, title, kind, repo, ws_id, config_json, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'running', ?)
                """,
                (task_id, title, kind, repo, ws_id, json.dumps(config, ensure_ascii=False), now),
            )
            self._conn.commit()
        return self.get_task(task_id) or {}

    def update_task_status(
        self,
        task_id: str,
        *,
        status: str,
        exit_code: int | None = None,
        finished_at: float | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE console_tasks
                SET status = ?, exit_code = COALESCE(?, exit_code), finished_at = COALESCE(?, finished_at)
                WHERE task_id = ?
                """,
                (status, exit_code, finished_at, task_id),
            )
            self._conn.commit()

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM console_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
            d["archived"] = bool(d.get("archived", 0))
            return d

    def list_tasks(self, limit: int = 80) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM console_tasks ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
                d["archived"] = bool(d.get("archived", 0))
                out.append(d)
            return out

    def set_task_archived(self, task_id: str, archived: bool = True) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute(
                "UPDATE console_tasks SET archived = ? WHERE task_id = ?",
                (1 if archived else 0, task_id),
            )
            self._conn.commit()
        return self.get_task(task_id)

    def delete_task(self, task_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM console_tasks WHERE task_id = ?", (task_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Human-in-the-Loop Submission Approvals
    # ------------------------------------------------------------------
    def enqueue_approval(
        self,
        *,
        ws_id: str,
        finding_id: str,
        repo: str,
        game_id: int,
        challenge_id: int,
        level: int,
        answer: str,
        title: str,
        cwe_id: str | None = None,
        confidence: float = 0.5,
        track_id: str | None = None,
    ) -> dict[str, Any]:
        approval_id = f"APR-{uuid.uuid4().hex[:8]}"
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO submission_approvals (
                    approval_id, ws_id, finding_id, repo, game_id, challenge_id,
                    level, track_id, answer, title, cwe_id, confidence, status,
                    response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', '{}', ?)
                """,
                (
                    approval_id,
                    ws_id,
                    finding_id,
                    repo,
                    game_id,
                    challenge_id,
                    level,
                    track_id,
                    answer,
                    title,
                    cwe_id,
                    confidence,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_approval(approval_id) or {}

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM submission_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["response"] = json.loads(d.pop("response_json", "{}") or "{}")
            return d

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if status and status != "ALL":
                rows = self._conn.execute(
                    "SELECT * FROM submission_approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM submission_approvals ORDER BY CASE WHEN status='PENDING' THEN 0 ELSE 1 END, created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["response"] = json.loads(d.pop("response_json", "{}") or "{}")
                out.append(d)
            return out

    def update_approval(
        self,
        approval_id: str,
        *,
        status: str,
        response: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                UPDATE submission_approvals
                SET status = ?, response_json = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (status, json.dumps(response or {}, ensure_ascii=False), now, approval_id),
            )
            self._conn.commit()
        return self.get_approval(approval_id)

    # ------------------------------------------------------------------
    # Activity Stream
    # ------------------------------------------------------------------
    def log_activity(
        self,
        *,
        category: str,
        title: str,
        detail: str = "",
        severity: str = "info",
        ref_id: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO activity_events (category, severity, title, detail, ref_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (category, severity, title, detail, ref_id, time.time()),
            )
            self._conn.commit()

    def list_activity(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM activity_events ORDER BY event_id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
