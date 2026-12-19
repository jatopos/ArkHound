"""SQLite WAL dual-ledger store for ArkHound.

Maintains:
1. Active SLAM Attack-Surface Frontier (`surface_nodes`) for universal (forall) coverage tracking.
2. Append-only immutable Evidence Ledger (`evidence_ledger`) preventing lossy summary distortion.
3. Structured Candidate Findings (`findings`) with falsification, L1/L2/L3 & capability edges.
4. LLM Meter Telemetry (`llm_telemetry`) powering VOI-Router budgets and ablation metrics.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS surface_nodes (
    node_id          TEXT PRIMARY KEY,
    repo             TEXT NOT NULL,
    module_group     TEXT NOT NULL,
    archetype        TEXT NOT NULL,
    file_path        TEXT NOT NULL,
    start_line       INTEGER NOT NULL,
    end_line         INTEGER NOT NULL,
    symbol           TEXT NOT NULL,
    ipc_code         TEXT,
    selinux_callers  TEXT NOT NULL DEFAULT '[]',
    auth_summary     TEXT NOT NULL DEFAULT '{}',
    pre_auth_reads   INTEGER NOT NULL DEFAULT 0,
    privilege_delta  INTEGER NOT NULL DEFAULT 0,
    priority_score   REAL NOT NULL DEFAULT 0.0,
    status           TEXT NOT NULL DEFAULT 'UNVISITED',
    assigned_tier    INTEGER NOT NULL DEFAULT 1,
    updated_at       REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_surface_sched
    ON surface_nodes (status, repo, module_group, priority_score DESC);

CREATE TABLE IF NOT EXISTS evidence_ledger (
    evidence_id      TEXT PRIMARY KEY,
    node_id          TEXT NOT NULL,
    worker_session   TEXT NOT NULL,
    evidence_type    TEXT NOT NULL,
    caller_context   TEXT NOT NULL DEFAULT 'unknown',
    raw_ref          TEXT NOT NULL,
    structured_fact  TEXT NOT NULL,
    created_at       REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_node
    ON evidence_ledger (node_id, created_at);

CREATE TABLE IF NOT EXISTS findings (
    finding_id       TEXT PRIMARY KEY,
    node_id          TEXT NOT NULL,
    repo             TEXT NOT NULL,
    file_path        TEXT NOT NULL,
    trigger_line     INTEGER NOT NULL,
    title            TEXT NOT NULL,
    root_cause       TEXT NOT NULL,
    root_predicate   TEXT NOT NULL DEFAULT '',
    intro_commit     TEXT,
    cwe_id           TEXT,
    upstream_status  TEXT NOT NULL DEFAULT 'UNKNOWN',
    falsify_verdict  TEXT NOT NULL DEFAULT 'PENDING',
    falsify_reason   TEXT NOT NULL DEFAULT '',
    capability_edge  TEXT NOT NULL DEFAULT '{}',
    remediation      TEXT NOT NULL DEFAULT '',
    severity_est     TEXT NOT NULL DEFAULT 'MEDIUM',
    confidence       REAL NOT NULL DEFAULT 0.5,
    platform_track   TEXT,
    submit_attempts  INTEGER NOT NULL DEFAULT 0,
    created_at       REAL NOT NULL,
    updated_at       REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_repo_verdict
    ON findings (repo, falsify_verdict, severity_est);

CREATE TABLE IF NOT EXISTS llm_telemetry (
    call_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    worker_session   TEXT NOT NULL,
    pattern          TEXT NOT NULL,
    repo             TEXT NOT NULL,
    model_tier       INTEGER NOT NULL,
    model_name       TEXT NOT NULL,
    input_tokens     INTEGER NOT NULL DEFAULT 0,
    cached_tokens    INTEGER NOT NULL DEFAULT 0,
    output_tokens    INTEGER NOT NULL DEFAULT 0,
    cost_usd         REAL NOT NULL DEFAULT 0.0,
    latency_ms       INTEGER NOT NULL DEFAULT 0,
    created_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS run_checkpoints (
    key              TEXT PRIMARY KEY,
    value_json       TEXT NOT NULL,
    updated_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS submission_ledger (
    submission_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    game_id          INTEGER NOT NULL,
    challenge_id     INTEGER NOT NULL,
    track_id         TEXT NOT NULL DEFAULT '',
    finding_id       TEXT NOT NULL,
    level            INTEGER NOT NULL,
    answer_norm      TEXT NOT NULL,
    status_label     TEXT NOT NULL DEFAULT '',
    accepted         INTEGER NOT NULL DEFAULT 0,
    counted          INTEGER NOT NULL DEFAULT 1,
    response_json    TEXT NOT NULL DEFAULT '{}',
    created_at       REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submission_scope
    ON submission_ledger (game_id, challenge_id, track_id, level);
"""


@dataclass(slots=True)
class SurfaceNode:
    node_id: str
    repo: str
    module_group: str
    archetype: str
    file_path: str
    start_line: int
    end_line: int
    symbol: str
    ipc_code: str | None = None
    selinux_callers: list[str] = field(default_factory=list)
    auth_summary: dict[str, Any] = field(default_factory=dict)
    pre_auth_reads: int = 0
    privilege_delta: bool = False
    priority_score: float = 0.0
    status: str = "UNVISITED"
    assigned_tier: int = 1


@dataclass(slots=True)
class EvidenceRecord:
    node_id: str
    worker_session: str
    evidence_type: str
    caller_context: str
    raw_ref: str
    structured_fact: dict[str, Any]
    evidence_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    created_at: float = field(default_factory=time.time)


@dataclass(slots=True)
class FindingRecord:
    node_id: str
    repo: str
    file_path: str
    trigger_line: int
    title: str
    root_cause: str
    root_predicate: str = ""
    intro_commit: str | None = None
    cwe_id: str | None = None
    upstream_status: str = "UNKNOWN"
    falsify_verdict: str = "PENDING"
    falsify_reason: str = ""
    capability_edge: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    severity_est: str = "MEDIUM"
    confidence: float = 0.5
    platform_track: str | None = None
    submit_attempts: int = 0
    finding_id: str = field(default_factory=lambda: f"FND-{uuid.uuid4().hex[:12]}")


class StateDB:
    """Thread-safe SQLite WAL dual-ledger manager."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            sub_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(submission_ledger)").fetchall()
            }
            if "counted" not in sub_cols:
                self._conn.execute("ALTER TABLE submission_ledger ADD COLUMN counted INTEGER NOT NULL DEFAULT 1")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Surface Frontier (Active SLAM Ledger A)
    # ------------------------------------------------------------------
    def upsert_surface_nodes(self, nodes: list[SurfaceNode]) -> int:
        now = time.time()
        rows = [
            (
                n.node_id,
                n.repo,
                n.module_group,
                n.archetype,
                n.file_path,
                n.start_line,
                n.end_line,
                n.symbol,
                n.ipc_code,
                json.dumps(n.selinux_callers, ensure_ascii=False),
                json.dumps(n.auth_summary, ensure_ascii=False),
                n.pre_auth_reads,
                1 if n.privilege_delta else 0,
                n.priority_score,
                n.status,
                n.assigned_tier,
                now,
            )
            for n in nodes
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO surface_nodes (
                    node_id, repo, module_group, archetype, file_path,
                    start_line, end_line, symbol, ipc_code, selinux_callers,
                    auth_summary, pre_auth_reads, privilege_delta, priority_score,
                    status, assigned_tier, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    start_line=excluded.start_line,
                    end_line=excluded.end_line,
                    selinux_callers=excluded.selinux_callers,
                    auth_summary=excluded.auth_summary,
                    pre_auth_reads=excluded.pre_auth_reads,
                    privilege_delta=excluded.privilege_delta,
                    priority_score=excluded.priority_score,
                    updated_at=excluded.updated_at
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def fetch_next_cluster_batch(
        self,
        *,
        status: str = "UNVISITED",
        repo: str | None = None,
        limit: int = 8,
        min_priority: float = 0.0,
    ) -> list[SurfaceNode]:
        """Select highest-priority nodes grouped by (repo, module_group) for KV prefix cache reuse."""
        with self._lock:
            params: list[Any] = [status, min_priority]
            repo_clause = ""
            if repo:
                repo_clause = "AND repo = ?"
                params.append(repo)

            top_group = self._conn.execute(
                f"""
                SELECT repo, module_group
                FROM surface_nodes
                WHERE status = ? AND priority_score >= ? {repo_clause}
                ORDER BY priority_score DESC
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not top_group:
                return []

            rows = self._conn.execute(
                """
                SELECT * FROM surface_nodes
                WHERE status = ? AND repo = ? AND module_group = ? AND priority_score >= ?
                ORDER BY priority_score DESC
                LIMIT ?
                """,
                (status, top_group["repo"], top_group["module_group"], min_priority, limit),
            ).fetchall()
            return [self._row_to_node(r) for r in rows]

    def fetch_frontier_queue(
        self,
        *,
        status: str = "UNVISITED",
        repo: str | None = None,
        subdir: str | None = None,
        limit: int | None = None,
        min_priority: float = 0.0,
    ) -> list[SurfaceNode]:
        """Fetch prioritized frontier nodes with multi-archetype stratification and KV-cache clustering.

        Prevents high-count SA_IPC stub handlers from starving concrete memory/concurrency/cmd-exec
        NATIVE_SINK / DSOFTBUS_NET / MEDIA_PARSER nodes under finite wave budgets (`limit`).
        """
        with self._lock:
            params: list[Any] = [status, min_priority]
            repo_clause = ""
            if repo:
                repo_clause = "AND repo = ?"
                params.append(repo)
            subdir_clause = ""
            if subdir:
                norm_sub = subdir.replace("\\", "/").strip("/")
                if norm_sub:
                    subdir_clause = "AND (file_path LIKE ? OR file_path = ?)"
                    params.extend([f"{norm_sub}/%", norm_sub])
            rows = self._conn.execute(
                f"""
                SELECT * FROM surface_nodes
                WHERE status = ? AND priority_score >= ? {repo_clause} {subdir_clause}
                ORDER BY priority_score DESC, repo ASC, module_group ASC, start_line ASC
                """,
                params,
            ).fetchall()
            all_nodes = [self._row_to_node(r) for r in rows]

        if limit is not None and len(all_nodes) > limit:
            sa_nodes = [n for n in all_nodes if n.archetype == "SA_IPC"]
            sink_nodes = [n for n in all_nodes if n.archetype != "SA_IPC"]
            if sa_nodes and sink_nodes:
                sink_quota = limit // 2
                sa_quota = limit - sink_quota
                take_sink = min(len(sink_nodes), sink_quota)
                take_sa = min(len(sa_nodes), sa_quota)
                # Spill unused quota from whichever pool ran short
                rem = limit - (take_sink + take_sa)
                if rem > 0:
                    if take_sink < len(sink_nodes):
                        add = min(rem, len(sink_nodes) - take_sink)
                        take_sink += add
                        rem -= add
                    if rem > 0 and take_sa < len(sa_nodes):
                        take_sa += min(rem, len(sa_nodes) - take_sa)
                nodes = sink_nodes[:take_sink] + sa_nodes[:take_sa]
                nodes.sort(key=lambda n: (-n.priority_score, n.repo, n.module_group, n.start_line))
            else:
                nodes = all_nodes[:limit]
        else:
            nodes = all_nodes

        # Cluster nodes by (repo, module_group) while keeping highest-priority clusters first
        grouped: dict[tuple[str, str], list[SurfaceNode]] = {}
        group_order: list[tuple[str, str]] = []
        for n in nodes:
            key = (n.repo, n.module_group)
            if key not in grouped:
                grouped[key] = []
                group_order.append(key)
            grouped[key].append(n)
        ordered: list[SurfaceNode] = []
        for key in group_order:
            ordered.extend(grouped[key])
        return ordered

    def delete_pending_findings_for_node(self, node_id: str, keep_ids: set[str] | None = None) -> int:
        """Remove superseded Tier-1 PENDING draft findings for a node after Tier-2/3 completes."""
        keep = keep_ids or set()
        with self._lock:
            rows = self._conn.execute(
                "SELECT finding_id FROM findings WHERE node_id = ? AND falsify_verdict = 'PENDING'",
                (node_id,),
            ).fetchall()
            to_delete = [r["finding_id"] for r in rows if r["finding_id"] not in keep]
            if not to_delete:
                return 0
            placeholders = ",".join("?" for _ in to_delete)
            cur = self._conn.execute(
                f"DELETE FROM findings WHERE finding_id IN ({placeholders})",
                to_delete,
            )
            self._conn.commit()
            return cur.rowcount

    def update_node_status(
        self,
        node_id: str,
        status: str,
        *,
        assigned_tier: int | None = None,
    ) -> None:
        with self._lock:
            if assigned_tier is None:
                self._conn.execute(
                    "UPDATE surface_nodes SET status = ?, updated_at = ? WHERE node_id = ?",
                    (status, time.time(), node_id),
                )
            else:
                self._conn.execute(
                    "UPDATE surface_nodes SET status = ?, assigned_tier = ?, updated_at = ? WHERE node_id = ?",
                    (status, assigned_tier, time.time(), node_id),
                )
            self._conn.commit()

    def get_surface_node(self, node_id: str) -> SurfaceNode | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM surface_nodes WHERE node_id = ?",
                (node_id,),
            ).fetchone()
            return self._row_to_node(row) if row else None

    def get_coverage_summary(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    repo,
                    COUNT(*) AS total,
                    SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered,
                    SUM(CASE WHEN status = 'CANDIDATE' THEN 1 ELSE 0 END) AS candidates,
                    SUM(CASE WHEN status = 'CONFIRMED' THEN 1 ELSE 0 END) AS confirmed,
                    SUM(CASE WHEN status = 'FALSIFIED' THEN 1 ELSE 0 END) AS falsified,
                    SUM(CASE WHEN pre_auth_reads > 0 THEN 1 ELSE 0 END) AS pre_auth_nodes
                FROM surface_nodes
                GROUP BY repo
                ORDER BY repo
                """
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Evidence Ledger (Append-only Ledger B)
    # ------------------------------------------------------------------
    def append_evidence(self, record: EvidenceRecord) -> str:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO evidence_ledger (
                    evidence_id, node_id, worker_session, evidence_type,
                    caller_context, raw_ref, structured_fact, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.node_id,
                    record.worker_session,
                    record.evidence_type,
                    record.caller_context,
                    record.raw_ref,
                    json.dumps(record.structured_fact, ensure_ascii=False),
                    record.created_at,
                ),
            )
            self._conn.commit()
        return record.evidence_id

    def get_evidence_for_node(self, node_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM evidence_ledger WHERE node_id = ? ORDER BY created_at ASC",
                (node_id,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["structured_fact"] = json.loads(item["structured_fact"])
                out.append(item)
            return out

    # ------------------------------------------------------------------
    # Candidate Findings
    # ------------------------------------------------------------------
    def upsert_finding(self, finding: FindingRecord) -> str:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO findings (
                    finding_id, node_id, repo, file_path, trigger_line, title,
                    root_cause, root_predicate, intro_commit, cwe_id, upstream_status,
                    falsify_verdict, falsify_reason, capability_edge, remediation,
                    severity_est, confidence, platform_track, submit_attempts,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    trigger_line=excluded.trigger_line,
                    root_predicate=COALESCE(excluded.root_predicate, findings.root_predicate),
                    intro_commit=COALESCE(excluded.intro_commit, findings.intro_commit),
                    cwe_id=COALESCE(excluded.cwe_id, findings.cwe_id),
                    upstream_status=excluded.upstream_status,
                    falsify_verdict=excluded.falsify_verdict,
                    falsify_reason=excluded.falsify_reason,
                    capability_edge=excluded.capability_edge,
                    remediation=excluded.remediation,
                    severity_est=excluded.severity_est,
                    confidence=excluded.confidence,
                    platform_track=COALESCE(excluded.platform_track, findings.platform_track),
                    submit_attempts=MAX(findings.submit_attempts, excluded.submit_attempts),
                    updated_at=excluded.updated_at
                """,
                (
                    finding.finding_id,
                    finding.node_id,
                    finding.repo,
                    finding.file_path,
                    finding.trigger_line,
                    finding.title,
                    finding.root_cause,
                    finding.root_predicate,
                    finding.intro_commit,
                    finding.cwe_id,
                    finding.upstream_status,
                    finding.falsify_verdict,
                    finding.falsify_reason,
                    json.dumps(finding.capability_edge, ensure_ascii=False),
                    finding.remediation,
                    finding.severity_est,
                    finding.confidence,
                    finding.platform_track,
                    finding.submit_attempts,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return finding.finding_id

    def list_findings(
        self,
        *,
        repo: str | None = None,
        falsify_verdict: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            clauses: list[str] = []
            params: list[Any] = []
            if repo:
                clauses.append("repo = ?")
                params.append(repo)
            if falsify_verdict:
                clauses.append("falsify_verdict = ?")
                params.append(falsify_verdict)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = self._conn.execute(
                f"SELECT * FROM findings {where} ORDER BY confidence DESC, updated_at DESC",
                params,
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["capability_edge"] = json.loads(d["capability_edge"] or "{}")
                out.append(d)
            return out

    def increment_submit_attempts(self, finding_id: str, track_id: str | None = None) -> int:
        with self._lock:
            self._conn.execute(
                """
                UPDATE findings
                SET submit_attempts = submit_attempts + 1,
                    platform_track = COALESCE(?, platform_track),
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (track_id, time.time(), finding_id),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT submit_attempts FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            return int(row["submit_attempts"]) if row else 0

    @staticmethod
    def _normalize_submission_answer(level: int, answer: str) -> str:
        cleaned = answer.strip()
        if level == 2:
            return cleaned.lower()
        if level == 3:
            return cleaned.upper()
        return cleaned.replace("\\", "/").lstrip("/")

    def record_submission(
        self,
        *,
        game_id: int,
        challenge_id: int,
        finding_id: str,
        level: int,
        answer: str,
        track_id: str | None = None,
        status_label: str = "",
        accepted: bool = False,
        counted: bool = True,
        response: dict[str, Any] | None = None,
    ) -> int:
        norm = self._normalize_submission_answer(level, answer)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO submission_ledger (
                    game_id, challenge_id, track_id, finding_id, level,
                    answer_norm, status_label, accepted, counted, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(game_id),
                    int(challenge_id),
                    str(track_id or ""),
                    finding_id,
                    int(level),
                    norm,
                    status_label,
                    1 if accepted else 0,
                    1 if counted else 0,
                    json.dumps(response or {}, ensure_ascii=False),
                    time.time(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def has_submitted_answer(
        self,
        *,
        game_id: int,
        challenge_id: int,
        level: int,
        answer: str,
        track_id: str | None = None,
    ) -> bool:
        norm = self._normalize_submission_answer(level, answer)
        with self._lock:
            if level == 1:
                row = self._conn.execute(
                    """
                    SELECT 1 FROM submission_ledger
                    WHERE game_id = ? AND challenge_id = ? AND level = 1 AND answer_norm = ? AND counted = 1
                    LIMIT 1
                    """,
                    (int(game_id), int(challenge_id), norm),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT 1 FROM submission_ledger
                    WHERE game_id = ? AND challenge_id = ? AND track_id = ? AND level = ? AND answer_norm = ? AND counted = 1
                    LIMIT 1
                    """,
                    (int(game_id), int(challenge_id), str(track_id or ""), int(level), norm),
                ).fetchone()
            return row is not None

    def list_submitted_l1_locations(
        self,
        *,
        game_id: int,
        challenge_id: int,
    ) -> list[tuple[str, int, bool]]:
        """Return counted L1 submissions as `(file_path, line, accepted)` for cross-wave near-duplicate filtering."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT answer_norm, accepted FROM submission_ledger
                WHERE game_id = ? AND challenge_id = ? AND level = 1 AND counted = 1
                """,
                (int(game_id), int(challenge_id)),
            ).fetchall()
        out: list[tuple[str, int, bool]] = []
        for r in rows:
            ans = str(r["answer_norm"] or "")
            if ":" not in ans:
                continue
            fp, line_part = ans.rsplit(":", 1)
            line_tok = line_part.split("-", 1)[0].strip()
            if line_tok.isdigit():
                out.append((fp.replace("\\", "/").lstrip("/"), int(line_tok), bool(r["accepted"])))
        return out

    def list_rejected_l1_answers(
        self,
        *,
        game_id: int,
        challenge_id: int,
    ) -> list[str]:
        """Return counted L1 submission answers that were rejected on this challenge."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT answer_norm FROM submission_ledger
                WHERE game_id = ? AND challenge_id = ? AND level = 1 AND counted = 1 AND accepted = 0
                ORDER BY created_at ASC
                """,
                (int(game_id), int(challenge_id)),
            ).fetchall()
        return [str(r["answer_norm"]) for r in rows if r["answer_norm"]]

    def mark_finding_presubmit_rejected(self, finding_id: str, reason: str) -> None:
        """Persist `_presubmit_rejected` inside `capability_edge` JSON (zero schema change)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT capability_edge FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if not row:
                return
            try:
                edge = json.loads(row["capability_edge"] or "{}")
                if not isinstance(edge, dict):
                    edge = {}
            except ValueError:
                edge = {}
            edge["_presubmit_rejected"] = True
            edge["_presubmit_reject_reason"] = str(reason or "")[:300]
            self._conn.execute(
                "UPDATE findings SET capability_edge = ?, updated_at = ? WHERE finding_id = ?",
                (json.dumps(edge, ensure_ascii=False), time.time(), finding_id),
            )
            self._conn.commit()

    def has_nearby_l1_submission(
        self,
        *,
        game_id: int,
        challenge_id: int,
        answer: str,
        reject_tolerance: int = 5,
        accepted_tolerance: int = 15,
    ) -> bool:
        """Return True if a counted L1 in the same file already exists within `±reject_tolerance` (or `±accepted_tolerance` if accepted)."""
        norm = self._normalize_submission_answer(1, answer)
        if ":" not in norm:
            return False
        fp, line_part = norm.rsplit(":", 1)
        line_tok = line_part.split("-", 1)[0].strip()
        if not line_tok.isdigit():
            return False
        target_line = int(line_tok)
        for prev_fp, prev_line, was_accepted in self.list_submitted_l1_locations(
            game_id=game_id,
            challenge_id=challenge_id,
        ):
            if prev_fp != fp:
                continue
            tol = accepted_tolerance if was_accepted else reject_tolerance
            if abs(prev_line - target_line) <= tol:
                return True
        return False

    def count_challenge_submissions(
        self,
        *,
        game_id: int,
        challenge_id: int,
        track_id: str | None = None,
        level: int | None = None,
    ) -> int:
        clauses = ["game_id = ?", "challenge_id = ?", "counted = 1"]
        params: list[Any] = [int(game_id), int(challenge_id)]
        if track_id is not None:
            clauses.append("track_id = ?")
            params.append(str(track_id))
        if level is not None:
            clauses.append("level = ?")
            params.append(int(level))
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM submission_ledger WHERE {where}",
                params,
            ).fetchone()
            return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Telemetry (Meter) & Checkpoints
    # ------------------------------------------------------------------
    def record_llm_call(
        self,
        *,
        worker_session: str,
        pattern: str,
        repo: str,
        model_tier: int,
        model_name: str,
        input_tokens: int,
        cached_tokens: int,
        output_tokens: int,
        cost_usd: float,
        latency_ms: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO llm_telemetry (
                    worker_session, pattern, repo, model_tier, model_name,
                    input_tokens, cached_tokens, output_tokens, cost_usd,
                    latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    worker_session,
                    pattern,
                    repo,
                    model_tier,
                    model_name,
                    input_tokens,
                    cached_tokens,
                    output_tokens,
                    cost_usd,
                    latency_ms,
                    time.time(),
                ),
            )
            self._conn.commit()

    def get_total_spend_usd(self) -> float:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS total FROM llm_telemetry"
            ).fetchone()
            return float(row["total"])

    def get_telemetry_summary(self) -> dict[str, Any]:
        with self._lock:
            totals = dict(
                self._conn.execute(
                    """
                    SELECT
                        COUNT(*) AS total_calls,
                        COALESCE(SUM(input_tokens), 0) AS input_tokens,
                        COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                        COALESCE(SUM(output_tokens), 0) AS output_tokens,
                        COALESCE(SUM(cost_usd), 0.0) AS total_cost_usd,
                        COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
                    FROM llm_telemetry
                    """
                ).fetchone()
            )
            by_tier = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT
                        model_tier,
                        model_name,
                        COUNT(*) AS calls,
                        SUM(input_tokens) AS input_tokens,
                        SUM(cached_tokens) AS cached_tokens,
                        SUM(output_tokens) AS output_tokens,
                        SUM(cost_usd) AS cost_usd
                    FROM llm_telemetry
                    GROUP BY model_tier, model_name
                    ORDER BY model_tier
                    """
                ).fetchall()
            ]
            total_in = max(1, int(totals["input_tokens"]))
            totals["cache_hit_rate"] = round(int(totals["cached_tokens"]) / total_in, 4)
            totals["by_tier"] = by_tier
            return totals

    def save_checkpoint(self, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO run_checkpoints (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json=excluded.value_json,
                    updated_at=excluded.updated_at
                """,
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )
            self._conn.commit()

    def load_checkpoint(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM run_checkpoints WHERE key = ?",
                (key,),
            ).fetchone()
            return json.loads(row["value_json"]) if row else None

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> SurfaceNode:
        return SurfaceNode(
            node_id=row["node_id"],
            repo=row["repo"],
            module_group=row["module_group"],
            archetype=row["archetype"],
            file_path=row["file_path"],
            start_line=int(row["start_line"]),
            end_line=int(row["end_line"]),
            symbol=row["symbol"],
            ipc_code=row["ipc_code"],
            selinux_callers=json.loads(row["selinux_callers"] or "[]"),
            auth_summary=json.loads(row["auth_summary"] or "{}"),
            pre_auth_reads=int(row["pre_auth_reads"]),
            privilege_delta=bool(row["privilege_delta"]),
            priority_score=float(row["priority_score"]),
            status=row["status"],
            assigned_tier=int(row["assigned_tier"]),
        )
