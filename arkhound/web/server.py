"""FastAPI backend powering the ArkHound Cybernetic Observatory web UI.

Provides read-only SQLite WAL dual-ledger inspection, interactive Active SLAM
constellation graph feeds, forensic finding & baseline source-code viewing,
JSONL session trace replay, multi-run A/B ablation diffing, and a live SSE
job runner for `map` / `audit` / `bisect` / `compete` workflows.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator

import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from arkhound import __version__
from arkhound.adapters.platform_client import CompetitionPlatformClient
from arkhound.config import AppConfig, load_config
from arkhound.controller.competition_mode import (
    HIGH_SIGNAL_NDAY_CWES,
    LOW_SIGNAL_SMELL_CWES,
    SEV_TIE_RANK,
    _onsite_precision_score,
)
from arkhound.controller.impact_graph import PortfolioOptimizer, TrustChainAnalyzer
from arkhound.controller.state_db import StateDB
from arkhound.web.combat_routes import register_combat_routes
from arkhound.web.finding_i18n import load_zh_cache, overlay_zh_cache, resolve_localized_finding


PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"
SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass
class WorkspaceInfo:
    ws_id: str
    label: str
    db_path: Path
    logs_dir: Path | None
    config_path: Path | None


@dataclass
class ManagedJob:
    job_id: str
    action: str
    command: list[str]
    status: str = "running"  # running | completed | failed | stopped
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    exit_code: int | None = None
    lines: list[str] = field(default_factory=list)
    process: asyncio.subprocess.Process | None = None
    subscribers: list[asyncio.Queue[dict[str, Any] | None]] = field(default_factory=list)


class JobRunRequest(BaseModel):
    action: str = Field(..., pattern="^(map|audit|bisect|compete)$")
    repo: str = Field(..., min_length=1, max_length=120)
    mode: str = Field(default="onsite", pattern="^(onsite|0day)$")
    max_nodes: int = Field(default=25, ge=1, le=500)
    concurrency: int = Field(default=2, ge=1, le=8)
    min_priority: float = Field(default=25.0, ge=0.0, le=200.0)
    # Optional bisect params
    file_path: str | None = None
    line: int | None = None
    predicate: str | None = None
    # Optional compete params
    game_id: int | None = None
    challenge_id: int | None = None
    live: bool = False


class TierSettingsPayload(BaseModel):
    provider: str = Field(..., pattern="^(anthropic|openai_compat|gemini)$")
    model: str = Field(..., min_length=1, max_length=120)
    base_url: str = Field(..., min_length=1, max_length=300)
    api_key_envs: list[str] = Field(default_factory=list)
    input_cost_per_1m: float = Field(default=0.10, ge=0.0, le=500.0)
    cached_input_cost_per_1m: float = Field(default=0.02, ge=0.0, le=500.0)
    output_cost_per_1m: float = Field(default=0.40, ge=0.0, le=500.0)
    max_tokens: int = Field(default=8192, ge=256, le=65536)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    timeout_s: float = Field(default=150.0, ge=10.0, le=600.0)
    thinking: str = Field(default="disabled", pattern="^(auto|enabled|disabled|hybrid)$")


class RepoPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    rel_path: str = Field(..., min_length=1, max_length=260)
    archetype: str = Field(default="SA_IPC")


class SettingsUpdateRequest(BaseModel):
    workspace_root: str
    ohos_source_root: str
    sepolicy_root: str
    release_tag: str
    upstream_ref: str
    models: dict[str, TierSettingsPayload]
    budget: dict[str, Any]
    platform: dict[str, Any]
    sanitizer: dict[str, Any]
    repos: list[RepoPayload] = Field(default_factory=list)
    env_updates: dict[str, str] = Field(default_factory=dict)


SAFE_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


class ObservatoryRuntime:
    """Workspace registry, cached trace indexer, and SSE job manager."""

    def __init__(self, config_path: Path | None = None, runs_dir: Path | None = None) -> None:
        self.project_root = PROJECT_ROOT
        self.config_path = self._resolve_config_path(config_path)
        if runs_dir is not None:
            self.runs_dir = runs_dir.resolve()
        elif (
            self.config_path is not None
            and self.config_path.name != "config.example.yaml"
            and self.config_path.parent != self.project_root
        ):
            self.runs_dir = (self.config_path.parent / "runs").resolve()
        else:
            self.runs_dir = (self.project_root / "runs").resolve()
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.cfg: AppConfig | None = self._try_load_config(self.config_path)
        self._trace_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self.jobs: dict[str, ManagedJob] = {}

    def _resolve_config_path(self, explicit: Path | None) -> Path | None:
        if explicit and explicit.exists():
            return explicit.resolve()
        for candidate in (self.project_root / "config.yaml", self.project_root / "config.example.yaml"):
            if candidate.exists():
                return candidate.resolve()
        return None

    @staticmethod
    def _try_load_config(path: Path | None) -> AppConfig | None:
        if not path or not path.exists():
            return None
        try:
            return load_config(path)
        except Exception:
            return None

    @staticmethod
    def _has_arkhound_tables(db_path: Path) -> bool:
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='surface_nodes'"
            ).fetchone()
            conn.close()
            return row is not None
        except Exception:
            return False

    def discover_workspaces(self) -> list[WorkspaceInfo]:
        found: dict[Path, WorkspaceInfo] = {}

        def _register(db_path: Path, ws_id: str, label: str) -> None:
            resolved = db_path.resolve()
            if resolved in found or not resolved.is_file():
                return
            if not self._has_arkhound_tables(resolved):
                return
            ws_dir = resolved.parent
            logs_dir = ws_dir / "logs"
            if not logs_dir.is_dir():
                logs_dir = ws_dir.parent / "logs" if (ws_dir.parent / "logs").is_dir() else None
            cfg_candidate: Path | None = None
            for search_dir in (ws_dir, ws_dir.parent):
                cfgs = sorted(search_dir.glob("*.yaml"))
                if cfgs:
                    cfg_candidate = cfgs[0]
                    break
            found[resolved] = WorkspaceInfo(
                ws_id=ws_id,
                label=label,
                db_path=resolved,
                logs_dir=logs_dir,
                config_path=cfg_candidate,
            )

        if self.cfg and self.cfg.db_path.exists():
            try:
                rel = self.cfg.db_path.resolve().relative_to(self.runs_dir)
                ws_id = rel.parent.as_posix() or "configured"
            except Exception:
                ws_id = "configured"
            _register(self.cfg.db_path, ws_id, f"{ws_id} (active)")

        if self.runs_dir.is_dir():
            for db_path in sorted(self.runs_dir.rglob("*.db")):
                try:
                    rel = db_path.resolve().relative_to(self.runs_dir)
                except ValueError:
                    continue
                if len(rel.parts) > 4:
                    continue
                ws_id = rel.parent.as_posix() if rel.parent.as_posix() != "." else db_path.stem
                _register(db_path, ws_id, ws_id)

        workspaces = list(found.values())
        workspaces.sort(key=lambda w: w.db_path.stat().st_mtime, reverse=True)
        return workspaces

    def get_workspace(self, ws_id: str | None) -> WorkspaceInfo:
        workspaces = self.discover_workspaces()
        if not workspaces:
            raise HTTPException(status_code=404, detail="No ArkHound workspaces found under runs/.")
        if not ws_id:
            # Prefer a workspace with actual telemetry/findings if available
            for w in workspaces:
                summary = self._quick_ws_counts(w.db_path)
                if summary["findings"] > 0 or summary["telemetry_calls"] > 0:
                    return w
            return workspaces[0]
        for w in workspaces:
            if w.ws_id == ws_id:
                return w
        raise HTTPException(status_code=404, detail=f"Workspace '{ws_id}' not found.")

    @staticmethod
    def _connect_ro(db_path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def _quick_ws_counts(self, db_path: Path) -> dict[str, Any]:
        conn = self._connect_ro(db_path)
        try:
            n_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS nodes,
                    SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered,
                    GROUP_CONCAT(DISTINCT repo) AS repos
                FROM surface_nodes
                """
            ).fetchone()
            f_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS findings,
                    SUM(CASE WHEN falsify_verdict = 'SURVIVED' THEN 1 ELSE 0 END) AS survived,
                    SUM(CASE WHEN falsify_verdict = 'KILLED_FP' THEN 1 ELSE 0 END) AS killed_fp
                FROM findings
                """
            ).fetchone()
            t_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS calls,
                    COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                    MIN(created_at) AS min_ts,
                    MAX(created_at) AS max_ts
                FROM llm_telemetry
                """
            ).fetchone()
            repos = [r for r in str(n_row["repos"] or "").split(",") if r]
            return {
                "nodes": int(n_row["nodes"] or 0),
                "covered": int(n_row["covered"] or 0),
                "repos": repos,
                "findings": int(f_row["findings"] or 0),
                "survived": int(f_row["survived"] or 0),
                "killed_fp": int(f_row["killed_fp"] or 0),
                "telemetry_calls": int(t_row["calls"] or 0),
                "total_cost_usd": round(float(t_row["cost_usd"] or 0.0), 4),
                "wall_time_s": round(max(0.0, float((t_row["max_ts"] or 0) - (t_row["min_ts"] or 0))), 1),
            }
        finally:
            conn.close()

    def resolve_source_root(self, ws: WorkspaceInfo, repo_name: str) -> Path | None:
        """Safely find local OpenHarmony source directory for a repo if available."""
        candidates: list[AppConfig] = []
        if ws.config_path:
            wcfg = self._try_load_config(ws.config_path)
            if wcfg:
                candidates.append(wcfg)
        if self.cfg:
            candidates.append(self.cfg)

        for cfg in candidates:
            p = cfg.resolve_repo_path(repo_name)
            if p.exists():
                return p.resolve()
            # Also try conventional sub-paths under ohos_source_root
            if cfg.ohos_source_root.exists():
                direct = cfg.ohos_source_root / repo_name
                if direct.exists():
                    return direct.resolve()
                # Match suffix like foundation/multimedia/audio_framework for multimedia_audio_framework
                parts = repo_name.split("_", 1)
                if len(parts) == 2:
                    sub, mod = parts[0], parts[1]
                    for prefix in ("foundation", "base", "drivers", "arkcompiler", "domains", "developtools"):
                        p1 = cfg.ohos_source_root / prefix / sub / mod
                        if p1.exists():
                            return p1.resolve()
                        p2 = cfg.ohos_source_root / prefix / repo_name
                        if p2.exists():
                            return p2.resolve()
        return None

    def read_source_snippet(
        self, ws: WorkspaceInfo, repo_name: str, rel_path: str, trigger_line: int, radius: int = 22
    ) -> dict[str, Any] | None:
        root = self.resolve_source_root(ws, repo_name)
        if not root:
            return None
        cleaned = rel_path.replace("\\", "/").lstrip("/")
        if ".." in Path(cleaned).parts:
            return None
        target = (root / cleaned).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            return None
        if not target.is_file():
            return None
        try:
            all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None
        start = max(1, trigger_line - radius)
        end = min(len(all_lines), trigger_line + radius)
        return {
            "rel_path": cleaned,
            "start_line": start,
            "end_line": end,
            "total_lines": len(all_lines),
            "trigger_line": trigger_line,
            "lines": [
                {
                    "num": idx,
                    "text": all_lines[idx - 1],
                    "is_trigger": idx == trigger_line,
                }
                for idx in range(start, end + 1)
            ],
        }

    def summarize_trace_file(self, path: Path) -> dict[str, Any]:
        key = str(path)
        mtime = path.stat().st_mtime
        cached = self._trace_cache.get(key)
        if cached and cached[0] == mtime:
            return cached[1]

        session_id = path.stem
        pattern = ""
        repo = ""
        tier = 0
        model = ""
        native_tools = False
        turns = 0
        tool_calls = 0
        input_tokens = 0
        cached_tokens = 0
        output_tokens = 0
        cost_usd = 0.0
        first_ts: float | None = None
        last_ts: float | None = None
        tools_used: list[str] = []
        files_touched: set[str] = set()

        try:
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                ev = json.loads(raw)
                ts = ev.get("ts")
                if isinstance(ts, (int, float)):
                    if first_ts is None:
                        first_ts = float(ts)
                    last_ts = float(ts)
                etype = ev.get("event")
                if etype == "session_start":
                    session_id = str(ev.get("session_id") or session_id)
                    pattern = str(ev.get("pattern") or "")
                    repo = str(ev.get("repo") or "")
                    tier = int(ev.get("tier") or 0)
                    native_tools = bool(ev.get("native_tools", False))
                elif etype == "assistant_turn":
                    turns += 1
                    model = str(ev.get("model") or model)
                    input_tokens += int(ev.get("input_tokens") or 0)
                    cached_tokens += int(ev.get("cached_tokens") or 0)
                    output_tokens += int(ev.get("output_tokens") or 0)
                    cost_usd += float(ev.get("cost_usd") or 0.0)
                elif etype == "tool_result":
                    tool_calls += 1
                    tname = str(ev.get("tool") or "")
                    if tname and tname not in tools_used:
                        tools_used.append(tname)
                    args = ev.get("args") or {}
                    if isinstance(args, dict):
                        fp = args.get("file_path") or args.get("path")
                        if fp:
                            files_touched.add(str(fp))
                elif etype == "session_end":
                    if ev.get("total_cost_usd") is not None:
                        cost_usd = float(ev["total_cost_usd"])
        except Exception:
            pass

        summary = {
            "session_id": session_id,
            "file_name": path.name,
            "pattern": pattern or session_id.split("-")[0],
            "repo": repo,
            "tier": tier,
            "model": model,
            "native_tools": native_tools,
            "turns": turns,
            "tool_calls": tool_calls,
            "input_tokens": input_tokens,
            "cached_tokens": cached_tokens,
            "output_tokens": output_tokens,
            "cache_hit_rate": round(cached_tokens / max(1, input_tokens), 4),
            "cost_usd": round(cost_usd, 6),
            "started_at": first_ts or mtime,
            "duration_s": round(max(0.0, (last_ts or 0.0) - (first_ts or 0.0)), 2) if first_ts else 0.0,
            "tools_used": tools_used,
            "files_touched": sorted(files_touched)[:8],
        }
        self._trace_cache[key] = (mtime, summary)
        return summary

    def build_command_for_job(self, req: JobRunRequest) -> list[str]:
        cfg_arg = str(self.config_path) if self.config_path else "config.yaml"
        cmd = [sys.executable, "-m", "arkhound.cli", "-c", cfg_arg]
        if req.action == "map":
            cmd += ["map", "--repo", req.repo]
        elif req.action == "audit":
            cmd += [
                "audit",
                "--repo",
                req.repo,
                "--mode",
                req.mode,
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                str(req.min_priority),
                "--concurrency",
                str(req.concurrency),
            ]
        elif req.action == "bisect":
            if not req.file_path or not req.line or not req.predicate:
                raise HTTPException(
                    status_code=400,
                    detail="bisect requires file_path, line, and predicate.",
                )
            cmd += [
                "bisect",
                "--repo",
                req.repo,
                "--file-path",
                req.file_path,
                "--line",
                str(req.line),
                "--predicate",
                req.predicate,
            ]
        elif req.action == "compete":
            if req.game_id is None or req.challenge_id is None:
                raise HTTPException(status_code=400, detail="compete requires game_id and challenge_id.")
            cmd += [
                "compete",
                "--game-id",
                str(req.game_id),
                "--challenge-id",
                str(req.challenge_id),
                "--repo",
                req.repo,
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                str(req.min_priority),
                "--concurrency",
                str(req.concurrency),
            ]
            if req.live:
                cmd.append("--live")
        return cmd

    async def start_job(self, req: JobRunRequest) -> ManagedJob:
        cmd = self.build_command_for_job(req)
        job_id = f"JOB-{uuid.uuid4().hex[:8]}"
        job = ManagedJob(job_id=job_id, action=req.action, command=cmd)
        self.jobs[job_id] = job

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(self.project_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        job.process = proc

        async def _pump() -> None:
            try:
                assert proc.stdout is not None
                while True:
                    raw = await proc.stdout.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    job.lines.append(line)
                    if len(job.lines) > 2000:
                        job.lines = job.lines[-1500:]
                    payload = {"type": "log", "line": line, "ts": time.time()}
                    for q in list(job.subscribers):
                        await q.put(payload)
                rc = await proc.wait()
                job.exit_code = rc
                job.finished_at = time.time()
                if job.status != "stopped":
                    job.status = "completed" if rc == 0 else "failed"
            except Exception as exc:
                job.status = "failed"
                job.finished_at = time.time()
                job.lines.append(f"[ERROR] {exc}")
            finally:
                done_ev = {
                    "type": "status",
                    "status": job.status,
                    "exit_code": job.exit_code,
                    "finished_at": job.finished_at,
                }
                for q in list(job.subscribers):
                    await q.put(done_ev)
                    await q.put(None)

        asyncio.create_task(_pump())
        return job


def _score_breakdown(finding: dict[str, Any]) -> dict[str, Any]:
    conf = float(finding.get("confidence") or 0.5)
    cwe = str(finding.get("cwe_id") or "").strip().upper()
    fp_lower = str(finding.get("file_path") or "").lower()
    sev = str(finding.get("severity_est") or "MEDIUM").upper()

    cwe_delta = 0.0
    if cwe in {"CWE-862", "CWE-863"}:
        cwe_delta = 0.04 - (0.16 if "daemon" in fp_lower else 0.0)
    elif cwe in HIGH_SIGNAL_NDAY_CWES:
        cwe_delta = 0.16
    elif cwe in LOW_SIGNAL_SMELL_CWES:
        cwe_delta = -0.25

    boundary_delta = 0.0
    if (
        (
            fp_lower.startswith("services/")
            or "/services/" in fp_lower
            or "/server/" in fp_lower
            or fp_lower.endswith(("_service.cpp", "_server.cpp"))
        )
        and "/client/" not in fp_lower
    ):
        boundary_delta += 0.08
    if any(tok in fp_lower for tok in ("/liteos/", "/liteos_m/", "/liteos_a/", "/mini/", "/lite/", "_debug.")):
        boundary_delta -= 0.22
    if "::HOT_SVC::" in str(finding.get("node_id") or ""):
        boundary_delta -= 0.10

    sev_delta = 0.04 if sev in {"CRITICAL", "HIGH"} else (-0.02 if sev == "LOW" else 0.0)
    return {
        "base_confidence": round(conf, 4),
        "cwe_delta": round(cwe_delta, 4),
        "boundary_delta": round(boundary_delta, 4),
        "severity_delta": round(sev_delta, 4),
        "total": _onsite_precision_score(finding),
    }


def create_app(config_path: Path | None = None, runs_dir: Path | None = None) -> FastAPI:
    runtime = ObservatoryRuntime(config_path=config_path, runs_dir=runs_dir)

    app = FastAPI(
        title="ArkHound Cybernetic Observatory API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.runtime = runtime

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8765",
            "http://127.0.0.1:8765",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        cfg = runtime.cfg
        models_redacted: dict[str, Any] = {}
        if cfg:
            for tier_key, tc in (("tier1", cfg.tier1), ("tier2", cfg.tier2), ("tier3", cfg.tier3)):
                models_redacted[tier_key] = {
                    "provider": tc.provider,
                    "model": tc.model,
                    "thinking": tc.thinking,
                    "temperature": tc.temperature,
                }
        return {
            "status": "ok",
            "version": __version__,
            "has_config": cfg is not None,
            "release_tag": cfg.release_tag if cfg else "OpenHarmony-7.0-Release",
            "source_root_ready": bool(cfg and cfg.ohos_source_root.exists()),
            "configured_repos": [r.name for r in cfg.repos] if cfg else [],
            "models": models_redacted,
            "frontend_built": (FRONTEND_DIST / "index.html").is_file(),
        }

    @app.get("/api/workspaces")
    def api_workspaces() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        for w in runtime.discover_workspaces():
            counts = runtime._quick_ws_counts(w.db_path)
            if counts["nodes"] == 0 and counts["findings"] == 0 and counts["telemetry_calls"] == 0:
                continue
            trace_count = len(list(w.logs_dir.glob("*.jsonl"))) if w.logs_dir and w.logs_dir.is_dir() else 0
            items.append(
                {
                    "ws_id": w.ws_id,
                    "label": w.label,
                    "updated_at": w.db_path.stat().st_mtime,
                    "trace_count": trace_count,
                    **counts,
                }
            )
        return {"workspaces": items}

    @app.get("/api/overview")
    def api_overview(ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        db = StateDB(info.db_path)
        try:
            coverage = db.get_coverage_summary()
            telemetry = db.get_telemetry_summary()
            chains = [
                {
                    "chain_id": c.chain_id,
                    "repos": c.repos,
                    "transitions": c.transitions,
                    "combined_severity": c.combined_severity,
                    "combined_score": c.combined_score,
                    "summary": c.summary,
                    "finding_ids": list(c.finding_ids),
                }
                for c in TrustChainAnalyzer(db).find_chains()[:12]
            ]
            portfolios = [
                {
                    "repo": p.repo,
                    "selected_count": len(p.selected_findings),
                    "excluded_upstream_patched": len(p.excluded_upstream_patched),
                    "excluded_quota_overflow": len(p.excluded_quota_overflow),
                    "selected_findings": p.selected_findings,
                }
                for p in PortfolioOptimizer(db).build_portfolios(max_per_repo=3)
            ]
        finally:
            db.close()

        conn = runtime._connect_ro(info.db_path)
        try:
            verdict_rows = conn.execute(
                "SELECT falsify_verdict AS verdict, COUNT(*) AS cnt FROM findings GROUP BY falsify_verdict"
            ).fetchall()
            verdicts = {str(r["verdict"]): int(r["cnt"]) for r in verdict_rows}

            arch_rows = conn.execute(
                """
                SELECT archetype, COUNT(*) AS total,
                       SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered
                FROM surface_nodes
                GROUP BY archetype
                ORDER BY total DESC
                """
            ).fetchall()
            archetypes = [dict(r) for r in arch_rows]

            pat_rows = conn.execute(
                """
                SELECT pattern, COUNT(*) AS calls,
                       COALESCE(SUM(input_tokens), 0) AS input_tokens,
                       COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                       COALESCE(SUM(output_tokens), 0) AS output_tokens,
                       COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                       COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
                FROM llm_telemetry
                GROUP BY pattern
                ORDER BY cost_usd DESC
                """
            ).fetchall()
            by_pattern = [dict(r) for r in pat_rows]

            span = conn.execute(
                "SELECT MIN(created_at) AS min_ts, MAX(created_at) AS max_ts FROM llm_telemetry"
            ).fetchone()
            wall_time_s = round(max(0.0, float((span["max_ts"] or 0) - (span["min_ts"] or 0))), 1)
            ev_count = int(conn.execute("SELECT COUNT(*) FROM evidence_ledger").fetchone()[0])
        finally:
            conn.close()

        total_nodes = sum(int(r["total"]) for r in coverage)
        total_covered = sum(int(r["covered"]) for r in coverage)
        survived = verdicts.get("SURVIVED", 0)
        killed = verdicts.get("KILLED_FP", 0)
        verdict_total = survived + killed + verdicts.get("NEEDS_CONTEXT", 0)

        return {
            "ws_id": info.ws_id,
            "kpis": {
                "total_nodes": total_nodes,
                "covered_nodes": total_covered,
                "coverage_pct": round(100.0 * total_covered / max(1, total_nodes), 1),
                "pre_auth_nodes": sum(int(r["pre_auth_nodes"]) for r in coverage),
                "evidence_count": ev_count,
                "survived": survived,
                "killed_fp": killed,
                "needs_context": verdicts.get("NEEDS_CONTEXT", 0),
                "pending": verdicts.get("PENDING", 0),
                "falsifier_kill_rate": round(100.0 * killed / max(1, verdict_total), 1),
                "wall_time_s": wall_time_s,
            },
            "coverage": coverage,
            "telemetry": {**telemetry, "by_pattern": by_pattern},
            "verdicts": verdicts,
            "archetypes": archetypes,
            "chains": chains,
            "portfolios": portfolios,
        }

    @app.get("/api/graph")
    def api_graph(
        ws: str | None = Query(default=None),
        repo: str | None = Query(default=None),
        limit: int = Query(default=110, ge=20, le=300),
    ) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            params: list[Any] = []
            where = ""
            if repo:
                where = "WHERE repo = ?"
                params.append(repo)

            # Pull all finding-bearing nodes first + top priority nodes
            finding_rows = conn.execute(
                f"SELECT * FROM findings {where} ORDER BY confidence DESC",
                params,
            ).fetchall()
            findings = [dict(r) for r in finding_rows]
            finding_node_ids = {f["node_id"] for f in findings}

            all_nodes_rows = conn.execute(
                f"""
                SELECT node_id, repo, module_group, archetype, file_path, start_line, end_line,
                       symbol, ipc_code, pre_auth_reads, privilege_delta, priority_score,
                       status, assigned_tier
                FROM surface_nodes
                {where}
                ORDER BY
                    CASE WHEN status IN ('CONFIRMED','FALSIFIED','CANDIDATE','AUDITED_CLEAN') THEN 0 ELSE 1 END,
                    priority_score DESC
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()

            nodes_by_id: dict[str, dict[str, Any]] = {}
            for r in all_nodes_rows:
                d = dict(r)
                d["privilege_delta"] = bool(d["privilege_delta"])
                nodes_by_id[d["node_id"]] = d

            # Ensure finding-referenced nodes are included
            missing_ids = [nid for nid in finding_node_ids if nid not in nodes_by_id]
            if missing_ids:
                placeholders = ",".join("?" for _ in missing_ids)
                extra = conn.execute(
                    f"""
                    SELECT node_id, repo, module_group, archetype, file_path, start_line, end_line,
                           symbol, ipc_code, pre_auth_reads, privilege_delta, priority_score,
                           status, assigned_tier
                    FROM surface_nodes
                    WHERE node_id IN ({placeholders})
                    """,
                    missing_ids,
                ).fetchall()
                for r in extra:
                    d = dict(r)
                    d["privilege_delta"] = bool(d["privilege_delta"])
                    nodes_by_id[d["node_id"]] = d

            # Group into module clusters
            clusters_map: dict[str, dict[str, Any]] = {}
            for n in nodes_by_id.values():
                ckey = f"{n['repo']}::{n['module_group']}"
                c = clusters_map.setdefault(
                    ckey,
                    {
                        "cluster_id": ckey,
                        "repo": n["repo"],
                        "module_group": n["module_group"],
                        "node_count": 0,
                        "covered_count": 0,
                        "survived_count": 0,
                        "max_priority": 0.0,
                    },
                )
                c["node_count"] += 1
                if n["status"] != "UNVISITED":
                    c["covered_count"] += 1
                c["max_priority"] = max(c["max_priority"], float(n["priority_score"]))

            findings_by_node: dict[str, list[dict[str, Any]]] = {}
            for f in findings:
                f["_onsite_score"] = _onsite_precision_score(f)
                findings_by_node.setdefault(f["node_id"], []).append(f)
                parent = nodes_by_id.get(f["node_id"])
                if parent and f["falsify_verdict"] == "SURVIVED":
                    ckey = f"{parent['repo']}::{parent['module_group']}"
                    if ckey in clusters_map:
                        clusters_map[ckey]["survived_count"] += 1

            graph_nodes: list[dict[str, Any]] = []
            for nid, n in nodes_by_id.items():
                nf = findings_by_node.get(nid, [])
                best_verdict = None
                if any(x["falsify_verdict"] == "SURVIVED" for x in nf):
                    best_verdict = "SURVIVED"
                elif any(x["falsify_verdict"] == "KILLED_FP" for x in nf):
                    best_verdict = "KILLED_FP"
                elif nf:
                    best_verdict = nf[0]["falsify_verdict"]
                graph_nodes.append(
                    {
                        **n,
                        "cluster_id": f"{n['repo']}::{n['module_group']}",
                        "finding_count": len(nf),
                        "best_verdict": best_verdict,
                    }
                )

            return {
                "ws_id": info.ws_id,
                "clusters": sorted(
                    clusters_map.values(),
                    key=lambda c: (c["survived_count"], c["max_priority"], c["node_count"]),
                    reverse=True,
                ),
                "nodes": graph_nodes,
                "findings": [
                    {
                        "finding_id": f["finding_id"],
                        "node_id": f["node_id"],
                        "repo": f["repo"],
                        "file_path": f["file_path"],
                        "trigger_line": f["trigger_line"],
                        "title": f["title"],
                        "cwe_id": f["cwe_id"],
                        "intro_commit": f["intro_commit"],
                        "severity_est": f["severity_est"],
                        "confidence": f["confidence"],
                        "falsify_verdict": f["falsify_verdict"],
                        "onsite_score": f["_onsite_score"],
                    }
                    for f in findings
                ],
            }
        finally:
            conn.close()

    @app.get("/api/nodes")
    def api_nodes(
        ws: str | None = Query(default=None),
        repo: str | None = Query(default=None),
        archetype: str | None = Query(default=None),
        status: str | None = Query(default=None),
        focus: str | None = Query(default=None, pattern="^(all|audited|hits|unvisited)$"),
        pre_auth: bool = Query(default=False),
        q: str | None = Query(default=None),
        limit: int = Query(default=120, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            base_clauses: list[str] = []
            base_params: list[Any] = []
            if repo:
                base_clauses.append("repo = ?")
                base_params.append(repo)
            if archetype:
                base_clauses.append("archetype = ?")
                base_params.append(archetype)
            if pre_auth:
                base_clauses.append("pre_auth_reads > 0")
            if q:
                base_clauses.append("(file_path LIKE ? OR symbol LIKE ? OR module_group LIKE ?)")
                like = f"%{q}%"
                base_params.extend([like, like, like])
            base_where = f"WHERE {' AND '.join(base_clauses)}" if base_clauses else ""

            # Status breakdown counts across base filter (used for human-friendly tabs)
            cnt_row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS all_count,
                    SUM(CASE WHEN status IN ('CONFIRMED', 'CANDIDATE') THEN 1 ELSE 0 END) AS hits_count,
                    SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS audited_count,
                    SUM(CASE WHEN status = 'UNVISITED' THEN 1 ELSE 0 END) AS unvisited_count
                FROM surface_nodes
                {base_where}
                """,
                base_params,
            ).fetchone()
            status_counts = {
                "all": int(cnt_row["all_count"] or 0),
                "hits": int(cnt_row["hits_count"] or 0),
                "audited": int(cnt_row["audited_count"] or 0),
                "unvisited": int(cnt_row["unvisited_count"] or 0),
            }

            clauses = list(base_clauses)
            params = list(base_params)
            if status:
                clauses.append("status = ?")
                params.append(status)
            elif focus == "hits":
                clauses.append("status IN ('CONFIRMED', 'CANDIDATE')")
            elif focus == "audited":
                clauses.append("status != 'UNVISITED'")
            elif focus == "unvisited":
                clauses.append("status = 'UNVISITED'")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

            total = int(conn.execute(f"SELECT COUNT(*) FROM surface_nodes {where}", params).fetchone()[0])
            rows = conn.execute(
                f"""
                SELECT s.*,
                       (SELECT COUNT(*) FROM findings f WHERE f.node_id = s.node_id) AS finding_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.node_id = s.node_id AND f.falsify_verdict = 'SURVIVED') AS survived_count
                FROM surface_nodes s
                {where}
                ORDER BY
                    CASE s.status
                        WHEN 'CONFIRMED' THEN 0
                        WHEN 'CANDIDATE' THEN 1
                        WHEN 'FALSIFIED' THEN 2
                        WHEN 'AUDITED_CLEAN' THEN 3
                        WHEN 'TRIAGED' THEN 4
                        ELSE 5
                    END,
                    s.priority_score DESC,
                    s.updated_at DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            nodes = []
            for r in rows:
                d = dict(r)
                d["selinux_callers"] = json.loads(d["selinux_callers"] or "[]")
                d["auth_summary"] = json.loads(d["auth_summary"] or "{}")
                d["privilege_delta"] = bool(d["privilege_delta"])
                d["finding_count"] = int(d.get("finding_count") or 0)
                d["survived_count"] = int(d.get("survived_count") or 0)
                nodes.append(d)

            div_rows = conn.execute(
                f"""
                SELECT file_path,
                       COUNT(*) AS total,
                       SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered,
                       MAX(priority_score) AS max_priority
                FROM surface_nodes
                {where}
                GROUP BY file_path
                ORDER BY covered DESC, max_priority DESC, total DESC
                LIMIT 18
                """,
                params,
            ).fetchall()

            return {
                "ws_id": info.ws_id,
                "total": total,
                "status_counts": status_counts,
                "nodes": nodes,
                "file_diversity": [dict(r) for r in div_rows],
            }
        finally:
            conn.close()

    @app.get("/api/nodes/{node_id:path}")
    def api_node_detail(node_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            row = conn.execute("SELECT * FROM surface_nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Surface node '{node_id}' not found.")
            node = dict(row)
            node["selinux_callers"] = json.loads(node["selinux_callers"] or "[]")
            node["auth_summary"] = json.loads(node["auth_summary"] or "{}")
            node["privilege_delta"] = bool(node["privilege_delta"])

            ev_rows = conn.execute(
                "SELECT * FROM evidence_ledger WHERE node_id = ? ORDER BY created_at ASC",
                (node_id,),
            ).fetchall()
            evidence = []
            sessions: list[str] = []
            for er in ev_rows:
                ed = dict(er)
                ed["structured_fact"] = json.loads(ed["structured_fact"] or "{}")
                evidence.append(ed)
                sid = str(ed.get("worker_session") or "")
                if sid and sid not in sessions:
                    sessions.append(sid)

            f_rows = conn.execute(
                "SELECT * FROM findings WHERE node_id = ? ORDER BY confidence DESC",
                (node_id,),
            ).fetchall()
            findings = []
            for fr in f_rows:
                fd = dict(fr)
                fd["capability_edge"] = json.loads(fd["capability_edge"] or "{}")
                fd["onsite_score"] = _onsite_precision_score(fd)
                findings.append(fd)

            mid_line = max(1, (int(node["start_line"]) + int(node["end_line"])) // 2)
            snippet = runtime.read_source_snippet(
                info, node["repo"], node["file_path"], int(node["start_line"]), radius=18
            ) or runtime.read_source_snippet(info, node["repo"], node["file_path"], mid_line, radius=18)

            return {
                "ws_id": info.ws_id,
                "node": node,
                "evidence": evidence,
                "findings": findings,
                "sessions": sessions,
                "source_snippet": snippet,
            }
        finally:
            conn.close()

    @app.get("/api/findings")
    def api_findings(
        ws: str | None = Query(default=None),
        repo: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        sort: str = Query(default="onsite", pattern="^(onsite|confidence|severity|recent)$"),
        q: str | None = Query(default=None),
    ) -> dict[str, Any]:
        def _query_ws_findings(info: WorkspaceInfo) -> list[dict[str, Any]]:
            conn = runtime._connect_ro(info.db_path)
            try:
                clauses: list[str] = []
                params: list[Any] = []
                if repo:
                    clauses.append("f.repo = ?")
                    params.append(repo)
                if verdict and verdict != "ALL":
                    clauses.append("f.falsify_verdict = ?")
                    params.append(verdict)
                if q:
                    clauses.append("(f.title LIKE ? OR f.file_path LIKE ? OR f.cwe_id LIKE ? OR f.root_cause LIKE ?)")
                    like = f"%{q}%"
                    params.extend([like, like, like, like])
                where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

                rows = conn.execute(
                    f"""
                    SELECT f.*,
                           sn.archetype AS node_archetype,
                           sn.priority_score AS node_priority,
                           sn.symbol AS node_symbol,
                           (SELECT COUNT(*) FROM evidence_ledger el WHERE el.node_id = f.node_id) AS evidence_count
                    FROM findings f
                    LEFT JOIN surface_nodes sn ON sn.node_id = f.node_id
                    {where}
                    """,
                    params,
                ).fetchall()

                zh_cache = load_zh_cache(info.db_path.parent)
                out: list[dict[str, Any]] = []
                for r in rows:
                    d = dict(r)
                    d["ws_id"] = info.ws_id
                    d["capability_edge"] = json.loads(d["capability_edge"] or "{}")
                    d["score_breakdown"] = _score_breakdown(d)
                    d["onsite_score"] = d["score_breakdown"]["total"]
                    overlay_zh_cache(d, zh_cache)
                    out.append(d)
                return out
            finally:
                conn.close()

        if ws == "__ALL__":
            items = []
            for w in runtime.discover_workspaces():
                try:
                    items.extend(_query_ws_findings(w))
                except Exception:
                    continue
            ws_label = "__ALL__"
        else:
            info = runtime.get_workspace(ws)
            items = _query_ws_findings(info)
            ws_label = info.ws_id

        # Compute soft file-repeat decay on SURVIVED items matching v0.9.1 competition_mode
        survived_sorted = sorted(
            [x for x in items if x["falsify_verdict"] == "SURVIVED"],
            key=lambda x: (
                float(x["onsite_score"]),
                float(x.get("confidence") or 0.0),
                SEV_TIE_RANK.get(str(x.get("severity_est") or "").upper(), 0),
            ),
            reverse=True,
        )
        file_seen: dict[str, int] = {}
        decayed: list[dict[str, Any]] = []
        for x in survived_sorted:
            fp = str(x["file_path"])
            rep = file_seen.get(fp, 0)
            file_seen[fp] = rep + 1
            x["onsite_decayed_score"] = round(float(x["onsite_score"]) - 0.03 * rep, 4)
            decayed.append(x)
        decayed.sort(
            key=lambda x: (
                float(x["onsite_decayed_score"]),
                float(x.get("confidence") or 0.0),
                SEV_TIE_RANK.get(str(x.get("severity_est") or "").upper(), 0),
            ),
            reverse=True,
        )
        rank_map = {(x["ws_id"], x["finding_id"]): idx + 1 for idx, x in enumerate(decayed)}
        for x in items:
            x["onsite_rank"] = rank_map.get((x["ws_id"], x["finding_id"]))
            if "onsite_decayed_score" not in x:
                x["onsite_decayed_score"] = x["onsite_score"]

        if sort == "onsite":
            items.sort(
                key=lambda x: (
                    0 if x["falsify_verdict"] == "SURVIVED" else (1 if x["falsify_verdict"] == "PENDING" else 2),
                    -float(x["onsite_decayed_score"]),
                    -float(x.get("confidence") or 0.0),
                )
            )
        elif sort == "confidence":
            items.sort(key=lambda x: float(x.get("confidence") or 0.0), reverse=True)
        elif sort == "severity":
            items.sort(
                key=lambda x: (
                    SEV_TIE_RANK.get(str(x.get("severity_est") or "").upper(), 0),
                    float(x.get("confidence") or 0.0),
                ),
                reverse=True,
            )
        else:
            items.sort(key=lambda x: float(x.get("updated_at") or 0.0), reverse=True)

        if ws == "__ALL__":
            items = items[:250]

        return {"ws_id": ws_label, "total": len(items), "findings": items}

    @app.get("/api/findings/{finding_id}")
    def api_finding_detail(finding_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
            f = dict(row)
            f["capability_edge"] = json.loads(f["capability_edge"] or "{}")
            f["score_breakdown"] = _score_breakdown(f)
            overlay_zh_cache(f, load_zh_cache(info.db_path.parent))

            node_row = conn.execute(
                "SELECT * FROM surface_nodes WHERE node_id = ?", (f["node_id"],)
            ).fetchone()
            node = None
            if node_row:
                node = dict(node_row)
                node["selinux_callers"] = json.loads(node["selinux_callers"] or "[]")
                node["auth_summary"] = json.loads(node["auth_summary"] or "{}")
                node["privilege_delta"] = bool(node["privilege_delta"])

            ev_rows = conn.execute(
                "SELECT * FROM evidence_ledger WHERE node_id = ? ORDER BY created_at ASC",
                (f["node_id"],),
            ).fetchall()
            evidence = []
            sessions: list[str] = []
            for er in ev_rows:
                ed = dict(er)
                ed["structured_fact"] = json.loads(ed["structured_fact"] or "{}")
                evidence.append(ed)
                sid = str(ed.get("worker_session") or "")
                if sid and sid not in sessions:
                    sessions.append(sid)

            snippet = runtime.read_source_snippet(
                info, f["repo"], f["file_path"], int(f["trigger_line"]), radius=22
            )
            return {
                "ws_id": info.ws_id,
                "finding": f,
                "node": node,
                "evidence": evidence,
                "sessions": sessions,
                "source_snippet": snippet,
            }
        finally:
            conn.close()

    @app.get("/api/traces")
    def api_traces(
        ws: str | None = Query(default=None),
        pattern: str | None = Query(default=None),
        repo: str | None = Query(default=None),
        q: str | None = Query(default=None),
    ) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        if not info.logs_dir or not info.logs_dir.is_dir():
            return {"ws_id": info.ws_id, "traces": []}

        traces: list[dict[str, Any]] = []
        for p in info.logs_dir.glob("*.jsonl"):
            s = runtime.summarize_trace_file(p)
            if pattern and pattern != "ALL" and s["pattern"] != pattern:
                continue
            if repo and s["repo"] != repo:
                continue
            if q:
                ql = q.lower()
                hay = f"{s['session_id']} {s['repo']} {s['pattern']} {' '.join(s['files_touched'])}".lower()
                if ql not in hay:
                    continue
            traces.append(s)
        traces.sort(key=lambda x: float(x.get("started_at") or 0.0), reverse=True)
        return {"ws_id": info.ws_id, "total": len(traces), "traces": traces}

    @app.get("/api/traces/{session_id}")
    def api_trace_detail(session_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        if not SAFE_SESSION_RE.match(session_id):
            raise HTTPException(status_code=400, detail="Invalid session_id.")
        info = runtime.get_workspace(ws)
        if not info.logs_dir or not info.logs_dir.is_dir():
            raise HTTPException(status_code=404, detail="No logs directory in workspace.")
        target = (info.logs_dir / f"{session_id}.jsonl").resolve()
        try:
            target.relative_to(info.logs_dir.resolve())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid session path.")
        if not target.is_file():
            raise HTTPException(status_code=404, detail=f"Trace '{session_id}' not found.")

        summary = runtime.summarize_trace_file(target)
        events: list[dict[str, Any]] = []
        for idx, raw in enumerate(target.read_text(encoding="utf-8", errors="replace").splitlines()):
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
                ev["_idx"] = idx
                events.append(ev)
            except Exception:
                continue
        return {"ws_id": info.ws_id, "summary": summary, "events": events}

    @app.get("/api/telemetry/timeline")
    def api_telemetry_timeline(ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            rows = conn.execute(
                """
                SELECT call_id, worker_session, pattern, repo, model_tier, model_name,
                       input_tokens, cached_tokens, output_tokens, cost_usd, latency_ms, created_at
                FROM llm_telemetry
                ORDER BY call_id ASC
                """
            ).fetchall()
            cum_cost = 0.0
            cum_tokens = 0
            points: list[dict[str, Any]] = []
            t0 = float(rows[0]["created_at"]) if rows else 0.0
            for r in rows:
                d = dict(r)
                cum_cost += float(d["cost_usd"] or 0.0)
                in_t = int(d["input_tokens"] or 0)
                ca_t = int(d["cached_tokens"] or 0)
                out_t = int(d["output_tokens"] or 0)
                cum_tokens += in_t + out_t
                points.append(
                    {
                        **d,
                        "elapsed_s": round(max(0.0, float(d["created_at"]) - t0), 1),
                        "cache_ratio": round(ca_t / max(1, in_t), 4),
                        "cum_cost_usd": round(cum_cost, 6),
                        "cum_tokens": cum_tokens,
                    }
                )
            return {"ws_id": info.ws_id, "total_calls": len(points), "points": points}
        finally:
            conn.close()

    @app.get("/api/compare")
    def api_compare(ws_a: str = Query(...), ws_b: str = Query(...)) -> dict[str, Any]:
        info_a = runtime.get_workspace(ws_a)
        info_b = runtime.get_workspace(ws_b)

        def _snapshot(info: WorkspaceInfo) -> dict[str, Any]:
            counts = runtime._quick_ws_counts(info.db_path)
            conn = runtime._connect_ro(info.db_path)
            try:
                t = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS calls,
                        COALESCE(SUM(input_tokens), 0) AS input_tokens,
                        COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                        COALESCE(SUM(output_tokens), 0) AS output_tokens,
                        COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                        COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
                    FROM llm_telemetry
                    """
                ).fetchone()
                models = [
                    r[0]
                    for r in conn.execute(
                        "SELECT DISTINCT model_name FROM llm_telemetry WHERE model_name != ''"
                    ).fetchall()
                ]
            finally:
                conn.close()
            in_tok = int(t["input_tokens"] or 0)
            ca_tok = int(t["cached_tokens"] or 0)
            verdict_n = counts["survived"] + counts["killed_fp"]
            return {
                "ws_id": info.ws_id,
                "models": models,
                "repos": counts["repos"],
                "nodes": counts["nodes"],
                "covered": counts["covered"],
                "coverage_pct": round(100.0 * counts["covered"] / max(1, counts["nodes"]), 1),
                "findings": counts["findings"],
                "survived": counts["survived"],
                "killed_fp": counts["killed_fp"],
                "kill_rate_pct": round(100.0 * counts["killed_fp"] / max(1, verdict_n), 1),
                "calls": int(t["calls"] or 0),
                "input_tokens": in_tok,
                "cached_tokens": ca_tok,
                "cache_hit_pct": round(100.0 * ca_tok / max(1, in_tok), 1),
                "output_tokens": int(t["output_tokens"] or 0),
                "cost_usd": round(float(t["cost_usd"] or 0.0), 4),
                "avg_latency_ms": round(float(t["avg_latency_ms"] or 0.0), 1),
                "wall_time_s": counts["wall_time_s"],
            }

        snap_a = _snapshot(info_a)
        snap_b = _snapshot(info_b)

        def _delta(key: str) -> dict[str, Any]:
            va = float(snap_a[key])
            vb = float(snap_b[key])
            diff = round(vb - va, 4)
            pct = round(100.0 * (vb - va) / va, 1) if va != 0 else None
            return {"a": snap_a[key], "b": snap_b[key], "diff": diff, "pct": pct}

        metrics = [
            "wall_time_s",
            "calls",
            "cost_usd",
            "avg_latency_ms",
            "input_tokens",
            "output_tokens",
            "cache_hit_pct",
            "covered",
            "survived",
            "killed_fp",
            "kill_rate_pct",
        ]
        return {
            "a": snap_a,
            "b": snap_b,
            "deltas": {m: _delta(m) for m in metrics},
        }

    # ------------------------------------------------------------------
    # Live Execution Runner (SSE Streaming)
    # ------------------------------------------------------------------
    @app.get("/api/jobs")
    def api_jobs() -> dict[str, Any]:
        jobs = sorted(runtime.jobs.values(), key=lambda j: j.created_at, reverse=True)
        return {
            "jobs": [
                {
                    "job_id": j.job_id,
                    "action": j.action,
                    "status": j.status,
                    "created_at": j.created_at,
                    "finished_at": j.finished_at,
                    "exit_code": j.exit_code,
                    "line_count": len(j.lines),
                    "tail": j.lines[-20:],
                }
                for j in jobs[:25]
            ]
        }

    @app.post("/api/jobs/run")
    async def api_job_run(req: JobRunRequest) -> dict[str, Any]:
        job = await runtime.start_job(req)
        return {
            "job_id": job.job_id,
            "action": job.action,
            "status": job.status,
            "created_at": job.created_at,
        }

    @app.post("/api/jobs/{job_id}/stop")
    async def api_job_stop(job_id: str) -> dict[str, Any]:
        job = runtime.jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")
        if job.process and job.process.returncode is None:
            job.status = "stopped"
            try:
                job.process.terminate()
            except ProcessLookupError:
                pass
        return {"job_id": job_id, "status": job.status}

    @app.get("/api/jobs/{job_id}/stream")
    async def api_job_stream(job_id: str) -> StreamingResponse:
        job = runtime.jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")

        async def _events() -> AsyncIterator[str]:
            # Replay existing buffered lines first
            for line in list(job.lines):
                yield f"data: {json.dumps({'type': 'log', 'line': line}, ensure_ascii=False)}\n\n"
            if job.status != "running":
                yield f"data: {json.dumps({'type': 'status', 'status': job.status, 'exit_code': job.exit_code})}\n\n"
                return
            q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
            job.subscribers.append(q)
            try:
                while True:
                    ev = await q.get()
                    if ev is None:
                        break
                    yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
            finally:
                if q in job.subscribers:
                    job.subscribers.remove(q)

        return StreamingResponse(_events(), media_type="text/event-stream")

    # ------------------------------------------------------------------
    # Settings, Environment Secrets (.env), Platform Status & Report Export
    # ------------------------------------------------------------------
    def _serialize_settings() -> dict[str, Any]:
        cfg = runtime.cfg or load_config(runtime.config_path)
        def _tier_dict(tc: Any) -> dict[str, Any]:
            configured_envs = [k for k in tc.api_key_envs if bool(os.environ.get(k, "").strip())]
            return {
                "provider": tc.provider,
                "model": tc.model,
                "base_url": tc.base_url,
                "api_key_envs": list(tc.api_key_envs),
                "api_key_configured": len(configured_envs) > 0,
                "configured_env_names": configured_envs,
                "input_cost_per_1m": tc.input_cost_per_1m,
                "cached_input_cost_per_1m": tc.cached_input_cost_per_1m,
                "output_cost_per_1m": tc.output_cost_per_1m,
                "max_tokens": tc.max_tokens,
                "temperature": tc.temperature,
                "timeout_s": tc.timeout_s,
                "thinking": tc.thinking,
            }

        cookie_path = Path(str(cfg.platform.cookie_jar)).expanduser()
        return {
            "config_file": str(runtime.config_path.name) if runtime.config_path else "config.yaml",
            "workspace_root": str(cfg.workspace_root),
            "ohos_source_root": str(cfg.ohos_source_root),
            "ohos_source_exists": cfg.ohos_source_root.exists(),
            "sepolicy_root": str(cfg.sepolicy_root),
            "sepolicy_exists": cfg.sepolicy_root.exists(),
            "release_tag": cfg.release_tag,
            "upstream_ref": cfg.upstream_ref,
            "models": {
                "tier1": _tier_dict(cfg.tier1),
                "tier2": _tier_dict(cfg.tier2),
                "tier3": _tier_dict(cfg.tier3),
            },
            "budget": {
                "max_total_usd": cfg.budget.max_total_usd,
                "max_concurrency": cfg.budget.max_concurrency,
                "max_worker_turns": cfg.budget.max_worker_turns,
                "max_context_chars": cfg.budget.max_context_chars,
                "escalate_confidence_min": cfg.budget.escalate_confidence_min,
                "escalate_confidence_max": cfg.budget.escalate_confidence_max,
            },
            "platform": {
                "base_url": cfg.platform.base_url,
                "cookie_jar": str(cfg.platform.cookie_jar),
                "cookie_jar_exists": cookie_path.is_file(),
                "game_id": cfg.platform.game_id,
                "max_attempts_per_vuln": cfg.platform.max_attempts_per_vuln,
                "safe_attempt_cap": cfg.platform.safe_attempt_cap,
                "auto_submit": cfg.platform.auto_submit,
            },
            "sanitizer": {
                "forbidden_terms": list(cfg.sanitizer.forbidden_terms),
                "strip_absolute_paths": cfg.sanitizer.strip_absolute_paths,
                "strip_emails_and_phones": cfg.sanitizer.strip_emails_and_phones,
            },
            "repos": [
                {"name": r.name, "rel_path": r.rel_path, "archetype": r.archetype}
                for r in cfg.repos
            ],
        }

    @app.get("/api/settings")
    def api_get_settings() -> dict[str, Any]:
        return _serialize_settings()

    @app.put("/api/settings")
    def api_put_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
        target_cfg = runtime.config_path
        if not target_cfg or target_cfg.name == "config.example.yaml":
            target_cfg = runtime.project_root / "config.yaml"

        # Load existing YAML so any extra custom fields (e.g. repo subdir / git_repo_path) are preserved
        existing: dict[str, Any] = {}
        if target_cfg.is_file():
            try:
                existing = yaml.safe_load(target_cfg.read_text(encoding="utf-8")) or {}
            except Exception:
                existing = {}

        existing["workspace_root"] = req.workspace_root
        existing["ohos_source_root"] = req.ohos_source_root
        existing["sepolicy_root"] = req.sepolicy_root
        existing["release_tag"] = req.release_tag
        existing["upstream_ref"] = req.upstream_ref
        existing["models"] = {
            k: v.model_dump() for k, v in req.models.items() if k in {"tier1", "tier2", "tier3"}
        }
        existing["budget"] = {
            "max_total_usd": float(req.budget.get("max_total_usd", 20.0)),
            "max_concurrency": int(req.budget.get("max_concurrency", 2)),
            "max_worker_turns": int(req.budget.get("max_worker_turns", 10)),
            "max_context_chars": int(req.budget.get("max_context_chars", 120000)),
            "escalate_confidence_min": float(req.budget.get("escalate_confidence_min", 0.45)),
            "escalate_confidence_max": float(req.budget.get("escalate_confidence_max", 0.85)),
        }
        existing["platform"] = {
            "base_url": str(req.platform.get("base_url", "")),
            "cookie_jar": str(req.platform.get("cookie_jar", "~/.cache/harmony_ctf_platform/agent.cookies")),
            "game_id": req.platform.get("game_id"),
            "max_attempts_per_vuln": int(req.platform.get("max_attempts_per_vuln", 10)),
            "safe_attempt_cap": int(req.platform.get("safe_attempt_cap", 8)),
            "auto_submit": bool(req.platform.get("auto_submit", False)),
        }
        existing["sanitizer"] = {
            "forbidden_terms": [str(x).strip() for x in (req.sanitizer.get("forbidden_terms") or []) if str(x).strip()],
            "strip_absolute_paths": bool(req.sanitizer.get("strip_absolute_paths", True)),
            "strip_emails_and_phones": bool(req.sanitizer.get("strip_emails_and_phones", True)),
        }
        if req.repos:
            existing_repos_by_name = {
                str(r.get("name")): dict(r)
                for r in (existing.get("repos") or [])
                if isinstance(r, dict) and r.get("name")
            }
            merged_repos: list[dict[str, Any]] = []
            for rp in req.repos:
                base_entry = existing_repos_by_name.get(rp.name, {})
                base_entry.update({"name": rp.name, "rel_path": rp.rel_path, "archetype": rp.archetype})
                merged_repos.append(base_entry)
            existing["repos"] = merged_repos

        tmp_cfg = target_cfg.with_suffix(".yaml.tmp")
        tmp_cfg.write_text(
            yaml.safe_dump(existing, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )
        tmp_cfg.replace(target_cfg)

        # Persist any updated API keys strictly into local gitignored `.env`
        if req.env_updates:
            env_path = target_cfg.parent / ".env"
            lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
            updated_keys: set[str] = set()
            clean_updates: dict[str, str] = {}
            for k, v in req.env_updates.items():
                key = k.strip()
                val = v.strip()
                if not val or not SAFE_ENV_KEY_RE.match(key):
                    continue
                if "\n" in val or "\r" in val:
                    continue
                clean_updates[key] = val
                os.environ[key] = val

            new_lines: list[str] = []
            for ln in lines:
                stripped = ln.strip()
                if stripped and not stripped.startswith("#") and "=" in stripped:
                    ek = stripped.split("=", 1)[0].strip()
                    if ek in clean_updates:
                        new_lines.append(f'{ek}="{clean_updates[ek]}"')
                        updated_keys.add(ek)
                        continue
                new_lines.append(ln)
            for k, v in clean_updates.items():
                if k not in updated_keys:
                    new_lines.append(f'{k}="{v}"')
            env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            try:
                env_path.chmod(0o600)
            except OSError:
                pass

        runtime.config_path = target_cfg
        runtime.cfg = runtime._try_load_config(target_cfg)
        return {"saved": True, "settings": _serialize_settings()}

    @app.get("/api/platform/status")
    async def api_platform_status() -> dict[str, Any]:
        cfg = runtime.cfg
        if not cfg:
            return {"logged_in": False, "error": "No configuration loaded."}
        cookie_path = Path(str(cfg.platform.cookie_jar)).expanduser()
        if not cookie_path.is_file():
            return {"logged_in": False, "base_url": cfg.platform.base_url, "error": "Cookie file not found."}
        db = StateDB(cfg.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            profile = await client.whoami()
            return {
                "logged_in": True,
                "base_url": cfg.platform.base_url,
                "profile": {
                    "userName": profile.get("userName") or profile.get("username") or profile.get("name"),
                    "id": profile.get("id") or profile.get("userId"),
                },
            }
        except Exception as exc:
            return {"logged_in": False, "base_url": cfg.platform.base_url, "error": str(exc)[:180]}
        finally:
            await client.aclose()
            db.close()

    @app.get("/api/findings/{finding_id}/markdown")
    def api_finding_markdown(
        finding_id: str,
        ws: str | None = Query(default=None),
        lang: str = Query(default="zh", pattern="^(zh|en)$"),
    ) -> PlainTextResponse:
        info = runtime.get_workspace(ws)
        conn = runtime._connect_ro(info.db_path)
        try:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Finding not found.")
            f = dict(row)
            f["capability_edge"] = json.loads(f["capability_edge"] or "{}")
        finally:
            conn.close()

        if lang == "zh":
            f = resolve_localized_finding(f, info.db_path.parent)
            cap = f.get("capability_edge") if isinstance(f.get("capability_edge"), dict) else {}
            cap_lines = []
            if cap.get("requires"):
                cap_lines.append(f"- **触发条件**：{cap['requires']}")
            if cap.get("grants"):
                cap_lines.append(f"- **危害后果**：{cap['grants']}")
            md = "\n".join(
                [
                    f"# {f['title']}",
                    "",
                    f"- **漏洞编号**：`{f['finding_id']}`",
                    f"- **目标代码仓**：`{f['repo']}`",
                    f"- **漏洞触发位置 (L1)**：`{f['file_path']}:{f['trigger_line']}`",
                    f"- **引入 Commit (L2)**：`{f.get('intro_commit') or '尚未溯源'}`",
                    f"- **漏洞类型 (L3)**：`{f.get('cwe_id') or '未分类'}`",
                    f"- **危害等级 / 置信度**：`{f['severity_est']}` / `{float(f['confidence']):.2f}`",
                    f"- **独立反证结论**：`{f['falsify_verdict']}`",
                    f"- **上游状态**：`{f['upstream_status']}`",
                    "",
                    "## 漏洞根因分析",
                    "",
                    str(f["root_cause"] or "暂无根因描述"),
                    "",
                    "## 冷启动独立反证说明",
                    "",
                    str(f.get("falsify_reason") or "尚未执行反证核验"),
                    "",
                    *(["## 触发前提与安全影响", "", *cap_lines, ""] if cap_lines else []),
                    "## 修复建议",
                    "",
                    str(f.get("remediation") or "暂无修复建议"),
                    "",
                ]
            )
        else:
            md = "\n".join(
                [
                    f"# {f['title']}",
                    "",
                    f"- **Finding ID**: `{f['finding_id']}`",
                    f"- **Repository**: `{f['repo']}`",
                    f"- **Location (L1)**: `{f['file_path']}:{f['trigger_line']}`",
                    f"- **Intro Commit (L2)**: `{f.get('intro_commit') or 'N/A'}`",
                    f"- **CWE (L3)**: `{f.get('cwe_id') or 'N/A'}`",
                    f"- **Severity / Confidence**: `{f['severity_est']}` / `{float(f['confidence']):.2f}`",
                    f"- **Falsifier Verdict**: `{f['falsify_verdict']}`",
                    f"- **Upstream Status**: `{f['upstream_status']}`",
                    "",
                    "## Root Cause",
                    "",
                    str(f["root_cause"] or ""),
                    "",
                    "## Root Predicate",
                    "",
                    str(f.get("root_predicate") or "N/A"),
                    "",
                    "## Cold-Start Falsifier Review",
                    "",
                    str(f.get("falsify_reason") or "Pending"),
                    "",
                    "## Remediation",
                    "",
                    str(f.get("remediation") or "N/A"),
                    "",
                ]
            )
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{finding_id}.md"'},
        )

    register_combat_routes(app, runtime)

    # Serve built React SPA if present
    if (FRONTEND_DIST / "index.html").is_file():
        assets_dir = FRONTEND_DIST / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def spa_fallback(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found.")
            candidate = (FRONTEND_DIST / full_path).resolve()
            try:
                candidate.relative_to(FRONTEND_DIST.resolve())
                if candidate.is_file():
                    return FileResponse(candidate)
            except ValueError:
                pass
            return FileResponse(FRONTEND_DIST / "index.html")

    return app


def run_server(
    *,
    config_path: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    import uvicorn

    app = create_app(config_path=config_path)
    uvicorn.run(app, host=host, port=port, log_level="info")
