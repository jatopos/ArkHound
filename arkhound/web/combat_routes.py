"""Combat Operations Console API routes for ArkHound.

Mounted onto the FastAPI app by `arkhound/web/server.py`. Provides:
- Unified Task Lifecycle (create isolated task workspace, run, SSE stream, stop)
- Live Global Activity Stream
- Contest Arena (live OpenHarmony CTF platform integration + local repo matching)
- Human-in-the-Loop Submission Approval Gate (with official cooldown/lock/ban guards)
- Repository Asset Inventory (git baseline status, OH-TrustSLAM & PR-Delta triggers)
- Actionable Findings Disposal (Re-Falsify, Advisory Dedup, PII-Sanitized ZIP Export)
- Settings Diagnostics (Live Model Connectivity Test, Secure Cookie Update)
"""

from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterator
from urllib.parse import urlparse

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from arkhound.adapters.platform_client import (
    CompetitionPlatformClient,
    SubmissionGuardError,
    _parse_timestamp_is_future,
)
from arkhound.adapters.report_packager import ComplianceViolationError, ReportPackager
from arkhound.config import load_config
from arkhound.controller.competition_mode import _infer_repo_target, rank_onsite_candidates
from arkhound.controller.observer import Observer, extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.patterns import build_falsifier_task
from arkhound.harness.runner import WorkerRunner
from arkhound.infra.git_archaeology.advisory_mirror import AdvisoryMirror
from arkhound.infra.git_archaeology.git_hydrator import (
    hydrate_repo_git,
    resolve_existing_git_repo,
)
from arkhound.infra.l2_l3_explorer import (
    explore_l2_round,
    explore_l3_round,
    load_exploration_state,
    record_level_submission_outcome,
    record_track_levels,
)
from arkhound.web.finding_i18n import (
    load_zh_cache,
    resolve_localized_finding,
    translate_findings_to_zh,
)
from arkhound.web.global_chat import GlobalChatStore, run_global_chat_turn_stream
from arkhound.web.main_session import (
    build_coordinator_brief,
    clear_session_messages,
    read_session_messages,
    run_main_session_turn,
    run_main_session_turn_stream,
)
from arkhound.web.ops_store import ConsoleOpsStore

if TYPE_CHECKING:
    from arkhound.web.server import ObservatoryRuntime


class TaskCreateRequest(BaseModel):
    kind: str = Field(..., pattern="^(audit|map|pr_delta|compete|compete_all|bisect)$")
    title: str = Field(default="", max_length=160)
    repo: str = Field(default="", max_length=120)
    subdir: str | None = Field(default=None, max_length=200)
    archetype: str | None = Field(default=None)
    mode: str = Field(default="onsite", pattern="^(onsite|0day)$")
    max_nodes: int = Field(default=30, ge=1, le=500)
    concurrency: int = Field(default=2, ge=1, le=8)
    min_priority: float = Field(default=25.0, ge=0.0, le=200.0)
    # Optional existing workspace to reuse instead of creating a fresh task dir
    ws_id: str | None = None
    # PR-Delta fields
    base_ref: str | None = None
    head_ref: str | None = None
    # Contest fields
    game_id: int | None = None
    challenge_id: int | None = None
    live: bool = False
    allow_cooldown: bool = False
    max_challenges: int | None = None
    # Bisect fields
    file_path: str | None = None
    line: int | None = None
    predicate: str | None = None


class ApprovalCreateRequest(BaseModel):
    ws_id: str
    finding_id: str
    game_id: int
    challenge_id: int
    level: int = Field(..., ge=1, le=3)
    answer: str = Field(..., min_length=1, max_length=300)
    track_id: str | None = None


class ApprovalDecisionRequest(BaseModel):
    dry_run: bool = False


class ModelTestRequest(BaseModel):
    tier: int = Field(default=2, ge=1, le=3)


class CookieUpdateRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=4096)
    cookie_name: str = Field(default="HarmonyCTF_Token", min_length=2, max_length=64)


class MainSessionMessageRequest(BaseModel):
    ws_id: str = Field(..., min_length=1, max_length=200)
    task_id: str | None = None
    message: str = Field(..., min_length=1, max_length=8000)
    tier: int = Field(default=2, ge=1, le=3)


class DirectSubmitCandidateRequest(BaseModel):
    ws_id: str = Field(..., min_length=1, max_length=200)
    finding_id: str = Field(..., min_length=1, max_length=100)
    game_id: int
    challenge_id: int
    level: int = Field(..., ge=1, le=3)
    answer: str | None = Field(default=None, max_length=300)
    track_id: str | None = None


class ExploreLevelRequest(BaseModel):
    ws_id: str = Field(..., min_length=1, max_length=200)
    finding_id: str = Field(..., min_length=1, max_length=100)
    level: int = Field(..., ge=2, le=3)
    count: int = Field(default=5, ge=1, le=15)


class ContinueTaskRequest(BaseModel):
    target_new_findings: int = Field(default=10, ge=1, le=50)
    max_nodes: int = Field(default=35, ge=5, le=150)
    reexplore_covered: bool = True
    live: bool | None = None


class ArchiveTaskRequest(BaseModel):
    archived: bool = True


class PromptTaskRequest(BaseModel):
    prompt: str = Field(..., min_length=2, max_length=4000)


class SourceRootConfigRequest(BaseModel):
    ohos_source_root: str = Field(..., min_length=1, max_length=1000)
    sepolicy_root: str | None = Field(default=None, max_length=1000)
    label: str | None = Field(default=None, max_length=120)
    release_tag: str | None = Field(default=None, max_length=120)


class RepoManageRequest(BaseModel):
    action: str = Field(default="add", pattern="^(add|remove)$")
    name: str = Field(..., min_length=1, max_length=160)
    rel_path: str | None = Field(default=None, max_length=500)
    archetype: str = Field(default="SA_IPC", max_length=40)
    subdir: str | None = Field(default=None, max_length=300)
    baseline_ref: str | None = Field(default=None, max_length=120)


class HydrateRepoGitRequest(BaseModel):
    repo: str = Field(..., min_length=1, max_length=160)
    remote_url: str | None = Field(default=None, max_length=500)
    force: bool = False


class DiscoverModelsRequest(BaseModel):
    provider: str = Field(default="anthropic")
    base_url: str = Field(..., min_length=4, max_length=500)
    api_key: str | None = Field(default=None, max_length=512)
    api_key_env: str | None = Field(default=None, max_length=128)


class TranslateFindingsRequest(BaseModel):
    ws_id: str = Field(..., min_length=1, max_length=200)
    finding_ids: list[str] | None = None
    force: bool = False
    max_items: int = Field(default=20, ge=1, le=50)


class GlobalChatCreateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=120)


class GlobalChatUpdateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=120)
    pinned: bool | None = None


class GlobalChatMessageRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=8000)
    tier: int = Field(default=2, ge=1, le=3)
    model: str | None = Field(default=None, max_length=160)


class LiveTaskProcess:
    def __init__(self, task_id: str, proc: asyncio.subprocess.Process) -> None:
        self.task_id = task_id
        self.process = proc
        self.lines: list[str] = []
        self.subscribers: list[asyncio.Queue[dict[str, Any] | None]] = []


def _git_short_head(repo_dir: Path) -> str | None:
    if not (repo_dir / ".git").exists():
        return None
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            timeout=3,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def register_combat_routes(app: FastAPI, runtime: ObservatoryRuntime) -> None:
    ops = ConsoleOpsStore(runtime.runs_dir / ".arkhound_console.db")
    live_procs: dict[str, LiveTaskProcess] = {}
    contest_overview_cache: dict[int, tuple[float, dict[str, Any]]] = {}
    challenge_tracks_cache: dict[int, tuple[float, dict[int, dict[str, Any]]]] = {}
    app.state.ops_store = ops

    def _active_cfg():
        return runtime.cfg or load_config(runtime.config_path)

    def _prepare_task_config(task_ws_dir: Path, repo_name: str | None, subdir: str | None, archetype: str | None) -> Path:
        base_cfg_path = runtime.config_path
        raw: dict[str, Any] = {}
        if base_cfg_path and base_cfg_path.is_file():
            raw = yaml.safe_load(base_cfg_path.read_text(encoding="utf-8")) or {}
        raw["workspace_root"] = str(task_ws_dir)
        if repo_name and subdir:
            repos = list(raw.get("repos") or [])
            matched = False
            for r in repos:
                if isinstance(r, dict) and r.get("name") == repo_name:
                    r["subdir"] = subdir
                    if archetype:
                        r["archetype"] = archetype
                    matched = True
            if not matched:
                repos.append(
                    {
                        "name": repo_name,
                        "rel_path": repo_name,
                        "subdir": subdir,
                        "archetype": archetype or "SA_IPC",
                    }
                )
            raw["repos"] = repos
        task_ws_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = task_ws_dir / "task_config.yaml"
        cfg_file.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
        return cfg_file

    def _build_cli_command(req: TaskCreateRequest, cfg_file: Path) -> list[str]:
        cmd = [sys.executable, "-m", "arkhound.cli", "-c", str(cfg_file)]
        if req.kind == "map":
            cmd += ["map"]
            if req.repo:
                cmd += ["--repo", req.repo]
            if req.archetype:
                cmd += ["--archetype", req.archetype]
        elif req.kind == "pr_delta":
            if not req.repo:
                raise HTTPException(status_code=400, detail="pr_delta requires repo.")
            cmd += [
                "pr-delta",
                "--repo",
                req.repo,
                "--base",
                req.base_ref or "HEAD~5",
                "--head",
                req.head_ref or "HEAD",
            ]
        elif req.kind == "audit":
            if not req.repo:
                raise HTTPException(status_code=400, detail="audit requires repo.")
            cmd += [
                "audit",
                "--repo",
                req.repo,
                "--auto-map",
                "--mode",
                req.mode,
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                str(req.min_priority),
                "--concurrency",
                str(req.concurrency),
            ]
            if req.archetype:
                cmd += ["--archetype", req.archetype]
            if req.base_ref:
                cmd += ["--pr-base", req.base_ref, "--pr-head", req.head_ref or "HEAD"]
        elif req.kind == "compete":
            if req.game_id is None or req.challenge_id is None or not req.repo:
                raise HTTPException(status_code=400, detail="compete requires game_id, challenge_id, and repo.")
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
            if req.subdir:
                cmd += ["--subdir", req.subdir]
            if req.archetype:
                cmd += ["--archetype", req.archetype]
            if req.live:
                cmd += ["--live", "--allow-cooldown"]
            elif req.allow_cooldown:
                cmd.append("--allow-cooldown")
        elif req.kind == "compete_all":
            if req.game_id is None:
                raise HTTPException(status_code=400, detail="compete_all requires game_id.")
            cmd += [
                "compete-all",
                "--game-id",
                str(req.game_id),
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                str(req.min_priority),
                "--concurrency",
                str(req.concurrency),
            ]
            if req.max_challenges:
                cmd += ["--max-challenges", str(req.max_challenges)]
            if req.live:
                cmd += ["--live", "--allow-cooldown"]
            elif req.allow_cooldown:
                cmd.append("--allow-cooldown")
        elif req.kind == "bisect":
            if not req.repo or not req.file_path or not req.line or not req.predicate:
                raise HTTPException(status_code=400, detail="bisect requires repo, file_path, line, and predicate.")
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
        return cmd

    def _enrich_task_metrics(ws_id: str) -> dict[str, Any]:
        for w in runtime.discover_workspaces():
            if w.ws_id == ws_id:
                c = runtime._quick_ws_counts(w.db_path)
                traces = len(list(w.logs_dir.glob("*.jsonl"))) if w.logs_dir and w.logs_dir.is_dir() else 0
                return {**c, "trace_count": traces}
        return {
            "nodes": 0,
            "covered": 0,
            "repos": [],
            "findings": 0,
            "survived": 0,
            "killed_fp": 0,
            "telemetry_calls": 0,
            "total_cost_usd": 0.0,
            "wall_time_s": 0.0,
            "trace_count": 0,
        }

    # ------------------------------------------------------------------
    # 1. Dashboard Summary & Live Activity Stream
    # ------------------------------------------------------------------
    @app.get("/api/dashboard")
    def api_dashboard() -> dict[str, Any]:
        cfg = _active_cfg()
        console_tasks = ops.list_tasks(limit=30)
        ws_list = runtime.discover_workspaces()

        # Reconcile stale "running" records if server restarted
        for ct in console_tasks:
            if ct["status"] == "running" and ct["task_id"] not in live_procs:
                ops.update_task_status(ct["task_id"], status="stopped", finished_at=time.time())
                ct["status"] = "stopped"

        running_tasks = [ct for ct in console_tasks if ct["status"] == "running"]
        approvals = ops.list_approvals(limit=50)
        pending_approvals = [a for a in approvals if a["status"] == "PENDING"]

        # Aggregate live stats across recent top 25 non-empty workspaces
        total_nodes = 0
        total_covered = 0
        total_survived = 0
        total_killed = 0
        total_cost = 0.0
        active_workspaces: list[dict[str, Any]] = []
        for w in ws_list[:25]:
            c = runtime._quick_ws_counts(w.db_path)
            if c["nodes"] == 0 and c["findings"] == 0 and c["telemetry_calls"] == 0:
                continue
            total_nodes += c["nodes"]
            total_covered += c["covered"]
            total_survived += c["survived"]
            total_killed += c["killed_fp"]
            total_cost += c["total_cost_usd"]
            active_workspaces.append(
                {
                    "ws_id": w.ws_id,
                    "updated_at": w.db_path.stat().st_mtime,
                    **c,
                }
            )

        # Build recent activity (real console events + synthesized recent workspace milestones if empty)
        activity = ops.list_activity(limit=30)
        if not activity and active_workspaces:
            activity = [
                {
                    "event_id": idx + 1,
                    "category": "task",
                    "severity": "ok" if w["survived"] > 0 else "info",
                    "title": f"Workspace {w['ws_id']}",
                    "detail": f"{', '.join(w['repos'][:2])} · {w['covered']}/{w['nodes']} nodes · {w['survived']} survived · ${w['total_cost_usd']:.4f}",
                    "ref_id": w["ws_id"],
                    "created_at": w["updated_at"],
                }
                for idx, w in enumerate(active_workspaces[:12])
            ]

        cookie_path = Path(str(cfg.platform.cookie_jar)).expanduser()
        return {
            "stats": {
                "running_tasks": len(running_tasks),
                "total_campaigns": len(active_workspaces) + len(console_tasks),
                "pending_approvals": len(pending_approvals),
                "total_nodes": total_nodes,
                "total_covered": total_covered,
                "total_survived": total_survived,
                "total_killed_fp": total_killed,
                "total_cost_usd": round(total_cost, 4),
            },
            "readiness": {
                "model": cfg.tier2.model,
                "provider": cfg.tier2.provider,
                "thinking": cfg.tier2.thinking,
                "api_key_ready": any(bool(os.environ.get(k, "").strip()) for k in cfg.tier2.api_key_envs),
                "source_root_ready": cfg.ohos_source_root.exists(),
                "sepolicy_ready": cfg.sepolicy_root.exists(),
                "cookie_ready": cookie_path.is_file(),
                "configured_repos": len(cfg.repos),
            },
            "running_tasks": [
                {**ct, "metrics": _enrich_task_metrics(ct["ws_id"])} for ct in running_tasks
            ],
            "recent_workspaces": active_workspaces[:8],
            "pending_approvals": pending_approvals[:8],
            "activity": activity,
        }

    @app.get("/api/activity")
    def api_activity(limit: int = Query(default=40, ge=5, le=200)) -> dict[str, Any]:
        return {"events": ops.list_activity(limit=limit)}

    # ------------------------------------------------------------------
    # 2. Unified Task Center (Console Tasks + Historical Runs)
    # ------------------------------------------------------------------
    @app.get("/api/tasks")
    def api_list_tasks() -> dict[str, Any]:
        console_rows = ops.list_tasks(limit=500)
        seen_ws: set[str] = set()
        items: list[dict[str, Any]] = []

        for ct in console_rows:
            if ct["status"] == "running" and ct["task_id"] not in live_procs:
                ops.update_task_status(ct["task_id"], status="stopped", finished_at=time.time())
                ct["status"] = "stopped"
            ws_id = ct["ws_id"]
            seen_ws.add(ws_id)
            lp = live_procs.get(ct["task_id"])
            items.append(
                {
                    **ct,
                    "origin": "console",
                    "log_lines": len(lp.lines) if lp else 0,
                    "metrics": _enrich_task_metrics(ws_id),
                }
            )

        for w in runtime.discover_workspaces():
            if w.ws_id in seen_ws:
                continue
            c = runtime._quick_ws_counts(w.db_path)
            if c["nodes"] == 0 and c["findings"] == 0 and c["telemetry_calls"] == 0:
                continue
            traces = len(list(w.logs_dir.glob("*.jsonl"))) if w.logs_dir and w.logs_dir.is_dir() else 0
            items.append(
                {
                    "task_id": f"ARCH-{w.ws_id}",
                    "title": w.ws_id,
                    "kind": "audit",
                    "repo": ", ".join(c["repos"][:2]) or w.ws_id,
                    "ws_id": w.ws_id,
                    "config": {},
                    "status": "completed",
                    "archived": True,
                    "exit_code": 0,
                    "created_at": w.db_path.stat().st_mtime,
                    "finished_at": w.db_path.stat().st_mtime,
                    "origin": "archive",
                    "log_lines": 0,
                    "metrics": {**c, "trace_count": traces},
                }
            )

        # Assign stable 1-based sequential numbers in chronological order (oldest = #1, newest = #N)
        for seq_idx, item in enumerate(
            sorted(items, key=lambda x: (float(x.get("created_at") or 0.0), str(x.get("task_id") or ""))),
            start=1,
        ):
            item["seq_no"] = seq_idx

        items.sort(
            key=lambda x: (0 if x["status"] == "running" else 1, -float(x.get("created_at") or 0.0))
        )
        return {"tasks": items}

    @app.post("/api/tasks")
    async def api_create_task(req: TaskCreateRequest) -> dict[str, Any]:
        ts_slug = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        short_id = uuid.uuid4().hex[:6]
        task_id = f"TSK-{short_id}"
        repo_slug = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in (req.repo or req.kind))[:36]

        if req.ws_id:
            target_ws = runtime.get_workspace(req.ws_id)
            ws_dir = target_ws.db_path.parent
            ws_id = target_ws.ws_id
            cfg_file = _prepare_task_config(ws_dir, req.repo or None, req.subdir, req.archetype)
        else:
            ws_id = f"task_{ts_slug}_{repo_slug}_{short_id}"
            ws_dir = runtime.runs_dir / ws_id
            cfg_file = _prepare_task_config(ws_dir, req.repo or None, req.subdir, req.archetype)

        cmd = _build_cli_command(req, cfg_file)
        title = req.title.strip() or f"{req.kind.upper()} · {req.repo or f'Game #{req.game_id}'}"

        # Ensure DB exists immediately so task room can open while running
        init_db = StateDB(ws_dir / "arkhound.db")
        init_db.close()

        task_rec = ops.create_task(
            task_id=task_id,
            title=title,
            kind=req.kind,
            repo=req.repo or f"game_{req.game_id}",
            ws_id=ws_id,
            config=req.model_dump(),
        )
        ops.log_activity(
            category="task",
            severity="info",
            title=f"Launched {title}",
            detail=f"kind={req.kind} · mode={req.mode} · max_nodes={req.max_nodes} · concurrency={req.concurrency}",
            ref_id=task_id,
        )

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(runtime.project_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        lp = LiveTaskProcess(task_id=task_id, proc=proc)
        live_procs[task_id] = lp

        log_file = ws_dir / "console.log"

        async def _pump() -> None:
            try:
                assert proc.stdout is not None
                with log_file.open("a", encoding="utf-8") as lf:
                    while True:
                        raw = await proc.stdout.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        lp.lines.append(line)
                        if len(lp.lines) > 3000:
                            lp.lines = lp.lines[-2000:]
                        lf.write(line + "\n")
                        lf.flush()
                        ev = {"type": "log", "line": line, "ts": time.time()}
                        for q in list(lp.subscribers):
                            await q.put(ev)
                rc = await proc.wait()
                rec_now = ops.get_task(task_id)
                final_status = "stopped" if (rec_now and rec_now["status"] == "stopped") else ("completed" if rc == 0 else "failed")
                ops.update_task_status(task_id, status=final_status, exit_code=rc, finished_at=time.time())
                ops.log_activity(
                    category="task",
                    severity="ok" if final_status == "completed" else ("warn" if final_status == "stopped" else "error"),
                    title=f"Task {final_status.upper()}: {title}",
                    detail=f"exit_code={rc} · ws={ws_id}",
                    ref_id=task_id,
                )
            except Exception as exc:
                ops.update_task_status(task_id, status="failed", finished_at=time.time())
                lp.lines.append(f"[ERROR] {exc}")
            finally:
                rec_end = ops.get_task(task_id) or {}
                done_ev = {
                    "type": "status",
                    "status": rec_end.get("status", "completed"),
                    "exit_code": rec_end.get("exit_code"),
                }
                for q in list(lp.subscribers):
                    await q.put(done_ev)
                    await q.put(None)

        asyncio.create_task(_pump())
        return {**task_rec, "origin": "console", "metrics": _enrich_task_metrics(ws_id)}

    @app.post("/api/tasks/from-prompt")
    async def api_create_task_from_prompt(req: PromptTaskRequest) -> dict[str, Any]:
        """Parse a free-form natural language instruction into a concrete ArkHound combat task and launch it immediately."""
        import re as _re

        user_prompt = req.prompt.strip()
        cfg = _active_cfg()
        avail_repos = [
            {"name": r.name, "archetype": r.archetype, "subdir": r.subdir}
            for r in cfg.repos
        ]
        repo_names = [r["name"] for r in avail_repos]
        repo_by_lower = {r["name"].lower(): r for r in avail_repos}

        # Best-effort fetch of active contest challenges (bounded timeout, non-blocking)
        gid_default = cfg.platform.game_id or 2
        challenges_brief: list[dict[str, Any]] = []
        try:
            tmp_db = StateDB(runtime.runs_dir / ".prompt_planner.db")
            pclient = CompetitionPlatformClient(cfg, tmp_db)
            try:
                details = await asyncio.wait_for(pclient.get_game_details(gid_default), timeout=4.0)
                raw_chs = details.get("challenges") or []
                if isinstance(raw_chs, dict):
                    raw_chs = [c for lst in raw_chs.values() if isinstance(lst, list) for c in lst if isinstance(c, dict)]
                for ch in raw_chs:
                    cid = int(ch.get("id") or 0)
                    if not cid or cid == 156:
                        continue
                    t_inf = _infer_repo_target(cfg, ch)
                    challenges_brief.append(
                        {
                            "id": cid,
                            "title": ch.get("title"),
                            "repo": t_inf.name if t_inf else (ch.get("repository") or ""),
                            "subdir": t_inf.subdir if t_inf else None,
                            "archetype": t_inf.archetype if t_inf else "SA_IPC",
                        }
                    )
            finally:
                await pclient.aclose()
                tmp_db.close()
        except Exception:
            pass

        # Fast LLM intent planner (1 zero-tool call)
        parsed: dict[str, Any] = {}
        try:
            tmp_db2 = StateDB(runtime.runs_dir / ".prompt_planner.db")
            router = VOIModelRouter(cfg, tmp_db2)
            try:
                planner_prompt = (
                    "Convert the operator's Chinese/English security-auditing request into a single ArkHound task JSON.\n"
                    f"Operator request:\n{user_prompt}\n\n"
                    f"Available local repos: {json.dumps(avail_repos, ensure_ascii=False)}\n"
                    f"Active contest (game_id={gid_default}) challenges: {json.dumps(challenges_brief[:25], ensure_ascii=False)}\n\n"
                    "Rules:\n"
                    "- Use kind='compete' if the user mentions a CTF challenge (#id, nday, 赛题, 提交, 打题, 题目名 matching a challenge); "
                    "use kind='compete_all' if user asks to run all/multiple contest challenges; "
                    "use kind='audit' for 0day / general source auditing (mode='0day').\n"
                    "- repo MUST be one of the available local repos (pick the closest match!).\n"
                    "- subdir is optional (null for whole repo, or exact subdir like 'ecmascript/regexp' or 'services/audio_service').\n"
                    "- live=true ONLY if user explicitly requests 自动提交 / live submit; otherwise false.\n"
                    "- max_nodes defaults to 30 unless user specifies a number (e.g. '扫50个节点' -> 50).\n"
                    "- concurrency defaults to 8.\n"
                    "Output STRICT JSON ONLY:\n"
                    '{"kind":"audit|compete|compete_all","repo":"<repo>","subdir":null,"archetype":"SA_IPC|DSOFTBUS_NET|MEDIA_PARSER|ENGINE_SUBDIR",'
                    '"mode":"0day|onsite","game_id":2,"challenge_id":null,"live":false,"max_nodes":30,"concurrency":8,'
                    '"base_ref":null,"head_ref":null,"title":"<concise Chinese task title <=36 chars>","plan_summary":"<1-sentence Chinese execution plan>"}'
                )
                resp = await asyncio.wait_for(
                    router.complete(
                        tier=2,
                        system_prompt="You are ArkHound's task planner. Output strict JSON only.",
                        cached_prefix="",
                        messages=[{"role": "user", "content": planner_prompt}],
                        worker_session="prompt-task-planner",
                        pattern="task_planner",
                        repo="planner",
                    ),
                    timeout=18.0,
                )
                raw_json = extract_json_payload(resp.text)
                if isinstance(raw_json, dict):
                    parsed = raw_json
            finally:
                await router.aclose()
                tmp_db2.close()
        except Exception:
            parsed = {}

        # Deterministic keyword fallback & validation so launch is always accurate
        low_p = user_prompt.lower()
        chosen_ch: dict[str, Any] | None = None
        m_cid = _re.search(r"#(\d{2,4})\b", user_prompt)
        if m_cid:
            cid_num = int(m_cid.group(1))
            chosen_ch = next((c for c in challenges_brief if c["id"] == cid_num), None)
        if not chosen_ch and parsed.get("challenge_id"):
            try:
                cid_num = int(parsed["challenge_id"])
                chosen_ch = next((c for c in challenges_brief if c["id"] == cid_num), None)
            except (TypeError, ValueError):
                pass
        if not chosen_ch:
            for c in challenges_brief:
                t_low = str(c.get("title") or "").lower()
                if t_low and len(t_low) >= 4 and t_low in low_p:
                    chosen_ch = c
                    break

        chosen_repo = str(parsed.get("repo") or "").strip()
        if chosen_repo.lower() in repo_by_lower:
            chosen_repo = repo_by_lower[chosen_repo.lower()]["name"]
        elif chosen_ch and chosen_ch.get("repo") and str(chosen_ch["repo"]).lower() in repo_by_lower:
            chosen_repo = repo_by_lower[str(chosen_ch["repo"]).lower()]["name"]
        else:
            # Fuzzy token match across configured repos
            matched_r = ""
            for rn in repo_names:
                rn_low = rn.lower()
                toks = [t for t in rn_low.split("_") if len(t) >= 4]
                if rn_low in low_p or any(tok in low_p for tok in toks):
                    matched_r = rn
                    break
            chosen_repo = matched_r or (repo_names[0] if repo_names else "")

        if not chosen_repo:
            raise HTTPException(status_code=400, detail="未能匹配到本地代码仓，请先在「代码仓资产」配置源码目录，或在需求中指明仓库名。")

        kind = str(parsed.get("kind") or "").strip().lower()
        if kind not in {"audit", "compete", "compete_all"}:
            if chosen_ch and any(k in low_p for k in ("nday", "赛题", "ctf", "提交", "做题", "解", "#")):
                kind = "compete"
            else:
                kind = "audit"
        if kind == "compete" and not chosen_ch and not parsed.get("challenge_id"):
            kind = "audit"

        subdir = parsed.get("subdir")
        if not subdir and chosen_ch and chosen_ch.get("subdir"):
            subdir = chosen_ch["subdir"]
        if isinstance(subdir, str):
            subdir = subdir.strip() or None
        else:
            subdir = None

        repo_meta = repo_by_lower.get(chosen_repo.lower(), {})
        archetype = str(parsed.get("archetype") or repo_meta.get("archetype") or "SA_IPC")
        if subdir and "ets_runtime" in chosen_repo.lower():
            archetype = "ENGINE_SUBDIR"

        live_flag = bool(parsed.get("live")) or ("自动提交" in user_prompt)
        max_nodes_val = int(parsed.get("max_nodes") or 30)
        max_nodes_val = max(5, min(200, max_nodes_val))
        conc_val = int(parsed.get("concurrency") or 8)
        conc_val = max(1, min(16, conc_val))

        title_val = str(parsed.get("title") or "").strip() or (
            f"指令 · {chosen_repo}" + (f"/{subdir}" if subdir else "")
        )
        plan_summary = str(parsed.get("plan_summary") or "").strip() or (
            f"已解析需求并启动 {kind.upper()} 任务：目标仓库 `{chosen_repo}`"
            + (f"（子目录 `{subdir}`）" if subdir else "（整仓）")
            + f"，节点预算 {max_nodes_val}，并发 {conc_val}。"
        )

        task_req = TaskCreateRequest(
            kind=kind,  # type: ignore[arg-type]
            title=title_val[:80],
            repo=chosen_repo,
            subdir=subdir,
            archetype=archetype,
            mode="onsite" if kind in {"compete", "compete_all"} else "0day",
            max_nodes=max_nodes_val,
            min_priority=20.0,
            concurrency=conc_val,
            game_id=int(parsed.get("game_id") or gid_default) if kind in {"compete", "compete_all"} else None,
            challenge_id=int(chosen_ch["id"]) if (kind == "compete" and chosen_ch) else (int(parsed["challenge_id"]) if (kind == "compete" and parsed.get("challenge_id")) else None),
            live=live_flag,
            allow_cooldown=live_flag,
            base_ref=str(parsed["base_ref"]).strip() if parsed.get("base_ref") else None,
            head_ref=str(parsed["head_ref"]).strip() if parsed.get("head_ref") else None,
        )
        created = await api_create_task(task_req)

        # Record the user's natural language prompt & parsed plan into the new task's Main Session history!
        try:
            ws_dir = runtime.runs_dir / str(created["ws_id"])
            session_file = ws_dir / "main_session.jsonl"
            now_ts = time.time()
            seed_msgs = [
                {
                    "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
                    "ts": now_ts,
                    "role": "user",
                    "content": user_prompt,
                },
                {
                    "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
                    "ts": now_ts + 0.01,
                    "role": "assistant",
                    "content": f"**已根据你的口述需求自动解析并启动执行**\n\n{plan_summary}\n\n任务已在后台并发运行，你可以在「作战进度」实时查看进度，或在下方继续向我下达追问与调整指令。",
                    "model": cfg.get_tier_config(2).model,
                    "cost_usd": 0.0,
                    "tool_calls": [],
                },
            ]
            with session_file.open("a", encoding="utf-8") as sf:
                for sm in seed_msgs:
                    sf.write(json.dumps(sm, ensure_ascii=False) + "\n")
        except Exception:
            pass

        return {**created, "plan_summary": plan_summary}

    @app.post("/api/tasks/{task_id}/stop")
    async def api_stop_task(task_id: str) -> dict[str, Any]:
        lp = live_procs.get(task_id)
        if lp and lp.process.returncode is None:
            ops.update_task_status(task_id, status="stopped", finished_at=time.time())
            try:
                lp.process.terminate()
            except ProcessLookupError:
                pass
            ops.log_activity(category="task", severity="warn", title=f"Stopped task {task_id}", ref_id=task_id)
        return {"task_id": task_id, "status": "stopped"}

    @app.post("/api/tasks/{task_id}/archive")
    def api_archive_task(task_id: str, req: ArchiveTaskRequest) -> dict[str, Any]:
        """Archive or unarchive a console task."""
        lp = live_procs.get(task_id)
        if req.archived and lp and lp.process.returncode is None:
            raise HTTPException(status_code=409, detail="无法归档正在运行中的任务，请先停止。")
        rec = ops.set_task_archived(task_id, archived=req.archived)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Task {task_id} not found.")
        ops.log_activity(
            category="task",
            severity="info",
            title=f"{'已归档任务' if req.archived else '已恢复任务'}: {rec['title']}",
            detail=f"task_id={task_id}",
            ref_id=task_id,
        )
        return {"ok": True, "task_id": task_id, "archived": bool(rec.get("archived"))}

    @app.delete("/api/tasks/{task_id}")
    def api_delete_task(task_id: str, delete_workspace: bool = Query(default=True)) -> dict[str, Any]:
        """Delete a console task or archived workspace safely (must not be running)."""
        lp = live_procs.get(task_id)
        if lp and lp.process.returncode is None:
            ops.update_task_status(task_id, status="stopped", finished_at=time.time())
            try:
                lp.process.terminate()
            except ProcessLookupError:
                pass
        live_procs.pop(task_id, None)

        ws_id: str | None = None
        title = task_id
        if task_id.startswith("ARCH-"):
            ws_id = task_id[5:]
        else:
            rec = ops.get_task(task_id)
            if not rec:
                raise HTTPException(status_code=404, detail=f"Task {task_id} not found.")
            ws_id = str(rec["ws_id"])
            title = str(rec.get("title") or task_id)
            ops.delete_task(task_id)

        removed_ws = False
        if delete_workspace and ws_id:
            runs_root = runtime.runs_dir.resolve()
            cand_dir = (runs_root / ws_id).resolve()
            if cand_dir != runs_root and cand_dir.is_relative_to(runs_root) and cand_dir.is_dir():
                shutil.rmtree(cand_dir, ignore_errors=True)
                removed_ws = not cand_dir.exists()

        ops.log_activity(
            category="task",
            severity="warn",
            title=f"已删除任务: {title}",
            detail=f"ws={ws_id or ''} · workspace_removed={removed_ws}",
            ref_id=task_id,
        )
        return {"ok": True, "task_id": task_id, "ws_id": ws_id, "removed_workspace": removed_ws}

    @app.post("/api/tasks/{task_id}/continue")
    async def api_continue_task(task_id: str, req: ContinueTaskRequest) -> dict[str, Any]:
        """Continue exploring +N (default 10) new L1 candidates in an already-finished task workspace."""
        lp_existing = live_procs.get(task_id)
        if lp_existing and lp_existing.process.returncode is None:
            raise HTTPException(status_code=409, detail="Task is already running.")

        rec = ops.get_task(task_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Task {task_id} not found.")

        ws_id = str(rec["ws_id"])
        ws_dir = runtime.runs_dir / ws_id
        if not ws_dir.is_dir():
            raise HTTPException(status_code=404, detail=f"Workspace directory not found: {ws_id}")

        cfg_dict = rec.get("config") if isinstance(rec.get("config"), dict) else {}
        kind = str(rec.get("kind") or cfg_dict.get("kind") or "audit")
        if kind not in {"compete", "audit"}:
            raise HTTPException(status_code=400, detail=f"Continue exploration only supports audit/compete tasks (got {kind}).")

        repo_name = str(cfg_dict.get("repo") or rec.get("repo") or "")
        subdir = cfg_dict.get("subdir")
        archetype = cfg_dict.get("archetype")
        cfg_file = ws_dir / "task_config.yaml"
        if not cfg_file.is_file():
            cfg_file = _prepare_task_config(ws_dir, repo_name or None, subdir, archetype)

        concurrency = int(cfg_dict.get("concurrency") or 10)
        eff_live = bool(cfg_dict.get("live")) if req.live is None else bool(req.live)

        cmd = [sys.executable, "-m", "arkhound.cli", "-c", str(cfg_file)]
        if kind == "compete":
            gid = cfg_dict.get("game_id") or _active_cfg().platform.game_id or 2
            cid = cfg_dict.get("challenge_id")
            if cid is None:
                raise HTTPException(status_code=400, detail="Compete task is missing challenge_id.")
            cmd += [
                "compete",
                "--game-id",
                str(gid),
                "--challenge-id",
                str(cid),
                "--repo",
                repo_name,
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                "0",
                "--concurrency",
                str(concurrency),
                "--target-new-findings",
                str(req.target_new_findings),
            ]
            if req.reexplore_covered:
                cmd.append("--reexplore-covered")
            if subdir:
                cmd += ["--subdir", str(subdir)]
            if archetype:
                cmd += ["--archetype", str(archetype)]
            if eff_live:
                cmd += ["--live", "--allow-cooldown"]
        else:
            cmd += [
                "audit",
                "--repo",
                repo_name,
                "--auto-map",
                "--mode",
                str(cfg_dict.get("mode") or "onsite"),
                "--max-nodes",
                str(req.max_nodes),
                "--min-priority",
                "0",
                "--concurrency",
                str(concurrency),
                "--target-new-findings",
                str(req.target_new_findings),
            ]
            if req.reexplore_covered:
                cmd.append("--reexplore-covered")
            if archetype:
                cmd += ["--archetype", str(archetype)]

        ops.update_task_status(task_id, status="running")
        ops.log_activity(
            category="task",
            severity="info",
            title=f"继续探索 L1 (+{req.target_new_findings}): {rec['title']}",
            detail=f"ws={ws_id} · max_nodes={req.max_nodes} · reexplore_covered={req.reexplore_covered}",
            ref_id=task_id,
        )

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(runtime.project_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        lp = LiveTaskProcess(task_id=task_id, proc=proc)
        live_procs[task_id] = lp
        log_file = ws_dir / "console.log"
        banner = (
            f"\n=== [CONTINUE] Exploring +{req.target_new_findings} new L1 candidates "
            f"(max_nodes={req.max_nodes}, reexplore_covered={req.reexplore_covered}) ==="
        )
        lp.lines.append(banner)

        async def _pump_continue() -> None:
            try:
                assert proc.stdout is not None
                with log_file.open("a", encoding="utf-8") as lf:
                    lf.write(banner + "\n")
                    lf.flush()
                    while True:
                        raw = await proc.stdout.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        lp.lines.append(line)
                        if len(lp.lines) > 3000:
                            lp.lines = lp.lines[-2000:]
                        lf.write(line + "\n")
                        lf.flush()
                        ev = {"type": "log", "line": line, "ts": time.time()}
                        for q in list(lp.subscribers):
                            await q.put(ev)
                rc = await proc.wait()
                rec_now = ops.get_task(task_id)
                final_status = (
                    "stopped"
                    if (rec_now and rec_now["status"] == "stopped")
                    else ("completed" if rc == 0 else "failed")
                )
                ops.update_task_status(task_id, status=final_status, exit_code=rc, finished_at=time.time())
                ops.log_activity(
                    category="task",
                    severity="ok" if final_status == "completed" else ("warn" if final_status == "stopped" else "error"),
                    title=f"继续探索完成 ({final_status.upper()}): {rec['title']}",
                    detail=f"exit_code={rc} · ws={ws_id}",
                    ref_id=task_id,
                )
            except Exception as exc:
                ops.update_task_status(task_id, status="failed", finished_at=time.time())
                lp.lines.append(f"[ERROR] {exc}")
            finally:
                rec_end = ops.get_task(task_id) or {}
                done_ev = {
                    "type": "status",
                    "status": rec_end.get("status", "completed"),
                    "exit_code": rec_end.get("exit_code"),
                }
                for q in list(lp.subscribers):
                    await q.put(done_ev)
                    await q.put(None)

        asyncio.create_task(_pump_continue())
        return {
            "ok": True,
            "task_id": task_id,
            "ws_id": ws_id,
            "status": "running",
            "target_new_findings": req.target_new_findings,
            "max_nodes": req.max_nodes,
        }

    def _extract_cli_json(lines: list[str]) -> dict[str, Any] | None:
        if not lines:
            return None
        joined = "\n".join(lines)
        brace_idx = joined.rfind("\n{")
        if brace_idx == -1 and joined.lstrip().startswith("{"):
            brace_idx = 0
        if brace_idx == -1:
            return None
        try:
            parsed = json.loads(joined[brace_idx:].strip())
            return parsed if isinstance(parsed, dict) else None
        except ValueError:
            return None

    def _collect_task_submissions(
        ws_id: str,
        ws_dir: Path,
        task_rec: dict[str, Any] | None,
        result_summary: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        if result_summary is None:
            raw_lines: list[str] = []
            if task_rec and task_rec["task_id"] in live_procs:
                raw_lines = list(live_procs[task_rec["task_id"]].lines)
            else:
                lf = ws_dir / "console.log"
                if lf.is_file():
                    raw_lines = lf.read_text(encoding="utf-8", errors="replace").splitlines()[-1200:]
            clean = [
                ln for ln in raw_lines
                if not any(m in ln for m in ("httpx: HTTP Request:", "httpcore:", "[DEBUG] httpcore"))
            ]
            result_summary = _extract_cli_json(clean)

        records: list[dict[str, Any]] = []
        base_ts = float(
            (task_rec.get("finished_at") if task_rec else None)
            or (task_rec.get("created_at") if task_rec else None)
            or time.time()
        )
        task_id_val = task_rec["task_id"] if task_rec else None
        task_title = task_rec["title"] if task_rec else ws_id

        # Support both single-challenge (`compete`) and multi-challenge (`compete-all`) JSON structures
        blocks: list[dict[str, Any]] = []
        if isinstance(result_summary, dict):
            if isinstance(result_summary.get("submissions"), list):
                blocks.append(result_summary)
            elif isinstance(result_summary.get("results"), list):
                for ch_res in result_summary["results"]:
                    if isinstance(ch_res, dict) and isinstance(ch_res.get("submissions"), list):
                        blocks.append(ch_res)

        def _resp_status(resp: Any) -> tuple[str, str, str | None, bool, bool]:
            if not isinstance(resp, dict):
                return ("UNKNOWN", str(resp or ""), None, False, False)
            is_dry = bool(resp.get("dry_run"))
            polled = resp.get("polledStatus")
            st = ""
            msg = ""
            tid = resp.get("trackId") or resp.get("activeTrackId")
            if isinstance(polled, dict):
                st = str(polled.get("status") or "")
                msg = str(polled.get("message") or "")
                tid = tid or polled.get("trackId") or polled.get("activeTrackId")
            elif isinstance(polled, str):
                st = polled
            msg = msg or str(resp.get("message") or "")
            if not st and is_dry:
                st = "DryRun"
            if not st and msg:
                st = msg[:32]
            return (st or "Submitted", msg, str(tid) if tid else None, bool(resp.get("banDetected")), is_dry)

        for b_idx, blk in enumerate(blocks):
            gid = blk.get("game_id")
            cid = blk.get("challenge_id")
            repo_nm = blk.get("repo") or (task_rec.get("repo") if task_rec else "")
            blk_dry = bool(blk.get("dry_run"))
            # Only record real platform submissions; leave ledger empty until actual submissions occur
            if blk_dry:
                continue
            for s_idx, sub in enumerate(blk.get("submissions") or []):
                if not isinstance(sub, dict):
                    continue
                lvl_results: list[dict[str, Any]] = []
                track_id: str | None = None
                any_accepted = False
                any_wrong = False
                any_ban = False
                for lr in sub.get("results") or []:
                    if not isinstance(lr, dict):
                        continue
                    lv = int(lr.get("level") or 0)
                    ans = lr.get("answer") or (sub.get(f"l{lv}") if lv in (1, 2, 3) else "")
                    st_lbl, msg_lbl, tid_lbl, ban_flag, lr_dry = _resp_status(lr.get("response"))
                    if tid_lbl and not track_id:
                        track_id = tid_lbl
                    if st_lbl in {"Accepted", "FlagSubmitted"}:
                        any_accepted = True
                    elif st_lbl not in {"DryRun", "Submitted", ""}:
                        any_wrong = True
                    if ban_flag:
                        any_ban = True
                    lvl_results.append(
                        {
                            "level": lv,
                            "answer": str(ans or ""),
                            "status": st_lbl,
                            "message": msg_lbl,
                            "track_id": tid_lbl,
                            "ban_detected": ban_flag,
                            "dry_run": lr_dry or blk_dry,
                        }
                    )

                blocked = str(sub.get("blocked_reason") or "").strip() or None
                if any_ban or blocked:
                    overall = "BLOCKED"
                elif blk_dry:
                    overall = "DRY_RUN"
                elif any_accepted and not any_wrong:
                    overall = "ACCEPTED"
                elif any_accepted:
                    overall = "PARTIAL"
                elif any_wrong:
                    overall = "WRONG"
                else:
                    overall = "SUBMITTED"

                records.append(
                    {
                        "submission_id": f"SUB-{task_id_val or ws_id[:10]}-{b_idx}-{s_idx}",
                        "source": "auto_compete",
                        "ws_id": ws_id,
                        "task_id": task_id_val,
                        "task_title": task_title,
                        "game_id": gid,
                        "challenge_id": cid,
                        "repo": repo_nm,
                        "finding_id": sub.get("finding_id"),
                        "onsite_score": sub.get("onsite_score"),
                        "dry_run": blk_dry,
                        "status": overall,
                        "l1": sub.get("l1"),
                        "l2": sub.get("l2"),
                        "l3": sub.get("l3"),
                        "track_id": track_id,
                        "blocked_reason": blocked,
                        "level_results": lvl_results,
                        "ts": base_ts + s_idx * 0.01,
                    }
                )

        # Merge Approval Gate records targeting this workspace
        for a in ops.list_approvals(status="ALL", limit=200):
            if a["ws_id"] != ws_id:
                continue
            resp = a.get("response") if isinstance(a.get("response"), dict) else {}
            st_lbl, msg_lbl, tid_lbl, ban_flag, lr_dry = _resp_status(resp) if resp else (a["status"], "", a.get("track_id"), False, False)
            apr_st = str(a["status"])
            if apr_st == "SUBMITTED":
                overall = "ACCEPTED" if st_lbl in {"Accepted", "FlagSubmitted"} else ("BLOCKED" if ban_flag else "SUBMITTED")
            elif apr_st == "APPROVED":
                overall = "DRY_RUN"
            elif apr_st == "FAILED":
                overall = "BLOCKED"
            elif apr_st == "REJECTED":
                overall = "REJECTED"
            else:
                overall = "PENDING"
            lv = int(a.get("level") or 1)
            records.append(
                {
                    "submission_id": a["approval_id"],
                    "source": "approval_gate",
                    "ws_id": ws_id,
                    "task_id": task_id_val,
                    "task_title": task_title,
                    "game_id": a.get("game_id"),
                    "challenge_id": a.get("challenge_id"),
                    "repo": a.get("repo"),
                    "finding_id": a.get("finding_id"),
                    "onsite_score": a.get("confidence"),
                    "dry_run": overall == "DRY_RUN" or lr_dry,
                    "status": overall,
                    "l1": a["answer"] if lv == 1 else None,
                    "l2": a["answer"] if lv == 2 else None,
                    "l3": a["answer"] if lv == 3 else a.get("cwe_id"),
                    "track_id": tid_lbl or a.get("track_id"),
                    "blocked_reason": str(resp.get("error") or "") or None if apr_st == "FAILED" else None,
                    "level_results": [
                        {
                            "level": lv,
                            "answer": a["answer"],
                            "status": st_lbl or apr_st,
                            "message": msg_lbl or str(resp.get("error") or ""),
                            "track_id": tid_lbl or a.get("track_id"),
                            "ban_detected": ban_flag,
                            "dry_run": overall == "DRY_RUN" or lr_dry,
                        }
                    ],
                    "ts": float(a.get("decided_at") or a.get("created_at") or base_ts),
                }
            )

        records.sort(key=lambda r: float(r.get("ts") or 0.0), reverse=True)
        return records

    @app.get("/api/submissions")
    def api_list_submissions(
        ws: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=300),
    ) -> dict[str, Any]:
        """Aggregate all submission records across console tasks (auto-compete) and Approval Gate."""
        all_records: list[dict[str, Any]] = []
        seen_ws: set[str] = set()

        for ct in ops.list_tasks(limit=120):
            if ws and ct["ws_id"] != ws:
                continue
            ws_dir = runtime.runs_dir / ct["ws_id"]
            if not ws_dir.exists():
                continue
            seen_ws.add(ct["ws_id"])
            all_records.extend(_collect_task_submissions(ct["ws_id"], ws_dir, ct))

        # Include Approval Gate records whose workspace wasn't a console task (e.g. archived runs)
        extra_ws = {
            a["ws_id"]
            for a in ops.list_approvals(status="ALL", limit=200)
            if (not ws or a["ws_id"] == ws) and a["ws_id"] not in seen_ws
        }
        for ews in extra_ws:
            ws_dir = runtime.runs_dir / ews
            all_records.extend(_collect_task_submissions(ews, ws_dir, None))

        all_records.sort(key=lambda r: float(r.get("ts") or 0.0), reverse=True)
        sliced = all_records[:limit]
        summary = {
            "total": len(all_records),
            "accepted": sum(1 for r in all_records if r["status"] in {"ACCEPTED", "PARTIAL"}),
            "blocked": sum(1 for r in all_records if r["status"] == "BLOCKED"),
            "wrong": sum(1 for r in all_records if r["status"] == "WRONG"),
            "dry_run": sum(1 for r in all_records if r["status"] == "DRY_RUN"),
        }
        return {"summary": summary, "submissions": sliced}

    @app.post("/api/tasks/submit-candidate")
    async def api_submit_candidate_direct(req: DirectSubmitCandidateRequest) -> dict[str, Any]:
        """Manually submit a single SURVIVED finding (L1/L2/L3) directly from the task's
        Submittable Candidates list, recording the receipt into console submission history.
        """
        ws_info = runtime.get_workspace(req.ws_id)
        cfg = _active_cfg()
        db = StateDB(ws_info.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            matches = [f for f in db.list_findings() if f["finding_id"] == req.finding_id]
            if not matches:
                raise HTTPException(status_code=404, detail=f"Finding {req.finding_id} not found.")
            f = matches[0]
            if req.answer and req.answer.strip():
                answer = req.answer.strip()
            elif req.level == 1:
                answer = f"{str(f['file_path']).replace(chr(92), '/').lstrip('/')}:{int(f['trigger_line'])}"
            elif req.level == 2:
                if not f.get("intro_commit"):
                    raise HTTPException(status_code=400, detail="Finding has no L2 intro_commit yet; run SemBisect first.")
                answer = str(f["intro_commit"]).strip()
            else:
                if not f.get("cwe_id"):
                    raise HTTPException(status_code=400, detail="Finding has no L3 CWE ID.")
                answer = str(f["cwe_id"]).strip().upper()

            apr = ops.enqueue_approval(
                ws_id=ws_info.ws_id,
                finding_id=req.finding_id,
                repo=str(f["repo"]),
                game_id=req.game_id,
                challenge_id=req.challenge_id,
                level=req.level,
                answer=answer,
                title=str(f["title"]),
                cwe_id=f.get("cwe_id"),
                confidence=float(f.get("confidence") or 0.5),
                track_id=req.track_id or f.get("platform_track"),
            )
            try:
                res = await client.submit_level(
                    game_id=req.game_id,
                    challenge_id=req.challenge_id,
                    finding_id=req.finding_id,
                    level=req.level,
                    answer=answer,
                    track_id_override=req.track_id or f.get("platform_track"),
                    dry_run=False,
                    poll=True,
                    ignore_attempt_cap=True,
                )
                polled = res.get("polledStatus") if isinstance(res.get("polledStatus"), dict) else {}
                st_label = str(polled.get("status") or res.get("message") or "Submitted")
                ret_track = res.get("trackId") or res.get("activeTrackId") or polled.get("trackId") or polled.get("activeTrackId")
                bound_track = str(ret_track) if ret_track else (req.track_id or f.get("platform_track"))
                is_hit = st_label in {"Accepted", "FlagSubmitted"}

                if ret_track and req.level == 1 and str(ret_track) != str(f.get("platform_track") or ""):
                    try:
                        db._conn.execute(
                            "UPDATE findings SET platform_track = ?, updated_at = ? WHERE finding_id = ?",
                            (str(ret_track), time.time(), req.finding_id),
                        )
                        db._conn.commit()
                    except Exception:
                        pass

                # Sync live per-level Solved status for this track so UI unlocks L2/L3 accurately
                track_levels: dict[str, str] = {}
                if bound_track and (is_hit or req.level in (2, 3)):
                    try:
                        ch_live = await client.get_challenge_status(req.game_id, req.challenge_id)
                        for tr in ch_live.get("tracks") or []:
                            if str(tr.get("trackId") or "") == str(bound_track):
                                for lv in tr.get("levels") or []:
                                    if lv.get("level") is not None:
                                        track_levels[str(lv["level"])] = str(lv.get("status") or "")
                                break
                    except Exception:
                        pass
                record_track_levels(
                    ws_info.db_path.parent,
                    finding_id=req.finding_id,
                    l1_solved=(True if (req.level == 1 and is_hit) or track_levels.get("1") == "Solved" else None),
                    l2_solved=(True if (req.level == 2 and is_hit) or track_levels.get("2") == "Solved" else None),
                    l3_solved=(True if (req.level == 3 and is_hit) or track_levels.get("3") == "Solved" else None),
                )

                if req.level in (2, 3):
                    record_level_submission_outcome(
                        ws_info.db_path.parent,
                        finding_id=req.finding_id,
                        level=req.level,
                        answer=answer,
                        status_label=st_label,
                        message=str(polled.get("message") or res.get("message") or st_label)[:140],
                    )
                ops.update_approval(apr["approval_id"], status="SUBMITTED", response=res)
                ops.log_activity(
                    category="submission",
                    severity="ok" if is_hit else "warn",
                    title=f"人工提交 #{req.challenge_id} L{req.level} · {st_label}",
                    detail=f"{answer}" + (f" · track={bound_track}" if bound_track else ""),
                    ref_id=apr["approval_id"],
                )
                return {
                    "ok": True,
                    "submission_id": apr["approval_id"],
                    "level": req.level,
                    "answer": answer,
                    "status_label": st_label,
                    "track_id": bound_track,
                    "track_levels": track_levels,
                    "already_solved": False,
                    "ban_detected": bool(res.get("banDetected")),
                    "response": res,
                }
            except SubmissionGuardError as exc:
                err_txt = str(exc)
                already_solved = "already has status=solved" in err_txt.lower()
                if already_solved:
                    record_track_levels(
                        ws_info.db_path.parent,
                        finding_id=req.finding_id,
                        l1_solved=(True if req.level == 1 else None),
                        l2_solved=(True if req.level == 2 else None),
                        l3_solved=(True if req.level == 3 else None),
                    )
                if req.level in (2, 3):
                    record_level_submission_outcome(
                        ws_info.db_path.parent,
                        finding_id=req.finding_id,
                        level=req.level,
                        answer=answer,
                        status_label="Accepted" if already_solved else "Blocked",
                        message=err_txt[:140],
                    )
                ops.update_approval(
                    apr["approval_id"],
                    status="SUBMITTED" if already_solved else "FAILED",
                    response={"error": err_txt, "already_solved": already_solved},
                )
                ops.log_activity(
                    category="submission",
                    severity="ok" if already_solved else "warn",
                    title=(
                        f"人工提交 #{req.challenge_id} L{req.level} · 平台已解"
                        if already_solved
                        else f"人工提交受阻 #{req.challenge_id} L{req.level}"
                    ),
                    detail=err_txt[:180],
                    ref_id=apr["approval_id"],
                )
                return {
                    "ok": already_solved,
                    "submission_id": apr["approval_id"],
                    "level": req.level,
                    "answer": answer,
                    "status_label": "AlreadySolved" if already_solved else "Blocked",
                    "track_id": req.track_id or f.get("platform_track"),
                    "already_solved": already_solved,
                    "error": err_txt,
                }
        finally:
            await client.aclose()
            db.close()

    @app.post("/api/tasks/explore-level")
    async def api_explore_level_candidates(req: ExploreLevelRequest) -> dict[str, Any]:
        """Iteratively explore +N (default 5) brand-new L2 commit or L3 CWE candidates for a finding.

        Unlimited rounds: each call excludes all previously explored/submitted values and appends
        up to `req.count` new grounded candidates persisted under `<ws_dir>/l2_l3_exploration.json`.
        """
        ws_info = runtime.get_workspace(req.ws_id)
        ws_dir = ws_info.db_path.parent
        cfg = _active_cfg()
        db = StateDB(ws_info.db_path)
        router: VOIModelRouter | None = None
        try:
            matches = [f for f in db.list_findings() if f["finding_id"] == req.finding_id]
            if not matches:
                raise HTTPException(status_code=404, detail=f"Finding {req.finding_id} not found.")
            finding = matches[0]
            try:
                router = VOIModelRouter(cfg, db)
            except Exception:
                router = None

            if req.level == 2:
                res = await explore_l2_round(
                    cfg,
                    db,
                    router,
                    ws_dir=ws_dir,
                    finding=finding,
                    batch_size=req.count,
                )
            else:
                res = await explore_l3_round(
                    cfg,
                    router,
                    ws_dir=ws_dir,
                    finding=finding,
                    batch_size=req.count,
                )

            ops.log_activity(
                category="explore",
                severity="info",
                title=f"探索 L{req.level} 第 {res['round']} 轮 · +{len(res['added'])} 候选",
                detail=f"{finding['file_path']}:{finding['trigger_line']} · 累计 {len(res['all_candidates'])} 个"
                + (f" (${res['cost_usd']:.4f})" if res.get("cost_usd") else ""),
                ref_id=req.finding_id,
            )
            return {"ok": True, **res}
        finally:
            db.close()

    @app.get("/api/tasks/main-session")
    def api_get_main_session(
        ws: str = Query(...),
        task_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        ws_info = runtime.get_workspace(ws)
        task_rec = ops.get_task(task_id) if task_id else None
        if task_rec is None:
            for ct in ops.list_tasks(limit=80):
                if ct["ws_id"] == ws_info.ws_id:
                    task_rec = ct
                    break
        cfg = _active_cfg()
        brief = build_coordinator_brief(ws_info.db_path, ws_info.logs_dir, ws_id=ws_info.ws_id, task_rec=task_rec)
        primary_repo = brief.get("primary_repo")
        source_enabled = bool(primary_repo and cfg.resolve_repo_path(str(primary_repo)).is_dir())
        return {
            "ws_id": ws_info.ws_id,
            "task_id": brief.get("task_id"),
            "brief": brief,
            "source_tools_enabled": source_enabled,
            "messages": read_session_messages(ws_info.db_path),
        }

    @app.post("/api/tasks/main-session/message")
    async def api_post_main_session_message(req: MainSessionMessageRequest) -> dict[str, Any]:
        ws_info = runtime.get_workspace(req.ws_id)
        task_rec = ops.get_task(req.task_id) if req.task_id else None
        if task_rec is None:
            for ct in ops.list_tasks(limit=80):
                if ct["ws_id"] == ws_info.ws_id:
                    task_rec = ct
                    break
        cfg = _active_cfg()
        try:
            res = await run_main_session_turn(
                cfg,
                db_path=ws_info.db_path,
                logs_dir=ws_info.logs_dir,
                ws_id=ws_info.ws_id,
                task_rec=task_rec,
                user_message=req.message,
                tier=req.tier,
            )
            ops.log_activity(
                category="session",
                severity="info",
                title=f"Main Session · {task_rec['title'] if task_rec else ws_info.ws_id}",
                detail=f"{req.message.strip()[:80]} (${res['assistant_message'].get('cost_usd', 0):.4f})",
                ref_id=ws_info.ws_id,
            )
            return res
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Main session turn failed: {exc}") from exc

    @app.post("/api/tasks/main-session/stream")
    async def api_stream_main_session_message(req: MainSessionMessageRequest) -> StreamingResponse:
        ws_info = runtime.get_workspace(req.ws_id)
        task_rec = ops.get_task(req.task_id) if req.task_id else None
        if task_rec is None:
            for ct in ops.list_tasks(limit=80):
                if ct["ws_id"] == ws_info.ws_id:
                    task_rec = ct
                    break
        cfg = _active_cfg()

        async def _sse() -> AsyncIterator[str]:
            async for ev in run_main_session_turn_stream(
                cfg,
                db_path=ws_info.db_path,
                logs_dir=ws_info.logs_dir,
                ws_id=ws_info.ws_id,
                task_rec=task_rec,
                user_message=req.message,
                tier=req.tier,
            ):
                if ev.get("type") == "done":
                    amsg = ev.get("assistant_message") or {}
                    ops.log_activity(
                        category="session",
                        severity="info",
                        title=f"主会话 · {task_rec['title'] if task_rec else ws_info.ws_id}",
                        detail=f"{req.message.strip()[:80]} (${float(amsg.get('cost_usd') or 0):.4f})",
                        ref_id=ws_info.ws_id,
                    )
                yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"

        return StreamingResponse(_sse(), media_type="text/event-stream")

    @app.delete("/api/tasks/main-session")
    def api_clear_main_session(ws: str = Query(...)) -> dict[str, Any]:
        ws_info = runtime.get_workspace(ws)
        clear_session_messages(ws_info.db_path)
        return {"ws_id": ws_info.ws_id, "cleared": True}

    @app.get("/api/tasks/mission")
    def api_task_mission(
        ws: str = Query(...),
        task_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Return structured combat mission progress, active workers, and human-readable
        milestone timeline built from arkhound.db + live JSONL traces + filtered console output.
        Works identically for running console tasks and completed archived runs.
        """
        ws_info = runtime.get_workspace(ws)
        ws_dir = ws_info.db_path.parent
        task_rec = ops.get_task(task_id) if task_id else None
        if task_rec is None:
            for ct in ops.list_tasks(limit=80):
                if ct["ws_id"] == ws_info.ws_id:
                    task_rec = ct
                    break

        is_running = bool(
            task_rec
            and task_rec["status"] == "running"
            and task_rec["task_id"] in live_procs
            and live_procs[task_rec["task_id"]].process.returncode is None
        )
        cfg_dict = task_rec.get("config") if isinstance(task_rec, dict) and isinstance(task_rec.get("config"), dict) else {}
        target_nodes = int(cfg_dict.get("max_nodes") or 0)

        conn = runtime._connect_ro(ws_info.db_path)
        try:
            cov_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_nodes,
                    SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered_nodes,
                    SUM(CASE WHEN pre_auth_reads > 0 THEN 1 ELSE 0 END) AS pre_auth_nodes
                FROM surface_nodes
                """
            ).fetchone()
            total_nodes = int(cov_row["total_nodes"] or 0)
            covered_nodes = int(cov_row["covered_nodes"] or 0)
            pre_auth_nodes = int(cov_row["pre_auth_nodes"] or 0)
            repos_rows = conn.execute("SELECT DISTINCT repo FROM surface_nodes").fetchall()
            repos = [str(r["repo"]) for r in repos_rows if r["repo"]]

            tel_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    COALESCE(SUM(input_tokens), 0) AS input_tokens,
                    COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                    COALESCE(SUM(output_tokens), 0) AS output_tokens,
                    COALESCE(SUM(cost_usd), 0.0) AS total_cost_usd,
                    MIN(created_at) AS first_ts,
                    MAX(created_at) AS last_ts
                FROM llm_telemetry
                """
            ).fetchone()
            total_calls = int(tel_row["total_calls"] or 0)
            total_cost_usd = round(float(tel_row["total_cost_usd"] or 0.0), 5)
            first_ts = float(tel_row["first_ts"] or 0.0)
            last_ts = float(tel_row["last_ts"] or 0.0)
            wall_time_s = round(max(0.0, last_ts - first_ts), 1) if first_ts and last_ts else 0.0

            finding_rows = conn.execute(
                """
                SELECT finding_id, node_id, repo, file_path, trigger_line, title, cwe_id,
                       intro_commit, severity_est, confidence, falsify_verdict, falsify_reason,
                       platform_track, submit_attempts, created_at, updated_at
                FROM findings
                ORDER BY updated_at DESC, created_at DESC
                """
            ).fetchall()
            findings = [dict(r) for r in finding_rows]
        finally:
            conn.close()

        survived_cnt = sum(1 for f in findings if f["falsify_verdict"] == "SURVIVED")
        killed_cnt = sum(1 for f in findings if f["falsify_verdict"] == "KILLED_FP")
        pending_cnt = sum(1 for f in findings if f["falsify_verdict"] in ("PENDING", "NEEDS_CONTEXT"))
        bisected_cnt = sum(1 for f in findings if f.get("intro_commit"))

        # Parse active & recent workers from ws_dir/logs/*.jsonl
        workers: list[dict[str, Any]] = []
        worker_events: list[dict[str, Any]] = []
        logs_dir = ws_info.logs_dir
        now = time.time()
        if logs_dir and logs_dir.is_dir():
            jsonl_files = sorted(
                logs_dir.glob("*.jsonl"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )[:18]
            for idx_w, jf in enumerate(jsonl_files):
                try:
                    mtime = jf.stat().st_mtime
                    raw_lines = [ln.strip() for ln in jf.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                    session_id = jf.stem
                    pattern = session_id.split("-")[0]
                    repo_nm = ""
                    tier = 2
                    turns = 0
                    tool_calls = 0
                    cost = 0.0
                    has_end = False
                    last_tool = ""
                    last_file = ""
                    files_touched: list[str] = []
                    started_at = mtime
                    ended_at = mtime
                    for raw_ln in raw_lines:
                        try:
                            ev = json.loads(raw_ln)
                        except ValueError:
                            continue
                        et = ev.get("event")
                        ts_v = float(ev.get("ts") or 0.0)
                        if ts_v:
                            if et == "session_start":
                                started_at = ts_v
                            ended_at = max(ended_at, ts_v)
                        if et == "session_start":
                            session_id = str(ev.get("session_id") or session_id)
                            pattern = str(ev.get("pattern") or pattern)
                            repo_nm = str(ev.get("repo") or repo_nm)
                            tier = int(ev.get("tier") or tier)
                        elif et == "assistant_turn":
                            turns += 1
                            cost += float(ev.get("cost_usd") or 0.0)
                        elif et == "tool_result":
                            tool_calls += 1
                            tname = str(ev.get("tool") or "")
                            if tname:
                                last_tool = tname
                            args = ev.get("args") or {}
                            if isinstance(args, dict):
                                fp = str(args.get("file_path") or args.get("path") or "")
                                if fp:
                                    last_file = fp
                                    if fp not in files_touched:
                                        files_touched.append(fp)
                        elif et == "session_end":
                            has_end = True
                            if ev.get("total_cost_usd") is not None:
                                cost = float(ev["total_cost_usd"])

                    active = bool(is_running and not has_end and (now - mtime) < 180.0)
                    short_file = last_file.replace("\\", "/").split("/")[-1] if last_file else (files_touched[0].replace("\\", "/").split("/")[-1] if files_touched else "")
                    w_info = {
                        "session_id": session_id,
                        "pattern": pattern,
                        "tier": tier,
                        "repo": repo_nm or (repos[0] if repos else ""),
                        "active": active,
                        "turns": turns,
                        "tool_calls": tool_calls,
                        "last_tool": last_tool,
                        "last_file": short_file,
                        "files_touched": [f.replace("\\", "/").split("/")[-1] for f in files_touched[:4]],
                        "cost_usd": round(cost, 5),
                        "started_at": started_at,
                        "updated_at": mtime,
                    }
                    if idx_w < 8:
                        workers.append(w_info)
                    worker_events.append(
                        {
                            "id": f"wrk-{session_id}",
                            "kind": "worker",
                            "severity": "info" if active else "neutral",
                            "ts": mtime,
                            "title": f"{'正在执行' if active else '完成会话'} · {pattern}",
                            "subtitle": f"{short_file or repo_nm or session_id} · {turns} 轮 / {tool_calls} 次工具调用 · ${cost:.4f}",
                            "detail": f"last_tool={last_tool}" if last_tool else "",
                            "session_id": session_id,
                        }
                    )
                except Exception:
                    continue

        # Parse console output for submissions, blocks, errors, and non-httpx milestones
        raw_console_lines: list[str] = []
        if task_rec and task_rec["task_id"] in live_procs:
            raw_console_lines = list(live_procs[task_rec["task_id"]].lines)
        else:
            log_file = ws_dir / "console.log"
            if log_file.is_file():
                raw_console_lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-1200:]

        noisy_markers = ("httpx: HTTP Request:", "httpcore:", "[DEBUG] httpcore")
        noisy_count = 0
        clean_console_lines: list[str] = []
        for ln in raw_console_lines:
            if any(m in ln for m in noisy_markers):
                noisy_count += 1
            else:
                clean_console_lines.append(ln)

        result_summary: dict[str, Any] | None = None
        if clean_console_lines:
            joined = "\n".join(clean_console_lines)
            brace_idx = joined.rfind("\n{")
            if brace_idx == -1 and joined.lstrip().startswith("{"):
                brace_idx = 0
            if brace_idx != -1:
                tail_json = joined[brace_idx:].strip()
                try:
                    parsed = json.loads(tail_json)
                    if isinstance(parsed, dict):
                        result_summary = parsed
                except ValueError:
                    pass

        submissions_list: list[dict[str, Any]] = []
        blocked_reasons: list[str] = []
        hit_tracks: list[Any] = []
        if isinstance(result_summary, dict):
            if isinstance(result_summary.get("submissions"), list):
                submissions_list = [s for s in result_summary["submissions"] if isinstance(s, dict)]
            if isinstance(result_summary.get("hit_tracks"), list):
                hit_tracks = result_summary["hit_tracks"]
            for s in submissions_list:
                if s.get("blocked_reason"):
                    blocked_reasons.append(str(s["blocked_reason"]))

        events: list[dict[str, Any]] = []

        if total_nodes > 0:
            map_ts = (task_rec.get("created_at") if task_rec else None) or first_ts or now
            events.append(
                {
                    "id": "milestone-map",
                    "kind": "mapping",
                    "severity": "info",
                    "ts": float(map_ts),
                    "title": f"OH-TrustSLAM 静态测绘完成 · {total_nodes} 个入口",
                    "subtitle": f"{', '.join(repos[:2]) or ws_info.ws_id} · 鉴权前高危入口 {pre_auth_nodes} 个",
                    "detail": "",
                }
            )

        for f in findings:
            verdict = str(f.get("falsify_verdict") or "PENDING")
            short_loc = f"{str(f.get('file_path') or '').replace(chr(92), '/').split('/')[-1]}:{f.get('trigger_line')}"
            cwe = f.get("cwe_id") or "CWE-?"
            conf = float(f.get("confidence") or 0.0)
            if verdict == "SURVIVED":
                events.append(
                    {
                        "id": f"fnd-{f['finding_id']}",
                        "kind": "finding_survived",
                        "severity": "ok",
                        "ts": float(f.get("updated_at") or f.get("created_at") or now),
                        "title": f"冷启动证伪通过 (SURVIVED) · {cwe} · {short_loc}",
                        "subtitle": str(f.get("title") or "")[:120],
                        "detail": (f"L2 Commit: {str(f['intro_commit'])[:12]} · " if f.get("intro_commit") else "")
                        + f"置信度 {conf:.2f}"
                        + (f" · {str(f.get('falsify_reason') or '')[:110]}" if f.get("falsify_reason") else ""),
                        "finding_id": f["finding_id"],
                        "node_id": f["node_id"],
                    }
                )
            elif verdict == "KILLED_FP":
                events.append(
                    {
                        "id": f"fnd-{f['finding_id']}",
                        "kind": "finding_killed",
                        "severity": "neutral",
                        "ts": float(f.get("updated_at") or f.get("created_at") or now),
                        "title": f"证伪拦截误报 (KILLED) · {cwe} · {short_loc}",
                        "subtitle": str(f.get("title") or "")[:120],
                        "detail": str(f.get("falsify_reason") or "")[:140],
                        "finding_id": f["finding_id"],
                        "node_id": f["node_id"],
                    }
                )
            else:
                events.append(
                    {
                        "id": f"fnd-{f['finding_id']}",
                        "kind": "finding_candidate",
                        "severity": "warn",
                        "ts": float(f.get("updated_at") or f.get("created_at") or now),
                        "title": f"发现疑似候选 ({verdict}) · {cwe} · {short_loc}",
                        "subtitle": str(f.get("title") or "")[:120],
                        "detail": f"置信度 {conf:.2f}",
                        "finding_id": f["finding_id"],
                        "node_id": f["node_id"],
                    }
                )

        fin_ts = float((task_rec.get("finished_at") if task_rec else None) or last_ts or now)
        for idx_s, sub in enumerate(submissions_list):
            fid = sub.get("finding_id")
            l1 = sub.get("l1") or ""
            l3 = sub.get("l3") or ""
            blocked = sub.get("blocked_reason")
            if blocked:
                events.append(
                    {
                        "id": f"sub-blk-{idx_s}",
                        "kind": "submission",
                        "severity": "warn",
                        "ts": fin_ts + 0.1 + idx_s * 0.01,
                        "title": f"平台提交风控拦截 · {l3 or 'Candidate'}",
                        "subtitle": str(blocked),
                        "detail": f"候选 L1: {l1}",
                        "finding_id": fid,
                    }
                )
            else:
                is_dry = bool(result_summary and result_summary.get("dry_run"))
                events.append(
                    {
                        "id": f"sub-ok-{idx_s}",
                        "kind": "submission",
                        "severity": "info" if is_dry else "ok",
                        "ts": fin_ts + 0.1 + idx_s * 0.01,
                        "title": f"{'已生成可提交候选（人工模式）' if is_dry else '已自动提交平台'} · {l3 or 'Candidate'}",
                        "subtitle": f"L1: {l1}" + (f" · L2: {str(sub.get('l2'))[:12]}" if sub.get("l2") else ""),
                        "detail": f"onsite_score={sub.get('onsite_score')}" if sub.get("onsite_score") is not None else "",
                        "finding_id": fid,
                    }
                )

        for idx_e, ln in enumerate(clean_console_lines):
            low = ln.lower()
            if "[cooldown]" in low:
                events.append(
                    {
                        "id": f"cd-{idx_e}",
                        "kind": "submission",
                        "severity": "warn",
                        "ts": fin_ts + 0.15,
                        "title": "冷却自动等待中",
                        "subtitle": ln.split("[COOLDOWN]", 1)[-1].strip()[:180],
                        "detail": "",
                    }
                )
            elif "[error]" in low or "traceback" in low or "submissionguarderror" in low or ln.startswith("error:"):
                events.append(
                    {
                        "id": f"err-{idx_e}",
                        "kind": "error",
                        "severity": "error",
                        "ts": fin_ts + 0.2,
                        "title": "运行时异常 / 告警",
                        "subtitle": ln[:180],
                        "detail": "",
                    }
                )

        events.extend(worker_events[:12])
        events.sort(key=lambda e: float(e.get("ts") or 0.0), reverse=True)

        stage_map_status = "done" if total_nodes > 0 else ("active" if is_running else "idle")
        stage_audit_status = (
            "active"
            if (is_running and (any(w["active"] and "falsif" not in w["pattern"] for w in workers) or (total_nodes > 0 and covered_nodes < max(1, target_nodes or total_nodes))))
            else ("done" if covered_nodes > 0 else "idle")
        )
        stage_falsify_status = (
            "active"
            if (is_running and any(w["active"] and "falsif" in w["pattern"] for w in workers))
            else ("done" if (survived_cnt + killed_cnt) > 0 else ("active" if pending_cnt > 0 and is_running else "idle"))
        )
        stage_delivery_status = (
            "warn"
            if blocked_reasons
            else ("done" if (hit_tracks or submissions_list or bisected_cnt > 0) else "idle")
        )

        task_submissions = _collect_task_submissions(ws_info.ws_id, ws_dir, task_rec, result_summary=result_summary)

        # Build ranked Submittable Candidates list from all SURVIVED findings in this task
        exploration_state = load_exploration_state(ws_dir)
        zh_cache = load_zh_cache(ws_dir)
        survived_rows = [f for f in findings if f["falsify_verdict"] == "SURVIVED"]
        ranked_survived = rank_onsite_candidates(survived_rows, max_per_cluster=5, max_total=100)
        submittable_candidates: list[dict[str, Any]] = []
        for idx_c, f in enumerate(ranked_survived, start=1):
            rel_fp = str(f.get("file_path") or "").replace("\\", "/").lstrip("/")
            trig = int(f.get("trigger_line") or 0)
            exp = exploration_state.get(f["finding_id"]) or {}
            zh_tr = zh_cache.get(f["finding_id"]) or {}
            title_display = str(zh_tr.get("title") or f["title"])
            reason_display = str(zh_tr.get("falsify_reason") or f.get("falsify_reason") or "")[:180]
            submittable_candidates.append(
                {
                    "rank": idx_c,
                    "finding_id": f["finding_id"],
                    "node_id": f["node_id"],
                    "repo": f["repo"],
                    "title": title_display,
                    "severity_est": f.get("severity_est") or "MEDIUM",
                    "confidence": float(f.get("confidence") or 0.0),
                    "onsite_score": float(f.get("_onsite_score") or 0.0),
                    "l1": f"{rel_fp}:{trig}" if rel_fp and trig > 0 else "",
                    "l2": f.get("intro_commit"),
                    "l3": f.get("cwe_id"),
                    "platform_track": f.get("platform_track"),
                    "submit_attempts": int(f.get("submit_attempts") or 0),
                    "falsify_reason": reason_display,
                    "l1_solved": bool(exp.get("l1_solved") or bool(f.get("platform_track"))),
                    "l2_solved": bool(exp.get("l2_solved") or False),
                    "l3_solved": bool(exp.get("l3_solved") or False),
                    "l2_rounds": int(exp.get("l2_rounds") or 0),
                    "l2_exhausted": bool(exp.get("l2_exhausted") or False),
                    "l2_candidates": list(exp.get("l2_candidates") or []),
                    "l3_rounds": int(exp.get("l3_rounds") or 0),
                    "l3_exhausted": bool(exp.get("l3_exhausted") or False),
                    "l3_candidates": list(exp.get("l3_candidates") or []),
                }
            )

        cfg_now = _active_cfg()
        bound_game_id = cfg_dict.get("game_id") or (result_summary.get("game_id") if isinstance(result_summary, dict) else None) or cfg_now.platform.game_id
        bound_challenge_id = cfg_dict.get("challenge_id") or (result_summary.get("challenge_id") if isinstance(result_summary, dict) else None)

        return {
            "ws_id": ws_info.ws_id,
            "task_id": task_rec["task_id"] if task_rec else task_id,
            "status": "running" if is_running else (task_rec["status"] if task_rec else "completed"),
            "is_running": is_running,
            "task_meta": {
                "kind": task_rec["kind"] if task_rec else "audit",
                "repo": (task_rec.get("repo") if task_rec else None) or (repos[0] if repos else ""),
                "game_id": int(bound_game_id) if bound_game_id is not None else None,
                "challenge_id": int(bound_challenge_id) if bound_challenge_id is not None else None,
                "auto_submit": bool(cfg_dict.get("live")),
            },
            "stages": {
                "mapping": {
                    "status": stage_map_status,
                    "total_nodes": total_nodes,
                    "pre_auth_nodes": pre_auth_nodes,
                    "repos": repos,
                },
                "auditing": {
                    "status": stage_audit_status,
                    "covered_nodes": covered_nodes,
                    "target_nodes": target_nodes or total_nodes,
                    "total_calls": total_calls,
                    "total_cost_usd": total_cost_usd,
                    "wall_time_s": wall_time_s,
                    "active_workers": sum(1 for w in workers if w["active"]),
                },
                "falsifying": {
                    "status": stage_falsify_status,
                    "survived": survived_cnt,
                    "killed_fp": killed_cnt,
                    "pending": pending_cnt,
                },
                "delivery": {
                    "status": stage_delivery_status,
                    "bisected": bisected_cnt,
                    "submitted": len(task_submissions),
                    "hit_tracks": len(hit_tracks),
                    "blocked_reason": blocked_reasons[0] if blocked_reasons else None,
                    "dry_run": bool(result_summary.get("dry_run")) if isinstance(result_summary, dict) and "dry_run" in result_summary else None,
                },
            },
            "workers": workers,
            "submittable_candidates": submittable_candidates,
            "submissions": task_submissions,
            "events": events[:80],
            "raw_log_stats": {
                "total_lines": len(raw_console_lines),
                "noisy_httpx_filtered": noisy_count,
                "clean_lines": clean_console_lines[-250:],
            },
        }

    @app.get("/api/tasks/{task_id}/stream")
    async def api_task_stream(task_id: str) -> StreamingResponse:
        lp = live_procs.get(task_id)
        rec = ops.get_task(task_id)

        async def _events() -> AsyncIterator[str]:
            if lp:
                for line in list(lp.lines):
                    yield f"data: {json.dumps({'type': 'log', 'line': line}, ensure_ascii=False)}\n\n"
                if lp.process.returncode is not None:
                    cur = ops.get_task(task_id) or {}
                    yield f"data: {json.dumps({'type': 'status', 'status': cur.get('status', 'completed'), 'exit_code': cur.get('exit_code')})}\n\n"
                    return
                q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
                lp.subscribers.append(q)
                try:
                    while True:
                        ev = await q.get()
                        if ev is None:
                            break
                        yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
                finally:
                    if q in lp.subscribers:
                        lp.subscribers.remove(q)
            elif rec:
                log_file = runtime.runs_dir / rec["ws_id"] / "console.log"
                if log_file.is_file():
                    for line in log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-600:]:
                        yield f"data: {json.dumps({'type': 'log', 'line': line}, ensure_ascii=False)}\n\n"
                yield f"data: {json.dumps({'type': 'status', 'status': rec['status'], 'exit_code': rec.get('exit_code')})}\n\n"
            else:
                yield f"data: {json.dumps({'type': 'status', 'status': 'completed'})}\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    # ------------------------------------------------------------------
    # 3. Contest Arena & Human-in-the-Loop Submission Approval Gate
    # ------------------------------------------------------------------
    @app.get("/api/contest/games")
    async def api_contest_games() -> dict[str, Any]:
        cfg = _active_cfg()
        db = StateDB(cfg.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            games = await client.list_games(count=50, skip=0)
            profile = await client.whoami()
            return {
                "authenticated": True,
                "user": profile.get("userName") or profile.get("username") or profile.get("name"),
                "default_game_id": cfg.platform.game_id,
                "games": games.get("games", []),
            }
        except Exception as exc:
            return {
                "authenticated": False,
                "default_game_id": cfg.platform.game_id,
                "games": [],
                "error": str(exc)[:220],
            }
        finally:
            await client.aclose()
            db.close()

    @app.get("/api/contest/live-overview")
    async def api_contest_live_overview(
        game_id: int | None = Query(default=None),
        include_tracks: bool = Query(default=False),
        refresh: bool = Query(default=False),
        top: int = Query(default=30, ge=5, le=100),
    ) -> dict[str, Any]:
        """Return real-time contest standing, per-challenge solve progress, leaderboard,
        top-team score timelines, and live blood/score notices for the Overview dashboard.
        """
        cfg = _active_cfg()
        now = time.time()

        def _norm_ts(raw_ts: Any) -> float | None:
            if not isinstance(raw_ts, (int, float)):
                return None
            val = float(raw_ts)
            return val / 1000.0 if val > 1e12 else val

        def _downsample_points(points: list[dict[str, Any]], max_pts: int = 40) -> list[dict[str, Any]]:
            if len(points) <= max_pts:
                return [
                    {"time": _norm_ts(p.get("time")) or 0.0, "score": int(p.get("score") or 0)}
                    for p in points
                    if isinstance(p, dict)
                ]
            step = (len(points) - 1) / float(max_pts - 1)
            picked: list[dict[str, Any]] = []
            seen_idx: set[int] = set()
            for i in range(max_pts):
                idx = min(len(points) - 1, round(i * step))
                if idx in seen_idx:
                    continue
                seen_idx.add(idx)
                p = points[idx]
                if isinstance(p, dict):
                    picked.append({"time": _norm_ts(p.get("time")) or 0.0, "score": int(p.get("score") or 0)})
            return picked

        def _summarize_track_state(state: dict[str, Any], max_score: int, my_solved: bool) -> dict[str, Any]:
            tracks = state.get("tracks") or []
            tracks_total = len(tracks)
            tracks_solved = 0
            tracks_partial = 0
            levels_total = 0
            levels_solved = 0
            earned = 0
            lv_pts = {1: 5, 2: 4, 3: 1}
            for tr in tracks:
                lvs = tr.get("levels") or []
                if not lvs:
                    continue
                levels_total += len(lvs)
                solved_in_tr = 0
                for lv in lvs:
                    if str(lv.get("status") or "") == "Solved":
                        solved_in_tr += 1
                        levels_solved += 1
                        earned += lv_pts.get(int(lv.get("level") or 0), 0)
                if solved_in_tr == len(lvs):
                    tracks_solved += 1
                elif solved_in_tr > 0:
                    tracks_partial += 1
            if tracks_total == 0 and my_solved:
                earned = max_score
            cooldown = state.get("cooldown")
            cooldown_active = isinstance(cooldown, dict) and _parse_timestamp_is_future(cooldown.get("cooldownUntil"))
            lock = state.get("challengeLock")
            locked = bool(state.get("challengeLocked")) or (isinstance(lock, dict) and bool(lock.get("isLocked")))
            return {
                "tracks_loaded": True,
                "tracks_total": tracks_total,
                "tracks_solved": tracks_solved,
                "tracks_partial": tracks_partial,
                "levels_total": levels_total,
                "levels_solved": levels_solved,
                "earned_score": min(earned, max_score) if max_score > 0 else earned,
                "cooldown_active": cooldown_active,
                "locked": locked,
            }

        def _apply_tracks_overlay(payload: dict[str, Any], gid_key: int) -> dict[str, Any]:
            cached_tracks = challenge_tracks_cache.get(gid_key)
            if not cached_tracks:
                return payload
            track_ts, track_map = cached_tracks
            out = dict(payload)
            chs_out: list[dict[str, Any]] = []
            tot_tracks = 0
            sol_tracks = 0
            par_tracks = 0
            tot_levels = 0
            sol_levels = 0
            for ch in payload.get("challenges") or []:
                cid = int(ch["id"])
                if cid in track_map:
                    tr_info = track_map[cid]
                    merged = {**ch, **tr_info}
                    tot_tracks += int(tr_info["tracks_total"])
                    sol_tracks += int(tr_info["tracks_solved"])
                    par_tracks += int(tr_info["tracks_partial"])
                    tot_levels += int(tr_info["levels_total"])
                    sol_levels += int(tr_info["levels_solved"])
                    chs_out.append(merged)
                else:
                    chs_out.append(ch)
            out["challenges"] = chs_out
            out["tracks_hydrated"] = bool(track_map)
            out["tracks_updated_at"] = track_ts
            out["track_summary"] = {
                "tracks_total": tot_tracks,
                "tracks_solved": sol_tracks,
                "tracks_partial": par_tracks,
                "levels_total": tot_levels,
                "levels_solved": sol_levels,
            }
            return out

        db = StateDB(cfg.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            # Resolve target game_id if cached and not forcing refresh
            target_gid = game_id if game_id is not None else cfg.platform.game_id
            cached_base = contest_overview_cache.get(target_gid) if target_gid is not None else None
            if cached_base and not refresh and (now - cached_base[0]) < 15.0:
                base_payload = cached_base[1]
                gid = int(base_payload["game_id"])
                if include_tracks:
                    tr_cached = challenge_tracks_cache.get(gid)
                    if not tr_cached or (now - tr_cached[0]) > 120.0:
                        sem = asyncio.Semaphore(4)

                        async def _fetch_tr(ch_row: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
                            cid = int(ch_row["id"])
                            async with sem:
                                try:
                                    st = await client.get_challenge_status(gid, cid)
                                    return cid, _summarize_track_state(
                                        st, int(ch_row.get("score") or 0), bool(ch_row.get("my_solved"))
                                    )
                                except Exception:
                                    return cid, None

                        tr_pairs = await asyncio.gather(*(_fetch_tr(c) for c in base_payload.get("challenges") or []))
                        tr_map = {cid: info for cid, info in tr_pairs if info is not None}
                        if tr_map:
                            challenge_tracks_cache[gid] = (time.time(), tr_map)
                return _apply_tracks_overlay(base_payload, gid)

            games_resp = await client.list_games(count=50, skip=0)
            games_list = games_resp.get("games") or []
            if not games_list:
                return {
                    "authenticated": True,
                    "games": [],
                    "game_id": None,
                    "leaderboard": [],
                    "challenges": [],
                    "timelines": [],
                    "events": [],
                    "error": "No visible contests found.",
                }

            gid = target_gid if any(int(g.get("id") or -1) == target_gid for g in games_list) else int(games_list[0]["id"])
            active_game = next((g for g in games_list if int(g.get("id") or -1) == gid), games_list[0])

            details_task = client.get_game_details(gid)
            sb_task = client.get_scoreboard(gid)
            notices_task = client.get_notices(gid)
            details, sb, notices = await asyncio.gather(details_task, sb_task, notices_task, return_exceptions=True)

            if isinstance(details, Exception):
                raise details
            if isinstance(sb, Exception):
                sb = {}
            if isinstance(notices, Exception):
                notices = []

            rank_obj = details.get("rank") if isinstance(details.get("rank"), dict) else {}
            my_team_id = rank_obj.get("id")
            my_solved_map: dict[int, dict[str, Any]] = {}
            for sc in rank_obj.get("solvedChallenges") or []:
                if isinstance(sc, dict) and sc.get("id") is not None:
                    my_solved_map[int(sc["id"])] = sc

            # Merge scoreboard challenge bloods + details challenges
            sb_ch_map: dict[int, dict[str, Any]] = {}
            sb_raw_ch = sb.get("challenges") if isinstance(sb, dict) else None
            if isinstance(sb_raw_ch, dict):
                for _cat, ch_items in sb_raw_ch.items():
                    for ch_item in ch_items or []:
                        if isinstance(ch_item, dict) and ch_item.get("id") is not None:
                            sb_ch_map[int(ch_item["id"])] = ch_item
            elif isinstance(sb_raw_ch, list):
                for ch_item in sb_raw_ch:
                    if isinstance(ch_item, dict) and ch_item.get("id") is not None:
                        sb_ch_map[int(ch_item["id"])] = ch_item

            challenges_out: list[dict[str, Any]] = []
            max_nday_score = 0
            for ch in details.get("challenges") or []:
                cid = int(ch["id"])
                ch_score = int(ch.get("score") or 0)
                max_nday_score += ch_score
                sb_ch = sb_ch_map.get(cid) or {}
                bloods = sb_ch.get("bloods") if isinstance(sb_ch.get("bloods"), list) else []
                first_blood_team = bloods[0].get("name") if bloods and isinstance(bloods[0], dict) else None
                my_sc = my_solved_map.get(cid)
                target = _infer_repo_target(cfg, ch)
                local_ready = False
                if target is not None:
                    rp = cfg.resolve_repo_path(target.name)
                    if target.rel_path and not rp.exists():
                        rp = cfg.ohos_source_root / target.rel_path
                    local_ready = rp.exists()
                challenges_out.append(
                    {
                        "id": cid,
                        "title": ch.get("title") or f"Challenge #{cid}",
                        "category": ch.get("category") or "Pwn",
                        "repository": ch.get("repository"),
                        "score": ch_score,
                        "global_solved": int(sb_ch.get("solved") if sb_ch.get("solved") is not None else (ch.get("solved") or 0)),
                        "first_blood_team": first_blood_team,
                        "my_solved": my_sc is not None,
                        "my_blood_type": my_sc.get("type") if my_sc else None,
                        "my_solved_by": my_sc.get("userName") if my_sc else None,
                        "my_solved_at": _norm_ts(my_sc.get("time")) if my_sc else None,
                        "local_repo": target.name if target else None,
                        "local_subdir": target.subdir if target else None,
                        "local_archetype": target.archetype if target else None,
                        "local_source_ready": local_ready,
                        "tracks_loaded": False,
                        "tracks_total": 0,
                        "tracks_solved": 0,
                        "tracks_partial": 0,
                        "levels_total": 0,
                        "levels_solved": 0,
                        "earned_score": None,
                        "cooldown_active": False,
                        "locked": False,
                    }
                )

            # Build Leaderboard rows & gap analysis
            raw_items = sb.get("items") if isinstance(sb, dict) and isinstance(sb.get("items"), list) else []
            total_teams = len(raw_items)

            def _to_lb_row(item: dict[str, Any]) -> dict[str, Any]:
                solved_list = item.get("solvedChallenges") or []
                fb = sum(1 for s in solved_list if isinstance(s, dict) and s.get("type") == "FirstBlood")
                sb_cnt = sum(1 for s in solved_list if isinstance(s, dict) and s.get("type") == "SecondBlood")
                tb = sum(1 for s in solved_list if isinstance(s, dict) and s.get("type") == "ThirdBlood")
                return {
                    "rank": int(item.get("rank") or 0),
                    "id": item.get("id"),
                    "name": item.get("name") or "Unknown",
                    "score": int(item.get("score") or 0),
                    "zero_day_score": int(item.get("zeroDayScore") or 0),
                    "solved_count": len(solved_list),
                    "first_bloods": fb,
                    "second_bloods": sb_cnt,
                    "third_bloods": tb,
                    "last_submission_time": _norm_ts(item.get("lastSubmissionTime")),
                    "is_me": my_team_id is not None and item.get("id") == my_team_id,
                }

            leaderboard: list[dict[str, Any]] = [_to_lb_row(it) for it in raw_items[:top] if isinstance(it, dict)]
            my_lb_idx = next(
                (i for i, it in enumerate(raw_items) if isinstance(it, dict) and my_team_id is not None and it.get("id") == my_team_id),
                None,
            )
            if my_lb_idx is not None and my_lb_idx >= top:
                leaderboard.append(_to_lb_row(raw_items[my_lb_idx]))

            my_bloods = {"first": 0, "second": 0, "third": 0}
            for sc in rank_obj.get("solvedChallenges") or []:
                if not isinstance(sc, dict):
                    continue
                if sc.get("type") == "FirstBlood":
                    my_bloods["first"] += 1
                elif sc.get("type") == "SecondBlood":
                    my_bloods["second"] += 1
                elif sc.get("type") == "ThirdBlood":
                    my_bloods["third"] += 1

            my_score = int(rank_obj.get("score") or details.get("ndayScore") or 0)
            gap_to_prev: int | None = None
            prev_team_name: str | None = None
            if my_lb_idx is not None and my_lb_idx > 0:
                prev_team = raw_items[my_lb_idx - 1]
                gap_to_prev = max(0, int(prev_team.get("score") or 0) - my_score)
                prev_team_name = prev_team.get("name")
            gap_to_first: int | None = None
            first_team_name: str | None = None
            if raw_items:
                gap_to_first = max(0, int(raw_items[0].get("score") or 0) - my_score)
                first_team_name = raw_items[0].get("name")

            my_team = {
                "id": my_team_id,
                "name": rank_obj.get("name"),
                "rank": rank_obj.get("rank"),
                "total_teams": total_teams,
                "score": my_score,
                "nday_score": int(details.get("ndayScore") or my_score),
                "zero_day_score": int(rank_obj.get("zeroDayScore") or 0),
                "max_nday_score": max_nday_score,
                "can_submit_zeroday": bool(details.get("canSubmitZeroDay")),
                "zeroday_req": int(details.get("zeroDayNdayScoreRequirement") or 0),
                "solved_challenges": len(my_solved_map),
                "total_challenges": len(challenges_out),
                "gap_to_prev": gap_to_prev,
                "prev_team_name": prev_team_name,
                "gap_to_first": gap_to_first,
                "first_team_name": first_team_name,
                "last_submission_time": _norm_ts(rank_obj.get("lastSubmissionTime")),
                "bloods": my_bloods,
            }

            # Downsample top team score timelines for SVG chart
            timelines_out: list[dict[str, Any]] = []
            raw_tl = sb.get("timelines") if isinstance(sb, dict) else None
            if isinstance(raw_tl, list) and raw_tl and isinstance(raw_tl[0], dict):
                tl_teams = raw_tl[0].get("teams") or []
                for idx_t, tm in enumerate(tl_teams[:8]):
                    if not isinstance(tm, dict):
                        continue
                    timelines_out.append(
                        {
                            "id": tm.get("id"),
                            "name": tm.get("name") or f"Team #{idx_t + 1}",
                            "is_me": my_team_id is not None and tm.get("id") == my_team_id,
                            "points": _downsample_points(tm.get("items") or [], max_pts=36),
                        }
                    )

            # Deduplicate & compact live blood/score notices
            events_out: list[dict[str, Any]] = []
            last_sig: tuple[str, str, str] | None = None
            last_ev_ts: float = 0.0
            sorted_notices = sorted(
                [n for n in notices if isinstance(n, dict)],
                key=lambda x: float(x.get("time") or 0),
                reverse=True,
            )
            for n in sorted_notices:
                ntype = str(n.get("type") or "Normal")
                vals = [str(v) for v in (n.get("values") or [])]
                ev_ts = _norm_ts(n.get("time")) or 0.0
                if ntype in {"FirstBlood", "SecondBlood", "ThirdBlood"}:
                    team_nm = vals[0] if len(vals) > 0 else "?"
                    ch_nm = vals[1] if len(vals) > 1 else "?"
                    sig = (ntype, team_nm, ch_nm)
                    if sig == last_sig and abs(last_ev_ts - ev_ts) < 60.0:
                        continue
                    last_sig = sig
                    last_ev_ts = ev_ts
                    events_out.append(
                        {"id": n.get("id"), "type": ntype, "time": ev_ts, "team": team_nm, "target": ch_nm, "detail": ""}
                    )
                elif ntype == "ScoreAdjustment":
                    team_nm = vals[0] if len(vals) > 0 else "?"
                    delta = vals[1] if len(vals) > 1 else ""
                    reason = (vals[2] if len(vals) > 2 else "").replace("\n", " · ")
                    events_out.append(
                        {"id": n.get("id"), "type": ntype, "time": ev_ts, "team": team_nm, "target": delta, "detail": reason[:140]}
                    )
                if len(events_out) >= 25:
                    break

            base_payload: dict[str, Any] = {
                "authenticated": True,
                "game_id": gid,
                "game_title": active_game.get("title") or f"Contest #{gid}",
                "game_state": active_game.get("state") or "running",
                "games": games_list,
                "updated_at": time.time(),
                "scoreboard_updated_at": _norm_ts(sb.get("updateTimeUtc")) if isinstance(sb, dict) else None,
                "my_team": my_team,
                "leaderboard": leaderboard,
                "timelines": timelines_out,
                "challenges": challenges_out,
                "events": events_out,
                "tracks_hydrated": False,
                "tracks_updated_at": None,
                "track_summary": None,
            }
            contest_overview_cache[gid] = (time.time(), base_payload)

            if include_tracks:
                tr_cached = challenge_tracks_cache.get(gid)
                if refresh or not tr_cached or (time.time() - tr_cached[0]) > 120.0:
                    sem = asyncio.Semaphore(4)

                    async def _fetch_tr2(ch_row: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
                        cid = int(ch_row["id"])
                        async with sem:
                            try:
                                st = await client.get_challenge_status(gid, cid)
                                return cid, _summarize_track_state(
                                    st, int(ch_row.get("score") or 0), bool(ch_row.get("my_solved"))
                                )
                            except Exception:
                                return cid, None

                    tr_pairs = await asyncio.gather(*(_fetch_tr2(c) for c in challenges_out))
                    tr_map = {cid: info for cid, info in tr_pairs if info is not None}
                    if tr_map:
                        challenge_tracks_cache[gid] = (time.time(), tr_map)

            return _apply_tracks_overlay(base_payload, gid)
        except Exception as exc:
            return {
                "authenticated": False,
                "game_id": game_id or cfg.platform.game_id,
                "games": [],
                "leaderboard": [],
                "challenges": [],
                "timelines": [],
                "events": [],
                "error": str(exc)[:220],
            }
        finally:
            await client.aclose()
            db.close()

    @app.get("/api/contest/{game_id}/challenges")
    async def api_contest_challenges(game_id: int) -> dict[str, Any]:
        cfg = _active_cfg()
        db = StateDB(cfg.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            details = await client.get_game_details(game_id)
            raw_challenges = details.get("challenges") or []
            enriched: list[dict[str, Any]] = []
            for ch in raw_challenges:
                target = _infer_repo_target(cfg, ch)
                local_ready = False
                if target is not None:
                    rp = cfg.resolve_repo_path(target.name)
                    if target.rel_path and not rp.exists():
                        rp = cfg.ohos_source_root / target.rel_path
                    local_ready = rp.exists()
                enriched.append(
                    {
                        **ch,
                        "local_repo": target.name if target else None,
                        "local_subdir": target.subdir if target else None,
                        "local_archetype": target.archetype if target else None,
                        "local_source_ready": local_ready,
                    }
                )
            return {
                "game_id": game_id,
                "can_submit_zeroday": details.get("canSubmitZeroDay", False),
                "total": len(enriched),
                "challenges": enriched,
            }
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Platform query failed: {exc}") from exc
        finally:
            await client.aclose()
            db.close()

    @app.get("/api/contest/{game_id}/challenges/{challenge_id}")
    async def api_contest_challenge_detail(game_id: int, challenge_id: int) -> dict[str, Any]:
        cfg = _active_cfg()
        db = StateDB(cfg.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            state = await client.get_challenge_status(game_id, challenge_id)
            return {"game_id": game_id, "challenge_id": challenge_id, "state": state}
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Challenge query failed: {exc}") from exc
        finally:
            await client.aclose()
            db.close()

    @app.get("/api/approvals")
    def api_list_approvals(status: str = Query(default="ALL")) -> dict[str, Any]:
        return {"approvals": ops.list_approvals(status=status)}

    @app.post("/api/approvals")
    def api_create_approval(req: ApprovalCreateRequest) -> dict[str, Any]:
        ws = runtime.get_workspace(req.ws_id)
        conn = runtime._connect_ro(ws.db_path)
        try:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (req.finding_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Finding {req.finding_id} not found.")
            f = dict(row)
        finally:
            conn.close()

        item = ops.enqueue_approval(
            ws_id=req.ws_id,
            finding_id=req.finding_id,
            repo=f["repo"],
            game_id=req.game_id,
            challenge_id=req.challenge_id,
            level=req.level,
            answer=req.answer.strip(),
            title=f["title"],
            cwe_id=f.get("cwe_id"),
            confidence=float(f.get("confidence") or 0.5),
            track_id=req.track_id or f.get("platform_track"),
        )
        ops.log_activity(
            category="approval",
            severity="warn",
            title=f"Queued L{req.level} submission for approval",
            detail=f"Challenge #{req.challenge_id} · {req.answer} ({f['finding_id']})",
            ref_id=item["approval_id"],
        )
        return item

    @app.post("/api/approvals/{approval_id}/approve")
    async def api_approve_submission(approval_id: str, body: ApprovalDecisionRequest) -> dict[str, Any]:
        rec = ops.get_approval(approval_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Approval record not found.")
        if rec["status"] not in {"PENDING", "FAILED"}:
            return rec

        ws = runtime.get_workspace(rec["ws_id"])
        cfg = _active_cfg()
        db = StateDB(ws.db_path)
        client = CompetitionPlatformClient(cfg, db)
        try:
            result = await client.submit_level(
                game_id=int(rec["game_id"]),
                challenge_id=int(rec["challenge_id"]),
                finding_id=str(rec["finding_id"]),
                level=int(rec["level"]),
                answer=str(rec["answer"]),
                track_id_override=rec.get("track_id"),
                dry_run=body.dry_run,
                poll=not body.dry_run,
            )
            status = "APPROVED" if body.dry_run else "SUBMITTED"
            updated = ops.update_approval(approval_id, status=status, response=result)
            ops.log_activity(
                category="platform",
                severity="ok",
                title=f"{'Dry-run' if body.dry_run else 'Submitted'} L{rec['level']} for #{rec['challenge_id']}",
                detail=f"{rec['answer']} -> {str(result.get('polledStatus') or result.get('message') or 'OK')[:120]}",
                ref_id=approval_id,
            )
            return updated or rec
        except (SubmissionGuardError, Exception) as exc:
            updated = ops.update_approval(approval_id, status="FAILED", response={"error": str(exc)})
            ops.log_activity(
                category="platform",
                severity="error",
                title=f"Submission blocked/failed ({approval_id})",
                detail=str(exc)[:180],
                ref_id=approval_id,
            )
            return updated or rec
        finally:
            await client.aclose()
            db.close()

    @app.post("/api/approvals/{approval_id}/reject")
    def api_reject_submission(approval_id: str) -> dict[str, Any]:
        rec = ops.get_approval(approval_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Approval record not found.")
        updated = ops.update_approval(approval_id, status="REJECTED", response={"reason": "Rejected by operator"})
        ops.log_activity(
            category="approval",
            severity="info",
            title=f"Rejected L{rec['level']} candidate ({rec['finding_id']})",
            detail=rec["answer"],
            ref_id=approval_id,
        )
        return updated or rec

    # ------------------------------------------------------------------
    # 4. Repository Assets Inventory & Multi-Source Profile Switcher
    # ------------------------------------------------------------------
    def _infer_repo_arch(name: str) -> str:
        low = name.lower()
        if "ets_runtime" in low or "ecmascript" in low or "arkcompiler" in low:
            return "ENGINE_SUBDIR"
        if "dsoftbus" in low or "netmanager" in low or "wifi" in low:
            return "DSOFTBUS_NET"
        if any(k in low for k in ("player", "image", "media", "audio", "camera", "video", "av_codec")):
            return "MEDIA_PARSER"
        return "SA_IPC"

    def _profiles_file() -> Path:
        base_dir = runtime.config_path.parent if runtime.config_path else runtime.runs_dir
        return base_dir / "source_profiles.json"

    def _load_source_profiles(cfg: Any) -> list[dict[str, Any]]:
        pfile = _profiles_file()
        saved: list[dict[str, Any]] = []
        if pfile.is_file():
            try:
                raw = json.loads(pfile.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    saved = [x for x in raw if isinstance(x, dict) and x.get("ohos_source_root")]
            except Exception:
                saved = []

        by_path: dict[str, dict[str, Any]] = {}
        for item in saved:
            norm = str(Path(str(item["ohos_source_root"])).expanduser())
            by_path[norm] = {
                "id": str(item.get("id") or f"prof-{abs(hash(norm)) % 100000:05d}"),
                "label": str(item.get("label") or Path(norm).name or norm),
                "ohos_source_root": norm,
                "sepolicy_root": str(item.get("sepolicy_root") or ""),
                "release_tag": str(item.get("release_tag") or ""),
            }

        # Ensure current active ohos_source_root is always present
        cur_root = str(cfg.ohos_source_root)
        if cur_root not in by_path:
            by_path[cur_root] = {
                "id": f"prof-{abs(hash(cur_root)) % 100000:05d}",
                "label": cfg.ohos_source_root.name or cur_root,
                "ohos_source_root": cur_root,
                "sepolicy_root": str(cfg.sepolicy_root),
                "release_tag": str(cfg.release_tag),
            }

        # Auto-discover sibling OpenHarmony baseline directories (e.g. v7.0-Release next to v6.0-Release)
        parent = cfg.ohos_source_root.parent
        if parent.is_dir():
            try:
                for sib in sorted(parent.iterdir(), key=lambda x: x.name.lower()):
                    if not sib.is_dir() or sib.name.startswith("."):
                        continue
                    s_str = str(sib)
                    if s_str in by_path:
                        continue
                    has_sub_repos = any(
                        (c / ".git").exists()
                        for c in list(sib.iterdir())[:20]
                        if c.is_dir() and not c.name.startswith(".")
                    )
                    if has_sub_repos:
                        sep = sib / "security_selinux_adapter"
                        tag_guess = f"OpenHarmony-{sib.name}" if sib.name.startswith("v") else ""
                        by_path[s_str] = {
                            "id": f"prof-{abs(hash(s_str)) % 100000:05d}",
                            "label": sib.name,
                            "ohos_source_root": s_str,
                            "sepolicy_root": str(sep) if sep.is_dir() else "",
                            "release_tag": tag_guess,
                        }
            except Exception:
                pass

        out: list[dict[str, Any]] = []
        for norm, p in by_path.items():
            rp = Path(norm)
            exists = rp.is_dir()
            repo_cnt = 0
            if exists:
                try:
                    repo_cnt = sum(
                        1
                        for c in rp.iterdir()
                        if c.is_dir()
                        and not c.name.startswith(".")
                        and c.name != "security_selinux_adapter"
                        and (c / ".git").exists()
                    )
                except Exception:
                    repo_cnt = 0
            out.append(
                {
                    **p,
                    "exists": exists,
                    "active": norm == cur_root,
                    "repo_count": repo_cnt,
                }
            )
        out.sort(key=lambda x: (0 if x["active"] else 1, x["label"].lower()))
        return out

    def _save_source_profiles(profiles: list[dict[str, Any]]) -> None:
        pfile = _profiles_file()
        clean = [
            {
                "id": p["id"],
                "label": p["label"],
                "ohos_source_root": p["ohos_source_root"],
                "sepolicy_root": p.get("sepolicy_root", ""),
                "release_tag": p.get("release_tag", ""),
            }
            for p in profiles
        ]
        pfile.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")

    @app.get("/api/repos")
    def api_repos(ws: str | None = Query(default=None)) -> dict[str, Any]:
        cfg = _active_cfg()
        cov_by_repo: dict[str, dict[str, Any]] = {}
        try:
            info = runtime.get_workspace(ws)
            db = StateDB(info.db_path)
            try:
                for row in db.get_coverage_summary():
                    cov_by_repo[row["repo"]] = row
            finally:
                db.close()
        except Exception:
            pass

        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for r in cfg.repos:
            seen.add(r.name)
            p = cfg.resolve_repo_path(r.name)
            exists = p.exists()
            git_p, git_source = resolve_existing_git_repo(cfg, r.name)
            cov = cov_by_repo.get(r.name, {})
            items.append(
                {
                    "name": r.name,
                    "rel_path": r.rel_path,
                    "subdir": r.subdir,
                    "archetype": r.archetype,
                    "baseline_ref": r.baseline_ref or cfg.release_tag,
                    "registered": True,
                    "source_exists": exists,
                    "has_git": git_p is not None,
                    "git_source": git_source,
                    "git_head": _git_short_head(git_p) if git_p else None,
                    "nodes_total": int(cov.get("total", 0)),
                    "nodes_covered": int(cov.get("covered", 0)),
                    "pre_auth_nodes": int(cov.get("pre_auth_nodes", 0)),
                    "survived": int(cov.get("confirmed", 0)),
                    "falsified": int(cov.get("falsified", 0)),
                }
            )

        # Include any unregistered directories on disk under ohos_source_root so users can toggle them in/out freely
        skip_names = {".git", ".repo", "out", "prebuilts", "third_party", "test", "docs", "build", "security_selinux_adapter"}
        if cfg.ohos_source_root.is_dir():
            try:
                for d in sorted(cfg.ohos_source_root.iterdir(), key=lambda x: x.name.lower()):
                    if not d.is_dir() or d.name.startswith(".") or d.name in skip_names or d.name in seen:
                        continue
                    if (d / ".git").exists():
                        seen.add(d.name)
                        cov = cov_by_repo.get(d.name, {})
                        items.append(
                            {
                                "name": d.name,
                                "rel_path": d.name,
                                "subdir": None,
                                "archetype": _infer_repo_arch(d.name),
                                "baseline_ref": cfg.release_tag,
                                "registered": False,
                                "source_exists": True,
                                "has_git": True,
                                "git_source": "inline",
                                "git_head": _git_short_head(d),
                                "nodes_total": int(cov.get("total", 0)),
                                "nodes_covered": int(cov.get("covered", 0)),
                                "pre_auth_nodes": int(cov.get("pre_auth_nodes", 0)),
                                "survived": int(cov.get("confirmed", 0)),
                                "falsified": int(cov.get("falsified", 0)),
                            }
                        )
            except Exception:
                pass

        # Include any repos present in active workspace DB even if not listed in config.yaml
        for rname, cov in cov_by_repo.items():
            if rname in seen:
                continue
            p = runtime.resolve_source_root(runtime.get_workspace(ws), rname)
            items.append(
                {
                    "name": rname,
                    "rel_path": rname,
                    "subdir": None,
                    "archetype": "AUTO",
                    "baseline_ref": cfg.release_tag,
                    "registered": False,
                    "source_exists": bool(p and p.exists()),
                    "git_head": _git_short_head(p) if p else None,
                    "nodes_total": int(cov.get("total", 0)),
                    "nodes_covered": int(cov.get("covered", 0)),
                    "pre_auth_nodes": int(cov.get("pre_auth_nodes", 0)),
                    "survived": int(cov.get("confirmed", 0)),
                    "falsified": int(cov.get("falsified", 0)),
                }
            )

        return {
            "ohos_source_root": str(cfg.ohos_source_root),
            "ohos_source_exists": cfg.ohos_source_root.exists(),
            "sepolicy_root": str(cfg.sepolicy_root),
            "sepolicy_exists": cfg.sepolicy_root.exists(),
            "release_tag": str(cfg.release_tag),
            "profiles": _load_source_profiles(cfg),
            "repos": items,
        }

    @app.post("/api/repos/source-root")
    def api_update_source_root(req: SourceRootConfigRequest, ws: str | None = Query(default=None)) -> dict[str, Any]:
        """Switch or add an ohos_source_root profile, auto-scan repositories, save config.yaml."""
        root_path = Path(req.ohos_source_root.strip()).expanduser()
        if not root_path.exists() or not root_path.is_dir():
            raise HTTPException(status_code=400, detail=f"源码目录不存在或不是有效文件夹: {root_path}")

        _infer_arch = _infer_repo_arch

        # Auto-detect sepolicy_root
        sepolicy_path: Path | None = None
        if req.sepolicy_root and req.sepolicy_root.strip():
            sepolicy_path = Path(req.sepolicy_root.strip()).expanduser()
        else:
            for cand in (
                root_path / "security_selinux_adapter",
                root_path / "base" / "security" / "selinux_adapter",
            ):
                if cand.is_dir():
                    sepolicy_path = cand
                    break
            if sepolicy_path is None:
                sepolicy_path = root_path / "security_selinux_adapter"

        # Scan top-level git repos or code directories; fallback to OpenHarmony subsystem layout
        discovered: list[dict[str, Any]] = []
        skip_names = {".git", ".repo", "out", "prebuilts", "third_party", "test", "docs", "build", "security_selinux_adapter"}
        top_dirs = sorted(
            [p for p in root_path.iterdir() if p.is_dir() and not p.name.startswith(".") and p.name not in skip_names],
            key=lambda p: p.name.lower(),
        )
        subsystem_roots = {"foundation", "base", "arkcompiler", "drivers", "domains", "developtools"}
        looks_like_full_ohos = any((root_path / s).is_dir() for s in ("foundation", "base")) and not any(
            (p / ".git").exists() for p in top_dirs[:10]
        )

        if looks_like_full_ohos:
            for sub in subsystem_roots:
                sdir = root_path / sub
                if not sdir.is_dir():
                    continue
                if sub in ("arkcompiler", "drivers"):
                    for child in sorted(sdir.iterdir(), key=lambda p: p.name.lower()):
                        if child.is_dir() and not child.name.startswith("."):
                            rel = child.relative_to(root_path).as_posix()
                            rname = f"{sub}_{child.name}"
                            discovered.append({"name": rname, "rel_path": rel, "archetype": _infer_arch(rname)})
                else:
                    for group in sorted(sdir.iterdir(), key=lambda p: p.name.lower()):
                        if not group.is_dir() or group.name.startswith("."):
                            continue
                        for child in sorted(group.iterdir(), key=lambda p: p.name.lower()):
                            if not child.is_dir() or child.name.startswith(".") or child.name == "selinux_adapter":
                                continue
                            rel = child.relative_to(root_path).as_posix()
                            rname = f"{group.name}_{child.name}"
                            discovered.append({"name": rname, "rel_path": rel, "archetype": _infer_arch(rname)})
        else:
            for d in top_dirs:
                has_git = (d / ".git").exists()
                has_code = has_git or any(
                    True
                    for f in d.rglob("*")
                    if f.is_file() and f.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".idl", ".gn"}
                )
                if has_code:
                    discovered.append({"name": d.name, "rel_path": d.name, "archetype": _infer_arch(d.name)})

        target_cfg = runtime.config_path
        if not target_cfg or target_cfg.name == "config.example.yaml":
            target_cfg = runtime.project_root / "config.yaml"
        existing: dict[str, Any] = {}
        if target_cfg.is_file():
            try:
                existing = yaml.safe_load(target_cfg.read_text(encoding="utf-8")) or {}
            except Exception:
                existing = {}

        prev_by_name = {
            str(r.get("name")): dict(r)
            for r in (existing.get("repos") or [])
            if isinstance(r, dict) and r.get("name")
        }
        merged_repos: list[dict[str, Any]] = []
        for item in discovered:
            prev = prev_by_name.get(item["name"], {})
            merged = {
                **prev,
                "name": item["name"],
                "rel_path": item["rel_path"],
                "archetype": prev.get("archetype") or item["archetype"],
            }
            merged_repos.append(merged)

        existing["ohos_source_root"] = str(root_path)
        existing["sepolicy_root"] = str(sepolicy_path)
        if req.release_tag and req.release_tag.strip():
            existing["release_tag"] = req.release_tag.strip()
        elif root_path.name.startswith("v") and "Release" in root_path.name:
            existing["release_tag"] = f"OpenHarmony-{root_path.name}"
        if merged_repos:
            existing["repos"] = merged_repos

        tmp_cfg = target_cfg.with_suffix(".yaml.tmp")
        tmp_cfg.write_text(yaml.safe_dump(existing, allow_unicode=True, sort_keys=False), encoding="utf-8")
        tmp_cfg.replace(target_cfg)
        runtime.config_path = target_cfg
        runtime.cfg = runtime._try_load_config(target_cfg)

        # Save / update this source root in persistent profiles list
        profiles = _load_source_profiles(_active_cfg())
        norm_root = str(root_path)
        found_p = False
        for p in profiles:
            if p["ohos_source_root"] == norm_root:
                if req.label and req.label.strip():
                    p["label"] = req.label.strip()
                p["sepolicy_root"] = str(sepolicy_path)
                p["release_tag"] = str(existing.get("release_tag") or "")
                found_p = True
                break
        if not found_p:
            profiles.append(
                {
                    "id": f"prof-{abs(hash(norm_root)) % 100000:05d}",
                    "label": (req.label or "").strip() or root_path.name or norm_root,
                    "ohos_source_root": norm_root,
                    "sepolicy_root": str(sepolicy_path),
                    "release_tag": str(existing.get("release_tag") or ""),
                }
            )
        _save_source_profiles(profiles)

        ops.log_activity(
            category="repos",
            severity="ok",
            title=f"已切换代码仓目录并解析 {len(merged_repos)} 个仓库",
            detail=str(root_path),
            ref_id="repos",
        )
        refreshed = api_repos(ws=ws)
        return {**refreshed, "ok": True, "discovered_count": len(merged_repos)}

    @app.delete("/api/repos/profiles/{profile_id}")
    def api_delete_source_profile(profile_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        cfg = _active_cfg()
        profiles = _load_source_profiles(cfg)
        kept = [p for p in profiles if p["id"] != profile_id or p["active"]]
        _save_source_profiles(kept)
        return api_repos(ws=ws)

    @app.post("/api/repos/manage")
    def api_manage_repo(req: RepoManageRequest, ws: str | None = Query(default=None)) -> dict[str, Any]:
        """Add or remove/disable a repository entry in config.yaml and reload immediately."""
        target_cfg = runtime.config_path
        if not target_cfg or target_cfg.name == "config.example.yaml":
            target_cfg = runtime.project_root / "config.yaml"
        existing: dict[str, Any] = {}
        if target_cfg.is_file():
            try:
                existing = yaml.safe_load(target_cfg.read_text(encoding="utf-8")) or {}
            except Exception:
                existing = {}

        repos_list = [dict(r) for r in (existing.get("repos") or []) if isinstance(r, dict) and r.get("name")]
        name = req.name.strip()
        if req.action == "remove":
            repos_list = [r for r in repos_list if str(r.get("name")) != name]
            msg = f"已从启用列表移除代码仓：{name}"
        else:
            rel_path = (req.rel_path or name).strip()
            entry: dict[str, Any] = {
                "name": name,
                "rel_path": rel_path,
                "archetype": req.archetype.strip() or _infer_repo_arch(name),
            }
            if req.subdir and req.subdir.strip():
                entry["subdir"] = req.subdir.strip()
            if req.baseline_ref and req.baseline_ref.strip():
                entry["baseline_ref"] = req.baseline_ref.strip()
            replaced = False
            for idx, r in enumerate(repos_list):
                if str(r.get("name")) == name:
                    repos_list[idx] = {**r, **entry}
                    replaced = True
                    break
            if not replaced:
                repos_list.append(entry)
            msg = f"已添加并启用代码仓：{name} ({rel_path})"

        existing["repos"] = repos_list
        tmp_cfg = target_cfg.with_suffix(".yaml.tmp")
        tmp_cfg.write_text(yaml.safe_dump(existing, allow_unicode=True, sort_keys=False), encoding="utf-8")
        tmp_cfg.replace(target_cfg)
        runtime.config_path = target_cfg
        runtime.cfg = runtime._try_load_config(target_cfg)

        ops.log_activity(category="repos", severity="info", title=msg, detail=str(existing.get("ohos_source_root") or ""), ref_id=name)
        refreshed = api_repos(ws=ws)
        return {**refreshed, "ok": True, "message": msg}

    @app.post("/api/repos/hydrate-git")
    async def api_hydrate_repo_git(
        req: HydrateRepoGitRequest,
        ws: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Manually hydrate full `.git` history for a gitless tarball repo into `.arkhound_git_cache/`."""
        cfg = _active_cfg()
        repo_name = req.repo.strip()
        rel_path = None
        for r in cfg.repos:
            if r.name == repo_name:
                rel_path = r.rel_path
                break

        res = await asyncio.to_thread(
            hydrate_repo_git,
            cfg,
            repo_name,
            rel_path=rel_path,
            remote_url=req.remote_url,
            force=req.force,
        )

        # Persist git_repo_path into config.yaml when the repo is registered & hydrated into cache
        if res.ok and res.git_repo_path and res.source_kind == "hydrated_cache":
            target_cfg = runtime.config_path
            if target_cfg and target_cfg.is_file() and target_cfg.name != "config.example.yaml":
                try:
                    existing = yaml.safe_load(target_cfg.read_text(encoding="utf-8")) or {}
                    updated = False
                    for r in existing.get("repos") or []:
                        if isinstance(r, dict) and str(r.get("name") or "") == repo_name:
                            r["git_repo_path"] = res.git_repo_path
                            updated = True
                            break
                    if updated:
                        tmp_cfg = target_cfg.with_suffix(".yaml.tmp")
                        tmp_cfg.write_text(
                            yaml.safe_dump(existing, allow_unicode=True, sort_keys=False),
                            encoding="utf-8",
                        )
                        tmp_cfg.replace(target_cfg)
                        runtime.cfg = runtime._try_load_config(target_cfg)
                except Exception:
                    pass

        ops.log_activity(
            category="repos",
            severity="ok" if res.ok else "warn",
            title=f"补齐 .git 历史：{repo_name}" if res.ok else f"补齐 .git 失败：{repo_name}",
            detail=f"head={res.git_head} ({res.source_kind}, {res.elapsed_s:.1f}s)" if res.ok else (res.error or ""),
            ref_id=repo_name,
        )
        refreshed = api_repos(ws=ws)
        return {**refreshed, "hydrate": res.to_dict(), "ok": res.ok, "error": res.error}

    @app.get("/api/repos/{repo_name}/subdirs")
    def api_repo_subdirs(repo_name: str) -> dict[str, Any]:
        """List code-bearing subdirectories (depth <= 2) for a repository so NewTaskModal can offer a dropdown."""
        cfg = _active_cfg()
        repo_dir = cfg.resolve_repo_path(repo_name)
        if not repo_dir.is_dir():
            return {"repo": repo_name, "exists": False, "subdirs": []}

        skip = {
            ".git",
            ".github",
            ".gitee",
            "test",
            "tests",
            "unittest",
            "fuzztest",
            "mock",
            "mocks",
            "out",
            "build",
            "docs",
            "doc",
            "figures",
            "etc",
            "sa_profile",
            "bundle",
            "__pycache__",
            "node_modules",
        }
        code_exts = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".idl"}

        def _has_direct_or_child_code(d: Path, depth_left: int = 3) -> bool:
            try:
                for p in d.iterdir():
                    if p.is_file() and p.suffix.lower() in code_exts:
                        return True
                if depth_left > 0:
                    for p in d.iterdir():
                        if p.is_dir() and not p.name.startswith(".") and p.name.lower() not in skip:
                            if _has_direct_or_child_code(p, depth_left - 1):
                                return True
            except OSError:
                return False
            return False

        subdirs: list[str] = []
        try:
            for d1 in sorted(repo_dir.iterdir(), key=lambda p: p.name.lower()):
                if not d1.is_dir() or d1.name.startswith(".") or d1.name.lower() in skip:
                    continue
                if not _has_direct_or_child_code(d1, 3):
                    continue
                rel1 = d1.relative_to(repo_dir).as_posix()
                subdirs.append(rel1)
                for d2 in sorted(d1.iterdir(), key=lambda p: p.name.lower()):
                    if not d2.is_dir() or d2.name.startswith(".") or d2.name.lower() in skip:
                        continue
                    if _has_direct_or_child_code(d2, 2):
                        subdirs.append(d2.relative_to(repo_dir).as_posix())
        except OSError:
            pass

        return {"repo": repo_name, "exists": True, "subdirs": subdirs[:120]}

    # ------------------------------------------------------------------
    # 5. Actionable Findings Disposal (Advisory Check, Re-Falsify, PII ZIP)
    # ------------------------------------------------------------------
    @app.post("/api/findings/{finding_id}/advisory-check")
    def api_finding_advisory_check(finding_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        cfg = _active_cfg()
        conn = runtime._connect_ro(info.db_path)
        try:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Finding not found.")
            f = dict(row)
        finally:
            conn.close()

        mirror = AdvisoryMirror.from_env_or_path(cfg.resolve_advisory_mirror_root())
        if mirror is None:
            return {
                "mirror_configured": False,
                "likely_duplicate_0day": False,
                "matches": [],
                "message": "Advisory mirror not configured (set ARKHOUND_ADVISORY_DIR or advisory_mirror_root).",
            }
        loaded = mirror.load()
        matches = mirror.search(
            repo=f["repo"],
            file_path=f["file_path"],
            cwe_id=f.get("cwe_id"),
            title=f["title"],
            limit=5,
        )
        return {
            "mirror_configured": True,
            "advisories_indexed": loaded,
            "likely_duplicate_0day": bool(matches and matches[0].score >= 0.70),
            "matches": [m.to_dict() for m in matches],
        }

    @app.post("/api/findings/{finding_id}/refalsify")
    async def api_finding_refalsify(finding_id: str, ws: str | None = Query(default=None)) -> dict[str, Any]:
        info = runtime.get_workspace(ws)
        cfg = _active_cfg()
        db = StateDB(info.db_path)
        router = VOIModelRouter(cfg, db)
        try:
            matches = [f for f in db.list_findings() if f["finding_id"] == finding_id]
            if not matches:
                raise HTTPException(status_code=404, detail="Finding not found.")
            fdict = matches[0]
            node = db.get_surface_node(fdict["node_id"])
            repo_root = runtime.resolve_source_root(info, fdict["repo"]) or cfg.resolve_repo_path(fdict["repo"])
            if not repo_root.exists():
                raise HTTPException(status_code=400, detail=f"Local source not found for repo {fdict['repo']}.")

            snippet = runtime.read_source_snippet(info, fdict["repo"], fdict["file_path"], int(fdict["trigger_line"]), radius=35)
            src_ctx = ""
            if snippet:
                src_ctx = "\n".join(f"{ln['num']:>5}: {ln['text']}" for ln in snippet["lines"])

            rec = FindingRecord(
                finding_id=fdict["finding_id"],
                node_id=fdict["node_id"],
                repo=fdict["repo"],
                file_path=fdict["file_path"],
                trigger_line=int(fdict["trigger_line"]),
                title=fdict["title"],
                root_cause=fdict["root_cause"],
                root_predicate=fdict.get("root_predicate") or "",
                intro_commit=fdict.get("intro_commit"),
                cwe_id=fdict.get("cwe_id"),
                upstream_status=fdict.get("upstream_status") or "UNKNOWN",
                falsify_verdict=fdict.get("falsify_verdict") or "PENDING",
                falsify_reason=fdict.get("falsify_reason") or "",
                capability_edge=fdict.get("capability_edge") or {},
                remediation=fdict.get("remediation") or "",
                severity_est=fdict.get("severity_est") or "MEDIUM",
                confidence=float(fdict.get("confidence") or 0.5),
            )
            if node is None:
                raise HTTPException(status_code=404, detail="Parent surface node missing.")

            runner = WorkerRunner(cfg, db, router)
            observer = Observer(db, repo_root)
            res = await runner.run(
                repo=rec.repo,
                repo_root=repo_root,
                pattern="falsify",
                tier=3,
                task_prompt=build_falsifier_task(rec, node, source_context=src_ctx),
                cached_prefix="",
                max_turns=5,
                meter_extra=f"refalsify={rec.finding_id}",
            )
            parsed = extract_json_payload(res.final_text) or {}
            verdict = str(parsed.get("verdict", "NEEDS_CONTEXT")).upper()
            rec.falsify_verdict = verdict
            rec.falsify_reason = str(parsed.get("reason", "")) or res.final_text[:500]
            if parsed.get("verified_trigger_line") is not None:
                try:
                    ok_v, cal_v, _ = observer.verify_trigger_line(
                        rec.file_path,
                        int(parsed["verified_trigger_line"]),
                        cwe_id=str(parsed.get("verified_cwe_id") or rec.cwe_id or ""),
                    )
                    if ok_v:
                        rec.trigger_line = cal_v
                except (TypeError, ValueError):
                    pass
            if parsed.get("verified_cwe_id"):
                rec.cwe_id = str(parsed["verified_cwe_id"]).upper()
            if parsed.get("confidence") is not None:
                rec.confidence = float(parsed["confidence"])
            db.upsert_finding(rec)
            ops.log_activity(
                category="finding",
                severity="ok" if verdict == "SURVIVED" else "warn",
                title=f"Re-Falsified {finding_id} -> {verdict}",
                detail=f"{rec.file_path}:{rec.trigger_line} ({res.session_id})",
                ref_id=finding_id,
            )
            return {
                "finding_id": rec.finding_id,
                "verdict": rec.falsify_verdict,
                "reason": rec.falsify_reason,
                "trigger_line": rec.trigger_line,
                "cwe_id": rec.cwe_id,
                "confidence": rec.confidence,
                "session_id": res.session_id,
                "cost_usd": res.total_cost_usd,
            }
        finally:
            await router.aclose()
            db.close()

    @app.post("/api/findings/translate-zh")
    async def api_findings_translate_zh(req: TranslateFindingsRequest) -> dict[str, Any]:
        """Translate existing English findings to Simplified Chinese and persist in workspace cache."""
        info = runtime.get_workspace(req.ws_id)
        cfg = _active_cfg()
        db = StateDB(info.db_path)
        try:
            all_findings = db.list_findings()
            if req.finding_ids:
                want = set(req.finding_ids)
                targets = [f for f in all_findings if f["finding_id"] in want]
            else:
                # Prioritize SURVIVED findings first
                targets = sorted(
                    all_findings,
                    key=lambda x: (0 if x.get("falsify_verdict") == "SURVIVED" else 1, -float(x.get("confidence") or 0.0)),
                )
            res = await translate_findings_to_zh(
                info.db_path.parent,
                targets,
                cfg,
                db,
                force=req.force,
                max_items=req.max_items,
            )
            return {"ws_id": info.ws_id, **res}
        finally:
            db.close()

    @app.get("/api/findings/{finding_id}/bundle")
    def api_finding_bundle(finding_id: str, ws: str | None = Query(default=None)) -> Response:
        info = runtime.get_workspace(ws)
        cfg = _active_cfg()
        db = StateDB(info.db_path)
        try:
            matches = [f for f in db.list_findings() if f["finding_id"] == finding_id]
            localized_override = resolve_localized_finding(matches[0], info.db_path.parent) if matches else None
            packager = ReportPackager(cfg, db)
            with tempfile.TemporaryDirectory() as tmp:
                zip_path = packager.export_finding_bundle(
                    finding_id,
                    Path(tmp),
                    index=1,
                    finding_override=localized_override,
                )
                data = zip_path.read_bytes()
            return Response(
                content=data,
                media_type="application/zip",
                headers={"Content-Disposition": f'attachment; filename="OH_audit_{finding_id}.zip"'},
            )
        except ComplianceViolationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            db.close()

    # ------------------------------------------------------------------
    # 6. Settings Diagnostics (Live Model Ping & Cookie Injection)
    # ------------------------------------------------------------------
    @app.post("/api/settings/discover-models")
    async def api_discover_models(req: DiscoverModelsRequest) -> dict[str, Any]:
        """Auto-fetch available model IDs from provider's /models endpoint using Base URL + API Key."""
        base = req.base_url.strip().rstrip("/")
        api_key = (req.api_key or "").strip()
        if not api_key and req.api_key_env:
            api_key = os.environ.get(req.api_key_env.strip(), "").strip()
        if not api_key:
            # Fall back to configured tier2 key if available
            try:
                cfg = _active_cfg()
                for env_nm in cfg.get_tier_config(2).api_key_envs:
                    val = os.environ.get(env_nm, "").strip()
                    if val:
                        api_key = val
                        break
            except Exception:
                pass
        if not api_key:
            return {"ok": False, "models": [], "error": "请先输入 API Key 或配置对应环境变量后再自动加载模型"}

        prov = req.provider.strip().lower()
        urls: list[str] = []
        if prov == "gemini":
            urls.append(f"{base}/v1beta/models?key={api_key}")
            urls.append(f"{base}/models?key={api_key}")
        else:
            if base.endswith("/v1"):
                urls.append(f"{base}/models")
            else:
                urls.append(f"{base}/v1/models")
                urls.append(f"{base}/models")

        headers: dict[str, str] = {"Accept": "application/json"}
        if prov == "anthropic":
            headers["x-api-key"] = api_key
            headers["Authorization"] = f"Bearer {api_key}"
            headers["anthropic-version"] = "2023-06-01"
        elif prov != "gemini":
            headers["Authorization"] = f"Bearer {api_key}"

        last_err = ""
        async with httpx.AsyncClient(timeout=15.0) as client:
            for url in urls:
                try:
                    resp = await client.get(url, headers=headers)
                    if resp.status_code != 200:
                        last_err = f"HTTP {resp.status_code}: {resp.text[:160]}"
                        continue
                    data = resp.json()
                    raw_list = (
                        data.get("data")
                        if isinstance(data, dict) and isinstance(data.get("data"), list)
                        else data.get("models")
                        if isinstance(data, dict) and isinstance(data.get("models"), list)
                        else data
                        if isinstance(data, list)
                        else []
                    )
                    models: list[str] = []
                    for item in raw_list:
                        mid = ""
                        if isinstance(item, str):
                            mid = item
                        elif isinstance(item, dict):
                            mid = str(item.get("id") or item.get("name") or "").strip()
                        if mid.startswith("models/"):
                            mid = mid[7:]
                        if mid and mid not in models:
                            models.append(mid)
                    if models:
                        return {"ok": True, "models": models, "endpoint": url}
                    last_err = "接口返回成功，但模型列表为空"
                except Exception as exc:  # noqa: BLE001
                    last_err = str(exc)
        return {"ok": False, "models": [], "error": last_err or "自动拉取模型列表失败，可点击「+ 添加模型」手动录入"}

    @app.post("/api/settings/test-model")
    async def api_test_model(req: ModelTestRequest) -> dict[str, Any]:
        cfg = _active_cfg()
        tc = cfg.get_tier_config(req.tier)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = StateDB(Path(tmp) / "ping.db")
            router = VOIModelRouter(cfg, tmp_db)
            t0 = time.perf_counter()
            try:
                res = await router.complete(
                    tier=req.tier,
                    pattern="ping",
                    repo="healthcheck",
                    worker_session="ui-ping",
                    system_prompt="You are a concise connectivity probe.",
                    cached_prefix="",
                    messages=[{"role": "user", "content": "Reply with exactly: OK"}],
                )
                return {
                    "ok": True,
                    "tier": req.tier,
                    "provider": tc.provider,
                    "model": tc.model,
                    "latency_ms": int((time.perf_counter() - t0) * 1000),
                    "preview": (res.text or "").strip()[:80],
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "tier": req.tier,
                    "provider": tc.provider,
                    "model": tc.model,
                    "latency_ms": int((time.perf_counter() - t0) * 1000),
                    "error": str(exc)[:240],
                }
            finally:
                await router.aclose()
                tmp_db.close()

    @app.post("/api/settings/cookie")
    def api_update_cookie(req: CookieUpdateRequest) -> dict[str, Any]:
        cfg = _active_cfg()
        host = urlparse(cfg.platform.base_url).hostname or "thuctf.tsinghua.edu.cn"
        cookie_path = Path(str(cfg.platform.cookie_jar)).expanduser()
        cookie_path.parent.mkdir(parents=True, exist_ok=True)
        expires = int(time.time()) + 86400 * 30
        netscape = (
            "# Netscape HTTP Cookie File\n"
            f"{host}\tFALSE\t/\tTRUE\t{expires}\t{req.cookie_name.strip()}\t{req.token.strip()}\n"
        )
        cookie_path.write_text(netscape, encoding="utf-8")
        try:
            cookie_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        ops.log_activity(
            category="platform",
            severity="info",
            title="Updated platform session cookie",
            detail=f"host={host} · cookie={req.cookie_name}",
        )
        return {"saved": True, "host": host, "cookie_jar_exists": cookie_path.is_file()}

    # ------------------------------------------------------------------
    # 7. Global Agent Commander Chat (全局总控对话)
    # ------------------------------------------------------------------
    chat_store = GlobalChatStore(runtime.runs_dir.parent / ".arkhound_chats")

    @app.get("/api/chats")
    def api_list_chats() -> dict[str, Any]:
        return {"chats": chat_store.list_chats()}

    @app.post("/api/chats")
    def api_create_chat(req: GlobalChatCreateRequest | None = None) -> dict[str, Any]:
        rec = chat_store.create_chat(title=req.title if req else None)
        return {"chat": rec}

    @app.get("/api/chats/{chat_id}")
    def api_get_chat(chat_id: str) -> dict[str, Any]:
        try:
            rec = chat_store.get_chat(chat_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not rec:
            raise HTTPException(status_code=404, detail="Chat session not found.")
        return {"chat": rec, "messages": chat_store.read_messages(chat_id)}

    @app.patch("/api/chats/{chat_id}")
    def api_update_chat(chat_id: str, req: GlobalChatUpdateRequest) -> dict[str, Any]:
        rec = chat_store.update_chat(chat_id, title=req.title, pinned=req.pinned)
        if not rec:
            raise HTTPException(status_code=404, detail="Chat session not found.")
        return {"chat": rec}

    @app.delete("/api/chats/{chat_id}")
    def api_delete_chat(chat_id: str) -> dict[str, Any]:
        try:
            ok = chat_store.delete_chat(chat_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail="Chat session not found.")
        return {"deleted": True, "chat_id": chat_id}

    @app.post("/api/chats/{chat_id}/clear")
    def api_clear_chat(chat_id: str) -> dict[str, Any]:
        if not chat_store.clear_messages(chat_id):
            raise HTTPException(status_code=404, detail="Chat session not found.")
        return {"cleared": True, "chat_id": chat_id}

    @app.post("/api/chats/{chat_id}/stream")
    async def api_stream_chat_message(chat_id: str, req: GlobalChatMessageRequest) -> StreamingResponse:
        rec = chat_store.get_chat(chat_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Chat session not found.")
        cfg = _active_cfg()

        async def _events() -> AsyncIterator[str]:
            try:
                async for ev in run_global_chat_turn_stream(
                    app,
                    runtime,
                    cfg,
                    chat_store,
                    chat_id=chat_id,
                    user_message=req.message,
                    tier=req.tier,
                    model=req.model,
                ):
                    yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'type': 'error', 'error': str(exc)}, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
