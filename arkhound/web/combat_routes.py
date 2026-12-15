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
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterator
from urllib.parse import urlparse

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
from arkhound.controller.competition_mode import _infer_repo_target
from arkhound.controller.observer import Observer, extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.patterns import build_falsifier_task
from arkhound.harness.runner import WorkerRunner
from arkhound.infra.git_archaeology.advisory_mirror import AdvisoryMirror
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
                cmd.append("--live")
            if req.allow_cooldown:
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
                cmd.append("--live")
            if req.allow_cooldown:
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
        console_rows = ops.list_tasks(limit=60)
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
                    "exit_code": 0,
                    "created_at": w.db_path.stat().st_mtime,
                    "finished_at": w.db_path.stat().st_mtime,
                    "origin": "archive",
                    "log_lines": 0,
                    "metrics": {**c, "trace_count": traces},
                }
            )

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
    # 4. Repository Assets Inventory
    # ------------------------------------------------------------------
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
            cov = cov_by_repo.get(r.name, {})
            items.append(
                {
                    "name": r.name,
                    "rel_path": r.rel_path,
                    "subdir": r.subdir,
                    "archetype": r.archetype,
                    "baseline_ref": r.baseline_ref or cfg.release_tag,
                    "source_exists": exists,
                    "git_head": _git_short_head(p) if exists else None,
                    "nodes_total": int(cov.get("total", 0)),
                    "nodes_covered": int(cov.get("covered", 0)),
                    "pre_auth_nodes": int(cov.get("pre_auth_nodes", 0)),
                    "survived": int(cov.get("confirmed", 0)),
                    "falsified": int(cov.get("falsified", 0)),
                }
            )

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
            "sepolicy_exists": cfg.sepolicy_root.exists(),
            "repos": items,
        }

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

    @app.get("/api/findings/{finding_id}/bundle")
    def api_finding_bundle(finding_id: str, ws: str | None = Query(default=None)) -> Response:
        info = runtime.get_workspace(ws)
        cfg = _active_cfg()
        db = StateDB(info.db_path)
        try:
            packager = ReportPackager(cfg, db)
            with tempfile.TemporaryDirectory() as tmp:
                zip_path = packager.export_finding_bundle(finding_id, Path(tmp), index=1)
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
    @app.post("/api/settings/test-model")
    async def api_test_model(req: ModelTestRequest) -> dict[str, Any]:
        cfg = _active_cfg()
        tc = cfg.tier_config(req.tier)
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
                    "preview": res.content.strip()[:80],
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
