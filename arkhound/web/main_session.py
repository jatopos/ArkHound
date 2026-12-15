"""Per-Task Coordinator Main Session (主会话) for ArkHound Combat Console.

Each task workspace owns an isolated, persistent `main_session.jsonl` conversation log
backed by:
- Live Coordinator Brief synthesized directly from `arkhound.db` (zero tokens)
- Grounded read-only repo inspection tools (`read_lines`, `search_code`, `find_definition`,
  `find_callers`, `find_files`, `git_blame_line`)
- Task StateDB tools (`inspect_finding`, `list_task_findings`, `query_surface_nodes`)
- Bounded multi-turn native tool-calling loop routed via `VOIModelRouter`
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, AsyncIterator

from arkhound.config import AppConfig
from arkhound.controller.state_db import StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.runner import extract_tool_calls
from arkhound.harness.tools import OPENAI_TOOL_SCHEMAS, RepoReadOnlyTools

FINDING_ID_RE = re.compile(r"\bFND-[0-9a-fA-F]{6,16}\b")

TASK_DB_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_task_findings",
            "description": "List findings recorded in this task's StateDB, optionally filtered by falsify verdict.",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "description": "Optional filter: ALL, SURVIVED, KILLED_FP, PENDING, NEEDS_CONTEXT",
                    },
                    "limit": {"type": "integer", "description": "Max findings to return (default 20)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_finding",
            "description": "Inspect full details, root cause, falsifier review, and raw evidence ledger for one finding_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string", "description": "Exact finding ID (e.g. FND-140c3737448f)"},
                },
                "required": ["finding_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_surface_nodes",
            "description": "Query OH-TrustSLAM surface entry nodes in this task's StateDB by file filter or status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_filter": {"type": "string", "description": "Optional substring match on file_path or symbol"},
                    "status": {
                        "type": "string",
                        "description": "Optional status filter: ALL, CONFIRMED, CANDIDATE, FALSIFIED, AUDITED_CLEAN, UNVISITED",
                    },
                    "limit": {"type": "integer", "description": "Max rows (default 20)"},
                },
            },
        },
    },
]

COMMANDER_SYSTEM_PROMPT = """You are the Task Lead / Coordinator (主控审计官) for an ArkHound OpenHarmony source-code auditing task.
You have complete visibility into this task's SQLite state (surface nodes, findings, falsifier verdicts, evidence ledger) and read-only access to the target OpenHarmony C/C++ repository.

Guidelines:
1. Reply in the same language the user writes in (default to clear, concise Chinese when user writes Chinese).
2. Always ground claims in exact file paths, line numbers, symbols, and `FND-...` IDs verified via your tools. Never fabricate code lines or findings.
3. When asked to verify a finding, check callers/auth boundaries, or assess whether a KILLED_FP was wrongly killed, actively call `inspect_finding`, `read_lines`, `find_callers`, or `search_code` before concluding.
4. Keep answers structured, sharp, and immediately actionable for an auditor or CTF operator (prioritized bullet points, concrete file:line references, clear next steps).
5. Batch independent read/search tool calls in parallel when investigating multiple locations."""


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _session_log_path(db_path: Path) -> Path:
    return db_path.parent / "main_session.jsonl"


def _append_message(log_path: Path, record: dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_session_messages(db_path: Path) -> list[dict[str, Any]]:
    log_path = _session_log_path(db_path)
    if not log_path.is_file():
        return []
    messages: list[dict[str, Any]] = []
    for raw in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                messages.append(obj)
        except ValueError:
            continue
    return messages


def clear_session_messages(db_path: Path) -> None:
    log_path = _session_log_path(db_path)
    if log_path.is_file():
        log_path.unlink()


def build_coordinator_brief(
    db_path: Path,
    logs_dir: Path | None,
    *,
    ws_id: str,
    task_rec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Synthesize a zero-token live Coordinator snapshot from `arkhound.db`."""
    conn = _connect_ro(db_path)
    try:
        cov = conn.execute(
            """
            SELECT
                COUNT(*) AS total_nodes,
                SUM(CASE WHEN status != 'UNVISITED' THEN 1 ELSE 0 END) AS covered_nodes,
                SUM(CASE WHEN pre_auth_reads > 0 THEN 1 ELSE 0 END) AS pre_auth_nodes
            FROM surface_nodes
            """
        ).fetchone()
        repos = [
            str(r["repo"])
            for r in conn.execute("SELECT DISTINCT repo FROM surface_nodes").fetchall()
            if r["repo"]
        ]
        tel = conn.execute(
            "SELECT COUNT(*) AS calls, COALESCE(SUM(cost_usd), 0.0) AS spend FROM llm_telemetry"
        ).fetchone()
        findings = [
            dict(r)
            for r in conn.execute(
                """
                SELECT finding_id, node_id, repo, file_path, trigger_line, title, cwe_id,
                       intro_commit, severity_est, confidence, falsify_verdict, falsify_reason
                FROM findings
                ORDER BY
                    CASE falsify_verdict WHEN 'SURVIVED' THEN 0 WHEN 'PENDING' THEN 1 WHEN 'NEEDS_CONTEXT' THEN 2 ELSE 3 END,
                    confidence DESC,
                    updated_at DESC
                """
            ).fetchall()
        ]
        top_unvisited = [
            dict(r)
            for r in conn.execute(
                """
                SELECT node_id, repo, file_path, start_line, end_line, symbol, priority_score, pre_auth_reads
                FROM surface_nodes
                WHERE status = 'UNVISITED'
                ORDER BY priority_score DESC
                LIMIT 6
                """
            ).fetchall()
        ]
    finally:
        conn.close()

    survived = [f for f in findings if f["falsify_verdict"] == "SURVIVED"]
    killed = [f for f in findings if f["falsify_verdict"] == "KILLED_FP"]
    pending = [f for f in findings if f["falsify_verdict"] in ("PENDING", "NEEDS_CONTEXT")]
    worker_count = len(list(logs_dir.glob("*.jsonl"))) if logs_dir and logs_dir.is_dir() else 0

    primary_repo = (
        (task_rec.get("repo") if task_rec else None)
        or (repos[0] if repos else None)
        or (findings[0]["repo"] if findings else None)
    )

    return {
        "ws_id": ws_id,
        "task_id": task_rec["task_id"] if task_rec else None,
        "title": task_rec["title"] if task_rec else ws_id,
        "status": task_rec["status"] if task_rec else "completed",
        "primary_repo": primary_repo,
        "repos": repos,
        "total_nodes": int(cov["total_nodes"] or 0),
        "covered_nodes": int(cov["covered_nodes"] or 0),
        "pre_auth_nodes": int(cov["pre_auth_nodes"] or 0),
        "survived_count": len(survived),
        "killed_count": len(killed),
        "pending_count": len(pending),
        "total_findings": len(findings),
        "worker_count": worker_count,
        "total_calls": int(tel["calls"] or 0),
        "total_cost_usd": round(float(tel["spend"] or 0.0), 5),
        "top_findings": survived[:6] if survived else findings[:5],
        "top_unvisited": top_unvisited[:5],
    }


def _build_context_snapshot(brief: dict[str, Any]) -> str:
    lines = [
        f"## Current Task Snapshot ({brief['title']})",
        f"- Workspace: `{brief['ws_id']}` | Status: `{brief['status']}` | Primary Repo: `{brief.get('primary_repo') or 'N/A'}`",
        f"- Surface Coverage: {brief['covered_nodes']}/{brief['total_nodes']} nodes audited ({brief['pre_auth_nodes']} pre-auth hotspots)",
        f"- Findings: {brief['survived_count']} SURVIVED, {brief['pending_count']} PENDING/NEEDS_CONTEXT, {brief['killed_count']} KILLED_FP | Sub-workers: {brief['worker_count']} | Total spend: ${brief['total_cost_usd']:.4f}",
        "",
    ]
    if brief["top_findings"]:
        lines.append("### Top Findings in StateDB")
        for f in brief["top_findings"]:
            l2 = f" | L2={str(f['intro_commit'])[:12]}" if f.get("intro_commit") else ""
            lines.append(
                f"- `{f['finding_id']}` [{f['falsify_verdict']}] {f.get('cwe_id') or 'CWE-?'} "
                f"`{f['file_path']}:{f['trigger_line']}` (conf={float(f.get('confidence') or 0):.2f}{l2}) — {f['title']}"
            )
        lines.append("")
    if brief["top_unvisited"]:
        lines.append("### Highest-Priority Unvisited Entries")
        for n in brief["top_unvisited"]:
            lines.append(
                f"- P={float(n['priority_score']):.1f} `{n['file_path']}:{n['start_line']}-{n['end_line']}` "
                f"`{n['symbol']}` (pre_auth_reads={n['pre_auth_reads']})"
            )
    return "\n".join(lines)


def _dispatch_db_tool(db_path: Path, name: str, args: dict[str, Any]) -> str:
    conn = _connect_ro(db_path)
    try:
        if name == "list_task_findings":
            verdict = str(args.get("verdict") or "ALL").upper()
            limit = max(1, min(50, int(args.get("limit") or 20)))
            if verdict and verdict != "ALL":
                rows = conn.execute(
                    """
                    SELECT finding_id, repo, file_path, trigger_line, title, cwe_id, intro_commit,
                           severity_est, confidence, falsify_verdict, falsify_reason
                    FROM findings
                    WHERE falsify_verdict = ?
                    ORDER BY confidence DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (verdict, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT finding_id, repo, file_path, trigger_line, title, cwe_id, intro_commit,
                           severity_est, confidence, falsify_verdict, falsify_reason
                    FROM findings
                    ORDER BY
                        CASE falsify_verdict WHEN 'SURVIVED' THEN 0 WHEN 'PENDING' THEN 1 ELSE 2 END,
                        confidence DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2)[:8000]

        if name == "inspect_finding":
            fid = str(args.get("finding_id") or "").strip()
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (fid,)).fetchone()
            if not row:
                return f"Finding '{fid}' not found in this task's StateDB."
            f = dict(row)
            ev_rows = conn.execute(
                """
                SELECT evidence_id, evidence_type, caller_context, raw_ref, structured_fact
                FROM evidence_ledger
                WHERE node_id = ?
                ORDER BY created_at DESC
                LIMIT 12
                """,
                (f["node_id"],),
            ).fetchall()
            node_row = conn.execute(
                "SELECT file_path, start_line, end_line, symbol, archetype, pre_auth_reads, privilege_delta, priority_score, status FROM surface_nodes WHERE node_id = ?",
                (f["node_id"],),
            ).fetchone()
            payload = {
                "finding": f,
                "surface_node": dict(node_row) if node_row else None,
                "evidence": [dict(e) for e in ev_rows],
            }
            return json.dumps(payload, ensure_ascii=False, indent=2)[:10000]

        if name == "query_surface_nodes":
            ff = str(args.get("file_filter") or "").strip()
            st = str(args.get("status") or "ALL").upper()
            limit = max(1, min(40, int(args.get("limit") or 20)))
            clauses: list[str] = []
            params: list[Any] = []
            if ff:
                clauses.append("(file_path LIKE ? OR symbol LIKE ?)")
                params.extend([f"%{ff}%", f"%{ff}%"])
            if st and st != "ALL":
                clauses.append("status = ?")
                params.append(st)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""
                SELECT node_id, repo, file_path, start_line, end_line, symbol, archetype,
                       pre_auth_reads, privilege_delta, priority_score, status
                FROM surface_nodes
                {where}
                ORDER BY priority_score DESC
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()
            return json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2)[:8000]

        return f"Unknown task DB tool: {name}"
    finally:
        conn.close()


async def run_main_session_turn(
    cfg: AppConfig,
    *,
    db_path: Path,
    logs_dir: Path | None,
    ws_id: str,
    task_rec: dict[str, Any] | None,
    user_message: str,
    tier: int = 2,
) -> dict[str, Any]:
    """Execute one interactive Coordinator turn with grounded source + DB tools and persist to main_session.jsonl."""
    log_path = _session_log_path(db_path)
    brief = build_coordinator_brief(db_path, logs_dir, ws_id=ws_id, task_rec=task_rec)

    prior_msgs = read_session_messages(db_path)
    user_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "user",
        "content": user_message.strip(),
    }
    _append_message(log_path, user_rec)

    # Resolve primary repository path for read-only source inspection tools
    primary_repo = brief.get("primary_repo")
    repo_root: Path | None = None
    if primary_repo:
        cand = cfg.resolve_repo_path(str(primary_repo))
        if cand.is_dir():
            repo_root = cand
    repo_tools = RepoReadOnlyTools(repo_root) if repo_root is not None else None

    active_tool_schemas: list[dict[str, Any]] = list(TASK_DB_TOOL_SCHEMAS)
    if repo_tools is not None:
        # Exclude prune_context from interactive chat; keep all source/git navigation tools
        active_tool_schemas.extend(
            s for s in OPENAI_TOOL_SCHEMAS if s.get("function", {}).get("name") != "prune_context"
        )

    # Build bounded conversation window (last 10 messages)
    llm_messages: list[dict[str, Any]] = []
    for m in prior_msgs[-10:]:
        role = m.get("role")
        content = str(m.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            llm_messages.append({"role": role, "content": content[:6000]})
    llm_messages.append({"role": "user", "content": user_rec["content"]})

    cached_prefix = _build_context_snapshot(brief)
    state_db = StateDB(db_path)
    router = VOIModelRouter(cfg, state_db)
    t0 = time.perf_counter()
    tool_trace: list[dict[str, Any]] = []
    total_cost = 0.0
    total_in = 0
    total_cached = 0
    total_out = 0
    model_name = cfg.get_tier_config(tier).model
    final_text = ""

    async def _run_one_tool(t_name: str, t_args: dict[str, Any]) -> str:
        if t_name in {"list_task_findings", "inspect_finding", "query_surface_nodes"}:
            return await asyncio.to_thread(_dispatch_db_tool, db_path, t_name, t_args)
        if repo_tools is not None:
            return await asyncio.to_thread(repo_tools.dispatch, t_name, t_args)
        return f"Source repository '{primary_repo}' is not mounted locally; cannot run {t_name}."

    try:
        max_turns = 6
        tier_cfg = cfg.get_tier_config(tier)
        for turn in range(1, max_turns + 1):
            is_last = turn == max_turns
            kwargs: dict[str, Any] = {
                "tier": tier,
                "system_prompt": COMMANDER_SYSTEM_PROMPT,
                "cached_prefix": cached_prefix,
                "messages": llm_messages,
                "worker_session": f"main-{ws_id}",
                "pattern": "main_session",
                "repo": str(primary_repo or ws_id),
                "tools": None if (is_last and tier_cfg.provider != "anthropic") else active_tool_schemas,
            }
            if is_last and tier_cfg.provider == "anthropic" and tool_trace:
                kwargs["tool_choice"] = "none"

            resp = await router.complete(**kwargs)
            model_name = resp.model_name
            total_cost += resp.cost_usd
            total_in += resp.input_tokens
            total_cached += resp.cached_tokens
            total_out += resp.output_tokens
            final_text = resp.text or ""

            if not is_last and resp.tool_calls:
                batch = resp.tool_calls[:6]
                llm_messages.append(
                    {
                        "role": "assistant",
                        "content": resp.text or "",
                        "tool_calls": [tc["raw"] for tc in batch],
                    }
                )
                results = await asyncio.gather(*(_run_one_tool(tc["name"], tc["args"]) for tc in batch))
                for tc, out_str in zip(batch, results, strict=True):
                    tool_trace.append(
                        {
                            "tool": tc["name"],
                            "args": tc["args"],
                            "preview": out_str[:280],
                        }
                    )
                    llm_messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "name": tc["name"],
                            "content": out_str[:10000],
                        }
                    )
                continue

            # Fallback textual `<tool_call>` support if provider returned XML/JSON tool calls
            if not is_last:
                parsed_calls = extract_tool_calls(final_text)
                if parsed_calls:
                    llm_messages.append({"role": "assistant", "content": final_text})
                    results = await asyncio.gather(*(_run_one_tool(n, a) for n, a in parsed_calls[:6]))
                    obs_chunks = []
                    for (t_name, t_args), out_str in zip(parsed_calls[:6], results, strict=True):
                        tool_trace.append({"tool": t_name, "args": t_args, "preview": out_str[:280]})
                        obs_chunks.append(f"[TOOL_RESULT {t_name}]\n{out_str[:8000]}")
                    llm_messages.append({"role": "user", "content": "\n\n".join(obs_chunks)})
                    continue

            break
    finally:
        await router.aclose()
        state_db.close()

    finding_refs = list(dict.fromkeys(FINDING_ID_RE.findall(final_text)))
    assistant_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "assistant",
        "content": final_text.strip() or "(Empty response)",
        "tool_calls": tool_trace,
        "finding_refs": finding_refs,
        "model": model_name,
        "cost_usd": round(total_cost, 5),
        "latency_ms": int((time.perf_counter() - t0) * 1000),
        "tokens": {"input": total_in, "cached": total_cached, "output": total_out},
    }
    _append_message(log_path, assistant_rec)

    updated_brief = build_coordinator_brief(db_path, logs_dir, ws_id=ws_id, task_rec=task_rec)
    return {
        "brief": updated_brief,
        "user_message": user_rec,
        "assistant_message": assistant_rec,
        "source_tools_enabled": repo_root is not None,
    }


async def run_main_session_turn_stream(
    cfg: AppConfig,
    *,
    db_path: Path,
    logs_dir: Path | None,
    ws_id: str,
    task_rec: dict[str, Any] | None,
    user_message: str,
    tier: int = 2,
) -> AsyncIterator[dict[str, Any]]:
    """Stream real-time thinking, tool execution, and final answer events for one Coordinator turn."""
    log_path = _session_log_path(db_path)
    brief = build_coordinator_brief(db_path, logs_dir, ws_id=ws_id, task_rec=task_rec)

    prior_msgs = read_session_messages(db_path)
    user_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "user",
        "content": user_message.strip(),
    }
    _append_message(log_path, user_rec)

    primary_repo = brief.get("primary_repo")
    repo_root: Path | None = None
    if primary_repo:
        cand = cfg.resolve_repo_path(str(primary_repo))
        if cand.is_dir():
            repo_root = cand
    repo_tools = RepoReadOnlyTools(repo_root) if repo_root is not None else None

    active_tool_schemas: list[dict[str, Any]] = list(TASK_DB_TOOL_SCHEMAS)
    if repo_tools is not None:
        active_tool_schemas.extend(
            s for s in OPENAI_TOOL_SCHEMAS if s.get("function", {}).get("name") != "prune_context"
        )

    llm_messages: list[dict[str, Any]] = []
    for m in prior_msgs[-10:]:
        role = m.get("role")
        content = str(m.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            llm_messages.append({"role": role, "content": content[:6000]})
    llm_messages.append({"role": "user", "content": user_rec["content"]})

    cached_prefix = _build_context_snapshot(brief)
    state_db = StateDB(db_path)
    router = VOIModelRouter(cfg, state_db)
    t0 = time.perf_counter()
    tool_trace: list[dict[str, Any]] = []
    thinking_steps: list[dict[str, Any]] = []
    total_cost = 0.0
    total_in = 0
    total_cached = 0
    total_out = 0
    tier_cfg = cfg.get_tier_config(tier)
    model_name = tier_cfg.model
    final_text = ""

    yield {
        "type": "start",
        "user_message": user_rec,
        "model": model_name,
        "source_tools_enabled": repo_root is not None,
    }

    async def _run_one_tool(t_name: str, t_args: dict[str, Any]) -> str:
        if t_name in {"list_task_findings", "inspect_finding", "query_surface_nodes"}:
            return await asyncio.to_thread(_dispatch_db_tool, db_path, t_name, t_args)
        if repo_tools is not None:
            return await asyncio.to_thread(repo_tools.dispatch, t_name, t_args)
        return f"Source repository '{primary_repo}' is not mounted locally; cannot run {t_name}."

    try:
        max_turns = 6
        for turn in range(1, max_turns + 1):
            is_last = turn == max_turns
            yield {
                "type": "thinking",
                "turn": turn,
                "model": model_name,
                "text": f"第 {turn} 轮思考与规划中（{model_name}）...",
            }
            kwargs: dict[str, Any] = {
                "tier": tier,
                "system_prompt": COMMANDER_SYSTEM_PROMPT,
                "cached_prefix": cached_prefix,
                "messages": llm_messages,
                "worker_session": f"main-{ws_id}",
                "pattern": "main_session",
                "repo": str(primary_repo or ws_id),
                "tools": None if (is_last and tier_cfg.provider != "anthropic") else active_tool_schemas,
            }
            if is_last and tier_cfg.provider == "anthropic" and tool_trace:
                kwargs["tool_choice"] = "none"

            resp = await router.complete(**kwargs)
            model_name = resp.model_name
            total_cost += resp.cost_usd
            total_in += resp.input_tokens
            total_cached += resp.cached_tokens
            total_out += resp.output_tokens
            final_text = resp.text or ""

            if not is_last and resp.tool_calls:
                batch = resp.tool_calls[:6]
                if final_text.strip():
                    thought_ev = {
                        "type": "thought",
                        "turn": turn,
                        "text": final_text.strip()[:800],
                        "cost_usd": round(resp.cost_usd, 5),
                    }
                    thinking_steps.append(thought_ev)
                    yield thought_ev
                llm_messages.append(
                    {
                        "role": "assistant",
                        "content": final_text,
                        "tool_calls": [tc["raw"] for tc in batch],
                    }
                )
                for tc in batch:
                    yield {"type": "tool_start", "turn": turn, "tool": tc["name"], "args": tc["args"]}
                    t_tool0 = time.perf_counter()
                    out_str = await _run_one_tool(tc["name"], tc["args"])
                    dur_ms = int((time.perf_counter() - t_tool0) * 1000)
                    tr_item = {
                        "tool": tc["name"],
                        "args": tc["args"],
                        "preview": out_str[:280],
                        "duration_ms": dur_ms,
                    }
                    tool_trace.append(tr_item)
                    yield {"type": "tool_result", "turn": turn, **tr_item}
                    llm_messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "name": tc["name"],
                            "content": out_str[:10000],
                        }
                    )
                continue

            if not is_last:
                parsed_calls = extract_tool_calls(final_text)
                if parsed_calls:
                    llm_messages.append({"role": "assistant", "content": final_text})
                    obs_chunks = []
                    for t_name, t_args in parsed_calls[:6]:
                        yield {"type": "tool_start", "turn": turn, "tool": t_name, "args": t_args}
                        t_tool0 = time.perf_counter()
                        out_str = await _run_one_tool(t_name, t_args)
                        dur_ms = int((time.perf_counter() - t_tool0) * 1000)
                        tr_item = {"tool": t_name, "args": t_args, "preview": out_str[:280], "duration_ms": dur_ms}
                        tool_trace.append(tr_item)
                        yield {"type": "tool_result", "turn": turn, **tr_item}
                        obs_chunks.append(f"[TOOL_RESULT {t_name}]\n{out_str[:8000]}")
                    llm_messages.append({"role": "user", "content": "\n\n".join(obs_chunks)})
                    continue

            break
    except Exception as exc:  # noqa: BLE001
        yield {"type": "error", "error": str(exc)}
        return
    finally:
        await router.aclose()
        state_db.close()

    finding_refs = list(dict.fromkeys(FINDING_ID_RE.findall(final_text)))
    assistant_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "assistant",
        "content": final_text.strip() or "(Empty response)",
        "tool_calls": tool_trace,
        "thinking_steps": thinking_steps,
        "finding_refs": finding_refs,
        "model": model_name,
        "cost_usd": round(total_cost, 5),
        "latency_ms": int((time.perf_counter() - t0) * 1000),
        "tokens": {"input": total_in, "cached": total_cached, "output": total_out},
    }
    _append_message(log_path, assistant_rec)

    updated_brief = build_coordinator_brief(db_path, logs_dir, ws_id=ws_id, task_rec=task_rec)
    yield {
        "type": "done",
        "brief": updated_brief,
        "user_message": user_rec,
        "assistant_message": assistant_rec,
        "source_tools_enabled": repo_root is not None,
    }
