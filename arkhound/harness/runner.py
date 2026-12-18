"""FreeHand-inspired minimal-intrusion Worker runner with automatic JSON-format repair.

Design principles (from FreeHand & ChainReactor 'Less Than Nothing'):
1. Short (~200-word) non-intrusive system instruction; never cage frontier models with rigid scripts.
2. Fixed repo/module context pinned as KV-cacheable prefix across cluster batches.
3. Live `[METER]` feedback (cost, tokens, turns left, context size) so the model self-regulates.
4. Self-managed context pruning (`prune_context`), 1-turn malformed-JSON repair, and append-only JSONL logs.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import extract_json_payload, extract_strict_json_payload
from arkhound.controller.state_db import StateDB

from .model_router import VOIModelRouter
from .tools import OPENAI_TOOL_SCHEMAS, RepoReadOnlyTools

TOOL_CALL_OPEN_RE = re.compile(r"<tool_call>\s*", re.IGNORECASE)
DSML_INVOKE_OPEN_RE = re.compile(r"<[|｜]+DSML[|｜]+\s*invoke\s+name=\"([^\"]+)\"\s*>", re.DOTALL)
DSML_PARAM_RE = re.compile(
    r"<[|｜]+DSML[|｜]+\s*parameter\s+name=\"([^\"]+)\"(?:\s+string=\"(true|false)\")?\s*>"
    r"([^<|｜]*?)(?=(?:</?)?[|｜]+DSML|<|$)",
    re.DOTALL,
)
KNOWN_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read_lines",
        "search_code",
        "find_definition",
        "find_callers",
        "find_files",
        "get_file_outline",
        "git_blame_line",
        "git_log_file",
        "git_show_commit",
        "resolve_constant_or_type",
        "trace_call_chain",
        "verify_bounds_math",
        "read_skill_card",
        "prune_context",
    }
)


def extract_tool_calls(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Parse tool calls across standard `<tool_call>{...}`, DSML XML invokes (even mangled), and bare JSON."""
    calls: list[tuple[str, dict[str, Any]]] = []
    decoder = json.JSONDecoder()

    # 1. Standard / unclosed / DSML-terminated `<tool_call>{...}` via balanced raw_decode
    for m in TOOL_CALL_OPEN_RE.finditer(text):
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text) or text[pos] != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text, pos)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("name"):
            t_name = str(obj["name"]).strip()
            t_args = obj.get("args") if isinstance(obj.get("args"), dict) else {}
            calls.append((t_name, t_args))

    # 2. DeepSeek native DSML XML invoke syntax (tolerant of mangled closing tags)
    if not calls:
        invokes = list(DSML_INVOKE_OPEN_RE.finditer(text))
        for idx, inv_m in enumerate(invokes):
            t_name = inv_m.group(1).strip()
            body_start = inv_m.end()
            body_end = invokes[idx + 1].start() if idx + 1 < len(invokes) else len(text)
            body = text[body_start:body_end]
            t_args: dict[str, Any] = {}
            for pm in DSML_PARAM_RE.finditer(body):
                p_name = pm.group(1).strip()
                is_str = pm.group(2)
                raw_val = pm.group(3).strip()
                if p_name in t_args:
                    continue
                if is_str == "false":
                    try:
                        t_args[p_name] = json.loads(raw_val)
                    except json.JSONDecodeError:
                        m_int = re.match(r"^-?\d+", raw_val)
                        t_args[p_name] = int(m_int.group(0)) if m_int else raw_val
                else:
                    t_args[p_name] = raw_val
            if t_name:
                calls.append((t_name, t_args))

    # 3. Bare single-tool JSON fallback (e.g. `{"name": "read_lines", "args": {...}}`)
    if not calls:
        parsed = extract_json_payload(text)
        if (
            isinstance(parsed, dict)
            and str(parsed.get("name", "")) in KNOWN_TOOL_NAMES
            and isinstance(parsed.get("args"), dict)
            and "verdict" not in parsed
            and "findings" not in parsed
        ):
            calls.append((str(parsed["name"]), parsed["args"]))

    return calls

MINIMAL_SYSTEM_PROMPT = """You are a senior systems security auditor analyzing OpenHarmony C/C++ source code.
Verify every claim directly against source files using the read-only inspection tools below.
Never invent file paths, symbols, or line numbers.

Available tools (emit one or more `<tool_call>{"name": "...", "args": {...}}</tool_call>` blocks per turn):
- read_lines: {"file_path": "rel/path.cpp", "start_line": 1, "end_line": 120}
- search_code: {"query": "SymbolOrPattern", "subdir": "", "max_hits": 25}
- find_definition: {"symbol": "ClassName::MethodOrStruct"}
- find_callers: {"symbol": "MethodName"}
- find_files: {"pattern": "*stub*.cpp"}
- get_file_outline: {"file_path": "rel/path.cpp"}
- git_blame_line: {"file_path": "rel/path.cpp", "line_no": 42}
- git_log_file: {"file_path": "rel/path.cpp", "max_commits": 12}
- git_show_commit: {"commit_sha": "abc1234", "file_path": "rel/path.cpp"}
- resolve_constant_or_type: {"name": "MAX_BUFFER_SIZE"}  (exact #define/const/enum/struct lookup)
- trace_call_chain: {"symbol": "TargetFunc", "max_depth": 2}  (multi-hop reverse callers + guards)
- verify_bounds_math: {"variables": {"count": 134217729}, "expressions": {"alloc": "u32(count * 32)"}, "checks": ["alloc < count"]}
- read_skill_card: {"card_name": "sa_ipc_audit.md"}  (use "list" to inspect available reference cards)
- prune_context: {"keep_summary": "concise factual state with exact file:line refs to retain"}

When you have gathered sufficient grounded evidence, stop calling tools and emit your final answer
as a single ```json ... ``` block matching the requested output schema.
Pay attention to the [METER] header: conserve turns and tokens, and return early if an entry point is clean."""

NATIVE_TOOLS_SYSTEM_PROMPT = """You are a senior systems security auditor analyzing OpenHarmony C/C++ source code.
Verify every claim directly against source files using the provided read-only inspection tools.
Never invent file paths, symbols, or line numbers.
To maximize depth and minimize latency, batch 3-6 independent inspections (e.g. reading related headers + finding callers + finding callee definitions) into PARALLEL tool calls in the same turn rather than issuing 1 tool call per turn.
When you have sufficient grounded evidence (or when the entry point is clearly clean), stop calling tools and emit
your final answer as ONE ```json ... ``` block matching the requested output schema.
Pay attention to the [METER] header: conserve turns and tokens, and return early if an entry point is clean."""

ZERO_TOOL_SYSTEM_PROMPT = """You are a senior systems security auditor performing rapid static source triage on OpenHarmony C/C++ code.
Do NOT call tools; evaluate strictly from the provided source context and static signals, and emit ONE valid ```json ... ``` block."""


@dataclass(slots=True)
class WorkerResult:
    session_id: str
    pattern: str
    tier: int
    final_text: str
    turns_used: int
    total_cost_usd: float
    jsonl_log_path: Path
    tool_calls_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


class WorkerRunner:
    """Runs an isolated, metered, JSONL-logged audit worker session."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.cfg.logs_dir.mkdir(parents=True, exist_ok=True)

    def _append_jsonl(self, log_path: Path, event: dict[str, Any]) -> None:
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")

    def _format_meter(
        self,
        *,
        tier: int,
        turn: int,
        max_turns: int,
        session_cost: float,
        context_chars: int,
        extra: str = "",
    ) -> str:
        total_spent = self.db.get_total_spend_usd()
        budget_max = self.cfg.budget.max_total_usd
        ctx_limit = self.cfg.budget.max_context_chars
        cur_sym = "¥" if self.cfg.budget.budget_currency == "CNY" else "$"
        meter = (
            f"[METER] tier={tier} | turn={turn}/{max_turns} | "
            f"session_cost={cur_sym}{session_cost:.4f} | total_spend={cur_sym}{total_spent:.2f}/{cur_sym}{budget_max:.2f} | "
            f"ctx_chars={context_chars}/{ctx_limit}"
        )
        return f"{meter} | {extra}" if extra else meter

    async def run(
        self,
        *,
        repo: str,
        repo_root: Path,
        pattern: str,
        tier: int,
        task_prompt: str,
        cached_prefix: str = "",
        max_turns: int | None = None,
        meter_extra: str = "",
        allow_tools: bool = True,
    ) -> WorkerResult:
        session_id = f"{pattern}-{repo}-{uuid.uuid4().hex[:8]}"
        log_path = self.cfg.logs_dir / f"{session_id}.jsonl"
        tools = RepoReadOnlyTools(repo_root, release_tag=self.cfg.resolve_baseline_ref(repo))
        turn_cap = max_turns or self.cfg.budget.max_worker_turns
        tier_cfg = self.cfg.get_tier_config(tier)
        use_native_tools = allow_tools and tier_cfg.provider in {"openai_compat", "anthropic"}
        sys_prompt = (
            ZERO_TOOL_SYSTEM_PROMPT
            if not allow_tools
            else (NATIVE_TOOLS_SYSTEM_PROMPT if use_native_tools else MINIMAL_SYSTEM_PROMPT)
        )

        self._append_jsonl(
            log_path,
            {
                "ts": time.time(),
                "event": "session_start",
                "session_id": session_id,
                "repo": repo,
                "pattern": pattern,
                "tier": tier,
                "native_tools": use_native_tools,
            },
        )

        messages: list[dict[str, Any]] = [
            {
                "role": "user",
                "content": f"{self._format_meter(tier=tier, turn=1, max_turns=turn_cap, session_cost=0.0, context_chars=len(task_prompt), extra=meter_extra)}\n\n{task_prompt}",
            }
        ]

        session_cost = 0.0
        tool_calls_count = 0
        final_text = ""
        repaired_once = False
        turns_used = 0

        async def _exec_tool(t_name: str, t_args: dict[str, Any]) -> tuple[str, str | None]:
            if t_name == "prune_context":
                return "[CONTEXT_PRUNED] Retained structured summary.", str(t_args.get("keep_summary", "")).strip()
            try:
                out = await asyncio.to_thread(tools.dispatch, t_name, t_args)
            except Exception as exc:
                out = f"[TOOL_ERROR] {t_name}: {exc}"
            return out, None

        for turn in range(1, turn_cap + 1):
            turns_used = turn
            if use_native_tools and turn < turn_cap:
                active_tools: list[dict[str, Any]] | None = OPENAI_TOOL_SCHEMAS
                active_tool_choice: str | None = None
            elif (
                use_native_tools
                and tier_cfg.provider == "anthropic"
                and tier_cfg.supports_tool_choice_none
                and tool_calls_count > 0
            ):
                active_tools = OPENAI_TOOL_SCHEMAS
                active_tool_choice = "none"
            else:
                active_tools = None
                active_tool_choice = None
            complete_kwargs: dict[str, Any] = {
                "tier": tier,
                "system_prompt": sys_prompt,
                "cached_prefix": cached_prefix,
                "messages": messages,
                "worker_session": session_id,
                "pattern": pattern,
                "repo": repo,
                "tools": active_tools,
            }
            if active_tool_choice is not None:
                complete_kwargs["tool_choice"] = active_tool_choice
            resp = await self.router.complete(**complete_kwargs)
            session_cost += resp.cost_usd
            final_text = resp.text

            self._append_jsonl(
                log_path,
                {
                    "ts": time.time(),
                    "event": "assistant_turn",
                    "turn": turn,
                    "model": resp.model_name,
                    "input_tokens": resp.input_tokens,
                    "cached_tokens": resp.cached_tokens,
                    "output_tokens": resp.output_tokens,
                    "cost_usd": resp.cost_usd,
                    "native_tool_calls": len(resp.tool_calls),
                    "content": resp.text,
                },
            )

            # Path A: Native OpenAI parallel tool_calls
            if allow_tools and resp.tool_calls:
                batch_tcs = resp.tool_calls[:8]
                messages.append(
                    {
                        "role": "assistant",
                        "content": resp.text or "",
                        "tool_calls": [tc["raw"] for tc in batch_tcs],
                    }
                )
                exec_results = await asyncio.gather(*(_exec_tool(tc["name"], tc["args"]) for tc in batch_tcs))
                pruned_summary: str | None = None
                for tc, (result_str, p_sum) in zip(batch_tcs, exec_results, strict=True):
                    tool_calls_count += 1
                    if p_sum:
                        pruned_summary = p_sum
                    self._append_jsonl(
                        log_path,
                        {
                            "ts": time.time(),
                            "event": "tool_result",
                            "turn": turn,
                            "tool": tc["name"],
                            "args": tc["args"],
                            "result_preview": result_str[:8000],
                        },
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "content": result_str[:9000],
                        }
                    )
                if pruned_summary:
                    messages = [
                        {
                            "role": "user",
                            "content": f"[RETAINED_CONTEXT]\n{pruned_summary}\n\n[ORIGINAL_TASK]\n{task_prompt}",
                        }
                    ]
                ctx_chars = sum(len(str(m.get("content") or "")) for m in messages)
                if ctx_chars > self.cfg.budget.max_context_chars and len(messages) > 6:
                    # Preserve user task + recent complete interaction turns without orphaning tool_calls/tool pairs
                    tail_start = max(1, len(messages) - 6)
                    while tail_start < len(messages) and messages[tail_start].get("role") == "tool":
                        tail_start += 1
                    if tail_start < len(messages):
                        messages = [messages[0], *messages[tail_start:]]
                    ctx_chars = sum(len(str(m.get("content") or "")) for m in messages)
                if turn == turn_cap - 1:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"{self._format_meter(tier=tier, turn=turn_cap, max_turns=turn_cap, session_cost=session_cost, context_chars=ctx_chars, extra=meter_extra)}\n"
                                "[FINAL TURN] Do not call more tools; output ONE concise grounded JSON block now "
                                "(keep each root_cause/remediation <= 2 sentences to avoid max_tokens truncation)."
                            ),
                        }
                    )
                continue

            # Path B: Text/DSML fallback tool calls (for Anthropic, Gemini, mocks, or models ignoring native tools)
            parsed_calls = extract_tool_calls(resp.text) if allow_tools else []
            if not parsed_calls:
                if extract_strict_json_payload(resp.text) is None and not repaired_once and turn < turn_cap:
                    repaired_once = True
                    messages.append({"role": "assistant", "content": resp.text[:4000]})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "[FORMAT_REPAIR] Your previous reply was truncated or lacked a valid ```json ... ``` block. "
                                "Output ONLY ONE compact valid JSON object matching the schema now (keep each root_cause <= 2 short sentences)."
                            ),
                        }
                    )
                    continue
                break

            messages.append({"role": "assistant", "content": resp.text})
            tool_outputs: list[str] = []
            pruned_summary = None
            batch_parsed = parsed_calls[:8]
            exec_results = await asyncio.gather(*(_exec_tool(t_name, t_args) for t_name, t_args in batch_parsed))
            for (t_name, t_args), (result_str, p_sum) in zip(batch_parsed, exec_results, strict=True):
                tool_calls_count += 1
                if p_sum:
                    pruned_summary = p_sum
                self._append_jsonl(
                    log_path,
                    {
                        "ts": time.time(),
                        "event": "tool_result",
                        "turn": turn,
                        "tool": t_name,
                        "args": t_args,
                        "result_preview": result_str[:8000],
                    },
                )
                tool_outputs.append(f"<tool_result name=\"{t_name}\">\n{result_str[:9000]}\n</tool_result>")

            if pruned_summary:
                messages = [
                    {
                        "role": "user",
                        "content": (
                            f"[RETAINED_CONTEXT]\n{pruned_summary}\n\n"
                            f"[ORIGINAL_TASK]\n{task_prompt}"
                        ),
                    }
                ]

            ctx_chars = sum(len(str(m.get("content") or "")) for m in messages)
            if ctx_chars > self.cfg.budget.max_context_chars and len(messages) > 4:
                messages = [messages[0], *messages[-3:]]
                ctx_chars = sum(len(str(m.get("content") or "")) for m in messages)

            next_meter = self._format_meter(
                tier=tier,
                turn=min(turn + 1, turn_cap),
                max_turns=turn_cap,
                session_cost=session_cost,
                context_chars=ctx_chars,
                extra=meter_extra,
            )
            closing_nudge = (
                "\n[FINAL TURN] Do not emit more tool calls; output ONE concise grounded JSON block now "
                "(keep each root_cause/remediation <= 2 sentences to avoid max_tokens truncation)."
                if turn == turn_cap - 1
                else ""
            )
            messages.append(
                {
                    "role": "user",
                    "content": f"{next_meter}{closing_nudge}\n\n" + "\n\n".join(tool_outputs),
                }
            )

        # Post-loop recovery: rescue final-turn max_tokens truncation or empty content (no longer blocked by `turn < turn_cap`)
        if extract_strict_json_payload(final_text) is None and not repaired_once:
            repaired_once = True
            turns_used += 1
            if final_text.strip():
                messages.append({"role": "assistant", "content": final_text[:3000]})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "[FINAL_JSON_RECOVERY] Your previous turn was truncated at max_tokens or emitted no valid JSON block. "
                        "Do NOT call tools or write prose. Output ONLY ONE compact valid ```json``` object matching the requested schema "
                        "(keep each root_cause and remediation concise, <= 2 sentences)."
                    ),
                }
            )
            rec_kwargs: dict[str, Any] = {
                "tier": tier,
                "system_prompt": ZERO_TOOL_SYSTEM_PROMPT,
                "cached_prefix": cached_prefix,
                "messages": messages,
                "worker_session": session_id,
                "pattern": pattern,
                "repo": repo,
                "tools": (
                    OPENAI_TOOL_SCHEMAS
                    if (
                        use_native_tools
                        and tier_cfg.provider == "anthropic"
                        and tier_cfg.supports_tool_choice_none
                        and tool_calls_count > 0
                    )
                    else None
                ),
            }
            if rec_kwargs["tools"] is not None:
                rec_kwargs["tool_choice"] = "none"
            rec_resp = await self.router.complete(**rec_kwargs)
            session_cost += rec_resp.cost_usd
            self._append_jsonl(
                log_path,
                {
                    "ts": time.time(),
                    "event": "assistant_turn_recovery",
                    "turn": turns_used,
                    "model": rec_resp.model_name,
                    "input_tokens": rec_resp.input_tokens,
                    "cached_tokens": rec_resp.cached_tokens,
                    "output_tokens": rec_resp.output_tokens,
                    "cost_usd": rec_resp.cost_usd,
                    "content": rec_resp.text,
                },
            )
            if extract_strict_json_payload(rec_resp.text) is not None:
                final_text = rec_resp.text
            elif extract_json_payload(rec_resp.text) is not None and extract_json_payload(final_text) is None:
                final_text = rec_resp.text

        self._append_jsonl(
            log_path,
            {
                "ts": time.time(),
                "event": "session_end",
                "turns_used": turns_used,
                "tool_calls_count": tool_calls_count,
                "total_cost_usd": session_cost,
            },
        )
        return WorkerResult(
            session_id=session_id,
            pattern=pattern,
            tier=tier,
            final_text=final_text,
            turns_used=turns_used,
            total_cost_usd=session_cost,
            jsonl_log_path=log_path,
            tool_calls_count=tool_calls_count,
        )
