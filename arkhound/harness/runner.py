"""FreeHand-inspired minimal-intrusion Worker runner with automatic JSON-format repair.

Design principles (from FreeHand & ChainReactor 'Less Than Nothing'):
1. Short (~200-word) non-intrusive system instruction; never cage frontier models with rigid scripts.
2. Fixed repo/module context pinned as KV-cacheable prefix across cluster batches.
3. Live `[METER]` feedback (cost, tokens, turns left, context size) so the model self-regulates.
4. Self-managed context pruning (`prune_context`), 1-turn malformed-JSON repair, and append-only JSONL logs.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import extract_json_payload
from arkhound.controller.state_db import StateDB

from .model_router import VOIModelRouter
from .tools import RepoReadOnlyTools

TOOL_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)

MINIMAL_SYSTEM_PROMPT = """You are a senior systems security auditor analyzing OpenHarmony C/C++ source code.
Verify every claim directly against source files using the read-only inspection tools below.
Never invent file paths, symbols, or line numbers.

Available tools (emit one or more `<tool_call>{"name": "...", "args": {...}}</tool_call>` blocks per turn):
- read_lines: {"file_path": "rel/path.cpp", "start_line": 1, "end_line": 120}
- search_code: {"query": "SymbolOrPattern", "subdir": "", "max_hits": 25}
- find_definition: {"symbol": "ClassName::MethodOrStruct"}
- find_callers: {"symbol": "MethodName"}
- find_files: {"pattern": "*stub*.cpp"}
- git_blame_line: {"file_path": "rel/path.cpp", "line_no": 42}
- read_skill_card: {"card_name": "sa_ipc_audit.md"}  (use "list" to inspect available reference cards)
- prune_context: {"keep_summary": "concise factual state with exact file:line refs to retain"}

When you have gathered sufficient grounded evidence, stop calling tools and emit your final answer
as a single ```json ... ``` block matching the requested output schema.
Pay attention to the [METER] header: conserve turns and tokens, and return early if an entry point is clean."""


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
        meter = (
            f"[METER] tier={tier} | turn={turn}/{max_turns} | "
            f"session_cost=${session_cost:.4f} | total_spend=${total_spent:.2f}/${budget_max:.2f} | "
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
    ) -> WorkerResult:
        session_id = f"{pattern}-{repo}-{uuid.uuid4().hex[:8]}"
        log_path = self.cfg.logs_dir / f"{session_id}.jsonl"
        tools = RepoReadOnlyTools(repo_root, release_tag=self.cfg.release_tag)
        turn_cap = max_turns or self.cfg.budget.max_worker_turns

        self._append_jsonl(
            log_path,
            {
                "ts": time.time(),
                "event": "session_start",
                "session_id": session_id,
                "repo": repo,
                "pattern": pattern,
                "tier": tier,
            },
        )

        messages: list[dict[str, str]] = [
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

        for turn in range(1, turn_cap + 1):
            turns_used = turn
            resp = await self.router.complete(
                tier=tier,
                system_prompt=MINIMAL_SYSTEM_PROMPT,
                cached_prefix=cached_prefix,
                messages=messages,
                worker_session=session_id,
                pattern=pattern,
                repo=repo,
            )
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
                    "content": resp.text,
                },
            )

            raw_calls = TOOL_CALL_RE.findall(resp.text)
            if not raw_calls:
                if extract_json_payload(resp.text) is None and not repaired_once and turn < turn_cap:
                    repaired_once = True
                    messages.append({"role": "assistant", "content": resp.text})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "[FORMAT_REPAIR] Your previous reply did not contain a valid ```json ... ``` block. "
                                "Reformat your exact findings into ONE valid JSON object matching the requested schema now."
                            ),
                        }
                    )
                    continue
                break

            messages.append({"role": "assistant", "content": resp.text})
            tool_outputs: list[str] = []
            pruned_summary: str | None = None

            for raw_json in raw_calls[:6]:
                try:
                    call_obj = json.loads(raw_json)
                    t_name = str(call_obj.get("name", ""))
                    t_args = call_obj.get("args") or {}
                except json.JSONDecodeError as exc:
                    tool_outputs.append(f"[TOOL_PARSE_ERROR] {exc}")
                    continue

                tool_calls_count += 1
                if t_name == "prune_context":
                    pruned_summary = str(t_args.get("keep_summary", "")).strip()
                    result_str = "[CONTEXT_PRUNED] Retained structured summary."
                else:
                    result_str = tools.dispatch(t_name, t_args)

                self._append_jsonl(
                    log_path,
                    {
                        "ts": time.time(),
                        "event": "tool_result",
                        "turn": turn,
                        "tool": t_name,
                        "args": t_args,
                        "result_preview": result_str[:2500],
                    },
                )
                tool_outputs.append(f"<tool_result name=\"{t_name}\">\n{result_str[:6000]}\n</tool_result>")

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

            ctx_chars = sum(len(m["content"]) for m in messages)
            if ctx_chars > self.cfg.budget.max_context_chars and len(messages) > 4:
                messages = [messages[0], *messages[-3:]]
                ctx_chars = sum(len(m["content"]) for m in messages)

            next_meter = self._format_meter(
                tier=tier,
                turn=min(turn + 1, turn_cap),
                max_turns=turn_cap,
                session_cost=session_cost,
                context_chars=ctx_chars,
                extra=meter_extra,
            )
            closing_nudge = (
                "\n[FINAL TURN] Do not emit more tool calls; output your final grounded JSON now."
                if turn == turn_cap - 1
                else ""
            )
            messages.append(
                {
                    "role": "user",
                    "content": f"{next_meter}{closing_nudge}\n\n" + "\n\n".join(tool_outputs),
                }
            )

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
