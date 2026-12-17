"""VOI-Router: Multi-provider tiered LLM router with KV Prefix Cache support and Meter telemetry.

Supports:
- `openai_compat` (OpenAI, DeepSeek, OpenRouter, vLLM, SiliconFlow, etc.)
- `anthropic` (Claude Messages API with explicit ephemeral `cache_control` on fixed prefixes)
- `gemini` (Google Generative Language REST API)

Automatically rotates API keys on rate limits / transient errors and records every call's
token usage, cached token ratio, USD cost, and latency into SQLite (`llm_telemetry`).
"""

from __future__ import annotations

import asyncio
import itertools
import json
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from arkhound.config import AppConfig, BudgetConfig, ModelTierConfig, validate_offline_gateway_allowlist
from arkhound.controller.state_db import StateDB


@dataclass(slots=True)
class LLMResponse:
    text: str
    model_tier: int
    model_name: str
    input_tokens: int
    cached_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: int
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    reasoning_text: str = ""


class BudgetExceededError(RuntimeError):
    """Raised when cumulative LLM spend reaches the configured hard ceiling."""


class VOIModelRouter:
    """Cost-aware multi-tier LLM client with uncertainty-driven escalation decisions."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self._key_cycles: dict[int, itertools.cycle[str]] = {}
        self._client: Any = None
        self._pace_lock: asyncio.Lock | None = None
        self._pace_loop: asyncio.AbstractEventLoop | None = None
        self._llm_sem: asyncio.Semaphore | None = None
        self._llm_sem_loop: asyncio.AbstractEventLoop | None = None
        self._last_dispatch_ts: float = 0.0
        self._rate_limit_until: float = 0.0
        self._audit_log_lock = threading.Lock()

    def _append_llm_audit_log(self, event: dict[str, Any]) -> None:
        """Persist complete LLM interaction records for post-contest audit compliance."""
        try:
            self.cfg.logs_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.cfg.logs_dir / "llm_audit.jsonl"
            line = json.dumps(event, ensure_ascii=False) + "\n"
            with self._audit_log_lock:
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
        except OSError:
            pass

    def _get_pace_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._pace_lock is None or self._pace_loop is not loop:
            self._pace_lock = asyncio.Lock()
            self._pace_loop = loop
        return self._pace_lock

    def _get_llm_semaphore(self) -> asyncio.Semaphore:
        """Global in-flight LLM request semaphore bound to the active event loop.

        Prevents nested parallelism (workers x parallel falsifiers + batch triage) from
        exceeding `cfg.budget.max_concurrency` against onsite gateways and 16 GB RAM caps.
        """
        loop = asyncio.get_running_loop()
        if self._llm_sem is None or self._llm_sem_loop is not loop:
            self._llm_sem = asyncio.Semaphore(max(1, int(self.cfg.budget.max_concurrency)))
            self._llm_sem_loop = loop
        return self._llm_sem

    async def _wait_pacing_slot(self, min_interval_s: float | None = None) -> None:
        """Stagger concurrent dispatches and honor shared 429 cooldowns to avoid thundering-herd rate limits."""
        interval = self.cfg.budget.dispatch_interval_s if min_interval_s is None else min_interval_s
        async with self._get_pace_lock():
            now = time.monotonic()
            target_ts = max(self._rate_limit_until, self._last_dispatch_ts + max(0.0, interval))
            if target_ts > now:
                await asyncio.sleep(target_ts - now)
            self._last_dispatch_ts = time.monotonic()

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ModuleNotFoundError as exc:
                raise RuntimeError("Live LLM API calls require httpx (`pip install httpx`).") from exc
            self._client = httpx.AsyncClient(
                limits=httpx.Limits(max_connections=40, max_keepalive_connections=20),
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _next_api_key(self, tier: int, tier_cfg: ModelTierConfig) -> str:
        if tier not in self._key_cycles:
            keys = tier_cfg.resolve_api_keys()
            if not keys:
                raise RuntimeError(
                    f"No API key resolved for Tier {tier}. Set one of: {', '.join(tier_cfg.api_key_envs)}"
                )
            self._key_cycles[tier] = itertools.cycle(keys)
        return next(self._key_cycles[tier])

    @staticmethod
    def compute_cost(
        tier_cfg: ModelTierConfig,
        input_tokens: int,
        cached_tokens: int,
        output_tokens: int,
    ) -> float:
        uncached_in = max(0, input_tokens - cached_tokens)
        return (
            (uncached_in / 1_000_000.0) * tier_cfg.input_cost_per_1m
            + (cached_tokens / 1_000_000.0) * tier_cfg.cached_input_cost_per_1m
            + (output_tokens / 1_000_000.0) * tier_cfg.output_cost_per_1m
        )

    @staticmethod
    def should_escalate_to_tier2(
        *,
        verdict: str,
        confidence: float,
        needs_escalation: bool,
        has_findings: bool,
        budget: BudgetConfig,
    ) -> bool:
        """VOI escalation trigger from Tier 1 fast triage to Tier 2 deep audit."""
        if needs_escalation or has_findings:
            return True
        if verdict in {"SUSPECT", "CANDIDATE", "UNCERTAIN"}:
            return True
        return budget.escalate_confidence_min <= confidence <= budget.escalate_confidence_max

    async def complete(
        self,
        *,
        tier: int,
        system_prompt: str,
        cached_prefix: str,
        messages: list[dict[str, Any]],
        worker_session: str,
        pattern: str,
        repo: str,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = None,
        max_retries: int = 3,
    ) -> LLMResponse:
        if self.db.get_total_spend_usd() >= self.cfg.budget.max_total_usd:
            cur = self.cfg.budget.budget_currency
            raise BudgetExceededError(
                f"Configured budget ceiling ({self.cfg.budget.max_total_usd:.2f} {cur}) reached."
            )

        validate_offline_gateway_allowlist(self.cfg, strict_onsite=False)
        tier_cfg = self.cfg.get_tier_config(tier)
        last_exc: Exception | None = None
        rate_limit_hits = 0
        max_rate_limit_retries = 6
        error_attempts = 0

        while error_attempts < max_retries:
            try:
                async with self._get_llm_semaphore():
                    await self._wait_pacing_slot()
                    api_key = self._next_api_key(tier, tier_cfg)
                    t0 = time.perf_counter()
                    parsed_tools: list[dict[str, Any]] = []
                    reasoning_text = ""
                    if tier_cfg.provider == "anthropic":
                        text, in_tok, cache_tok, out_tok, parsed_tools, reasoning_text = await self._call_anthropic(
                            tier_cfg,
                            api_key,
                            system_prompt,
                            cached_prefix,
                            messages,
                            tools=tools,
                            tool_choice=tool_choice,
                        )
                    elif tier_cfg.provider == "gemini":
                        text, in_tok, cache_tok, out_tok = await self._call_gemini(
                            tier_cfg, api_key, system_prompt, cached_prefix, messages
                        )
                    else:
                        text, in_tok, cache_tok, out_tok, parsed_tools, reasoning_text = await self._call_openai_compat(
                            tier_cfg,
                            api_key,
                            system_prompt,
                            cached_prefix,
                            messages,
                            tools=tools,
                            tool_choice=tool_choice,
                        )
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                cost = self.compute_cost(tier_cfg, in_tok, cache_tok, out_tok)
                self.db.record_llm_call(
                    worker_session=worker_session,
                    pattern=pattern,
                    repo=repo,
                    model_tier=tier,
                    model_name=tier_cfg.model,
                    input_tokens=in_tok,
                    cached_tokens=cache_tok,
                    output_tokens=out_tok,
                    cost_usd=cost,
                    latency_ms=latency_ms,
                )
                req_tail = [
                    {
                        "role": str(m.get("role") or ""),
                        "content": str(m.get("content") or "")[:4000],
                    }
                    for m in messages[-2:]
                ]
                self._append_llm_audit_log(
                    {
                        "ts": time.time(),
                        "worker_session": worker_session,
                        "pattern": pattern,
                        "repo": repo,
                        "tier": tier,
                        "provider": tier_cfg.provider,
                        "model": tier_cfg.model,
                        "input_tokens": in_tok,
                        "cached_tokens": cache_tok,
                        "output_tokens": out_tok,
                        "cost": round(cost, 6),
                        "currency": self.cfg.budget.budget_currency,
                        "latency_ms": latency_ms,
                        "messages_count": len(messages),
                        "system_prompt_preview": system_prompt[:2000],
                        "request_messages_tail": req_tail,
                        "last_user_preview": str(messages[-1].get("content") or "")[:4000] if messages else "",
                        "response_text": text[:16000],
                        "reasoning_text": reasoning_text[:16000],
                        "tool_calls": [{"name": tc.get("name"), "args": tc.get("args")} for tc in parsed_tools],
                    }
                )
                return LLMResponse(
                    text=text,
                    model_tier=tier,
                    model_name=tier_cfg.model,
                    input_tokens=in_tok,
                    cached_tokens=cache_tok,
                    output_tokens=out_tok,
                    cost_usd=cost,
                    latency_ms=latency_ms,
                    tool_calls=parsed_tools,
                    reasoning_text=reasoning_text,
                )
            except (BudgetExceededError, RuntimeError):
                raise
            except Exception as exc:  # noqa: BLE001
                resp_obj = getattr(exc, "response", None)
                status = int(getattr(resp_obj, "status_code", 0) or 0)
                if status in {401, 402, 403}:
                    raise BudgetExceededError(
                        f"Tier {tier} ({tier_cfg.model}) halted cleanly on HTTP {status}: {exc}"
                    ) from exc
                last_exc = exc
                if status in {429, 503, 529} and rate_limit_hits < max_rate_limit_retries:
                    rate_limit_hits += 1
                    retry_after = 0.0
                    headers = getattr(resp_obj, "headers", None)
                    if headers is not None:
                        ra_raw = headers.get("retry-after") or headers.get("Retry-After")
                        try:
                            retry_after = float(ra_raw) if ra_raw else 0.0
                        except ValueError:
                            retry_after = 0.0
                    backoff = max(retry_after, min(25.0, 1.5 * (1.8 ** (rate_limit_hits - 1)))) + random.uniform(
                        0.3, 1.2
                    )
                    self._rate_limit_until = max(self._rate_limit_until, time.monotonic() + min(backoff, 4.0))
                    await asyncio.sleep(backoff)
                    continue
                error_attempts += 1
                await asyncio.sleep(min(20.0, 2.0 * (2 ** (error_attempts - 1))))

        raise RuntimeError(f"Tier {tier} ({tier_cfg.model}) failed after {max_retries} attempts: {last_exc}")

    async def _call_openai_compat(
        self,
        tier_cfg: ModelTierConfig,
        api_key: str,
        system_prompt: str,
        cached_prefix: str,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = None,
    ) -> tuple[str, int, int, int, list[dict[str, Any]], str]:
        base = tier_cfg.base_url.rstrip("/")
        parsed_url = urlparse(base)
        if base.endswith("/chat/completions"):
            url = base
        elif not parsed_url.path or parsed_url.path == "/":
            url = f"{base}/v1/chat/completions"
        else:
            url = f"{base}/chat/completions"
        full_system = system_prompt if not cached_prefix else f"{system_prompt}\n\n{cached_prefix}"
        payload: dict[str, Any] = {
            "model": tier_cfg.model,
            "temperature": tier_cfg.temperature,
            "max_tokens": tier_cfg.max_tokens,
            "messages": [{"role": "system", "content": full_system}, *messages],
        }
        if tools and not (tool_choice == "none" and not tier_cfg.supports_tool_choice_none):
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"
        resp = await self._get_client().post(
            url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=tier_cfg.timeout_s,
        )
        resp.raise_for_status()
        data = resp.json()
        msg = data["choices"][0]["message"]
        raw_tcs = msg.get("tool_calls") or []
        reasoning_text = str(msg.get("reasoning_content") or "")
        text = str(msg.get("content") or "")
        if not text and not raw_tcs and reasoning_text:
            text = reasoning_text
        parsed_tools: list[dict[str, Any]] = []
        for tc in raw_tcs:
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    args_obj = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    args_obj = {}
            elif isinstance(raw_args, dict):
                args_obj = raw_args
            else:
                args_obj = {}
            if fn.get("name"):
                parsed_tools.append(
                    {
                        "id": str(tc.get("id") or f"call_{len(parsed_tools)}"),
                        "name": str(fn["name"]),
                        "args": args_obj if isinstance(args_obj, dict) else {},
                        "raw": tc,
                    }
                )
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens", 0))
        out_tok = int(usage.get("completion_tokens", 0))
        details = usage.get("prompt_tokens_details") or {}
        cache_tok = int(details.get("cached_tokens", usage.get("prompt_cache_hit_tokens", 0)))
        return text, in_tok, cache_tok, out_tok, parsed_tools, reasoning_text

    @staticmethod
    def _to_anthropic_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert OpenAI function tool schemas into Anthropic Messages API tool schemas."""
        out: list[dict[str, Any]] = []
        for tool in tools:
            if "input_schema" in tool and "name" in tool:
                out.append(tool)
                continue
            fn = tool.get("function") or {}
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            out.append(
                {
                    "name": name,
                    "description": str(fn.get("description") or ""),
                    "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
                }
            )
        return out

    @staticmethod
    def _to_anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Translate OpenAI-format message history (including tool calls/results) into alternating Anthropic blocks."""
        out: list[dict[str, Any]] = []

        def _append_blocks(role: str, blocks: list[dict[str, Any]]) -> None:
            if not blocks:
                return
            if out and out[-1]["role"] == role:
                existing = out[-1]["content"]
                if isinstance(existing, str):
                    out[-1]["content"] = [{"type": "text", "text": existing}, *blocks]
                else:
                    existing.extend(blocks)
            else:
                out.append({"role": role, "content": list(blocks)})

        for msg in messages:
            role = str(msg.get("role") or "user")
            if role == "tool":
                _append_blocks(
                    "user",
                    [
                        {
                            "type": "tool_result",
                            "tool_use_id": str(msg.get("tool_call_id") or ""),
                            "content": str(msg.get("content") or ""),
                        }
                    ],
                )
                continue

            if role == "assistant":
                blocks: list[dict[str, Any]] = []
                text_content = msg.get("content")
                if isinstance(text_content, list):
                    blocks.extend(text_content)
                elif isinstance(text_content, str) and text_content.strip():
                    blocks.append({"type": "text", "text": text_content})
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    name = str(tc.get("name") or fn.get("name") or "").strip()
                    if not name:
                        continue
                    raw_args = tc.get("args") if isinstance(tc.get("args"), dict) else fn.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            args_obj = json.loads(raw_args) if raw_args.strip() else {}
                        except json.JSONDecodeError:
                            args_obj = {}
                    elif isinstance(raw_args, dict):
                        args_obj = raw_args
                    else:
                        args_obj = {}
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": str(tc.get("id") or f"call_{len(blocks)}"),
                            "name": name,
                            "input": args_obj if isinstance(args_obj, dict) else {},
                        }
                    )
                if not blocks:
                    blocks.append({"type": "text", "text": "(empty)"})
                _append_blocks("assistant", blocks)
                continue

            content = msg.get("content")
            if isinstance(content, list):
                _append_blocks("user", content)
            else:
                txt = str(content or "")
                if txt:
                    _append_blocks("user", [{"type": "text", "text": txt}])

        return out

    async def _call_anthropic(
        self,
        tier_cfg: ModelTierConfig,
        api_key: str,
        system_prompt: str,
        cached_prefix: str,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = None,
    ) -> tuple[str, int, int, int, list[dict[str, Any]], str]:
        base = tier_cfg.base_url.rstrip("/")
        if base.endswith("/messages"):
            url = base
        elif base.endswith("/v1"):
            url = f"{base}/messages"
        else:
            url = f"{base}/v1/messages"
        use_cache = bool(tier_cfg.supports_prompt_cache)
        system_blocks: list[dict[str, Any]] = [{"type": "text", "text": system_prompt}]
        if cached_prefix:
            blk: dict[str, Any] = {"type": "text", "text": cached_prefix}
            if use_cache:
                blk["cache_control"] = {"type": "ephemeral"}
            system_blocks.append(blk)
        ant_messages = self._to_anthropic_messages(messages)
        if use_cache:
            # Rolling multi-turn prompt cache breakpoint on the latest user turn so turns 1..k-1 stay KV-cached
            for msg in reversed(ant_messages):
                if msg.get("role") == "user":
                    content = msg.get("content")
                    if isinstance(content, list) and content and isinstance(content[-1], dict):
                        content[-1] = {**content[-1], "cache_control": {"type": "ephemeral"}}
                    break
        payload: dict[str, Any] = {
            "model": tier_cfg.model,
            "max_tokens": tier_cfg.max_tokens,
            "temperature": tier_cfg.temperature,
            "system": system_blocks,
            "messages": ant_messages,
        }
        if tier_cfg.thinking == "disabled":
            payload["thinking"] = {"type": "disabled"}
        elif tier_cfg.thinking == "hybrid" and tools and tool_choice != "none":
            # Fast tool-gathering turns skip extended thinking; final no-tool verdict turns use full reasoning!
            payload["thinking"] = {"type": "disabled"}
        if tools and not (tool_choice == "none" and not tier_cfg.supports_tool_choice_none):
            ant_tools = self._to_anthropic_tools(tools)
            if ant_tools:
                payload["tools"] = ant_tools
                if tool_choice == "none":
                    payload["tool_choice"] = {"type": "none"}
                else:
                    payload["tool_choice"] = {"type": "auto"}
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        resp = await self._get_client().post(
            url,
            headers=headers,
            json=payload,
            timeout=tier_cfg.timeout_s,
        )
        # Graceful HTTP 400 fallback for strict Anthropic-compatible gateways that reject optional fields
        if resp.status_code == 400 and (
            use_cache or "thinking" in payload or (tool_choice == "none" and "tools" in payload)
        ):
            clean_sys = [{k: v for k, v in b.items() if k != "cache_control"} for b in system_blocks]
            clean_msgs: list[dict[str, Any]] = []
            for m in ant_messages:
                c = m.get("content")
                if isinstance(c, list):
                    clean_msgs.append(
                        {
                            **m,
                            "content": [
                                {k: v for k, v in blk.items() if k != "cache_control"} if isinstance(blk, dict) else blk
                                for blk in c
                            ],
                        }
                    )
                else:
                    clean_msgs.append(m)
            fallback_payload: dict[str, Any] = {
                "model": tier_cfg.model,
                "max_tokens": tier_cfg.max_tokens,
                "temperature": tier_cfg.temperature,
                "system": clean_sys,
                "messages": clean_msgs,
            }
            if tools and tool_choice != "none":
                ant_tools = self._to_anthropic_tools(tools)
                if ant_tools:
                    fallback_payload["tools"] = ant_tools
                    fallback_payload["tool_choice"] = {"type": "auto"}
            resp = await self._get_client().post(
                url,
                headers=headers,
                json=fallback_payload,
                timeout=tier_cfg.timeout_s,
            )
        resp.raise_for_status()
        data = resp.json()
        blocks = data.get("content") or []
        parts = [str(b.get("text") or "") for b in blocks if b.get("type") == "text"]
        thinking_parts = [str(b.get("thinking") or "") for b in blocks if b.get("type") == "thinking"]
        reasoning_text = "\n".join(p for p in thinking_parts if p)
        text = "\n".join(p for p in parts if p)
        parsed_tools: list[dict[str, Any]] = []
        for b in blocks:
            if b.get("type") != "tool_use" or not b.get("name"):
                continue
            tc_id = str(b.get("id") or f"call_{len(parsed_tools)}")
            t_name = str(b["name"])
            t_args = b.get("input") if isinstance(b.get("input"), dict) else {}
            parsed_tools.append(
                {
                    "id": tc_id,
                    "name": t_name,
                    "args": t_args,
                    "raw": {
                        "id": tc_id,
                        "type": "function",
                        "function": {
                            "name": t_name,
                            "arguments": json.dumps(t_args, ensure_ascii=False),
                        },
                    },
                }
            )
        usage = data.get("usage") or {}
        cache_tok = int(usage.get("cache_read_input_tokens", 0))
        in_tok = int(usage.get("input_tokens", 0)) + cache_tok + int(usage.get("cache_creation_input_tokens", 0))
        out_tok = int(usage.get("output_tokens", 0))
        return text, in_tok, cache_tok, out_tok, parsed_tools, reasoning_text

    async def _call_gemini(
        self,
        tier_cfg: ModelTierConfig,
        api_key: str,
        system_prompt: str,
        cached_prefix: str,
        messages: list[dict[str, str]],
    ) -> tuple[str, int, int, int]:
        base = tier_cfg.base_url.rstrip("/") or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{tier_cfg.model}:generateContent?key={api_key}"
        full_system = system_prompt if not cached_prefix else f"{system_prompt}\n\n{cached_prefix}"
        contents = [
            {
                "role": "model" if m["role"] == "assistant" else "user",
                "parts": [{"text": m["content"]}],
            }
            for m in messages
        ]
        payload = {
            "systemInstruction": {"parts": [{"text": full_system}]},
            "contents": contents,
            "generationConfig": {
                "temperature": tier_cfg.temperature,
                "maxOutputTokens": tier_cfg.max_tokens,
            },
        }
        resp = await self._get_client().post(url, json=payload, timeout=tier_cfg.timeout_s)
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates") or []
        parts = candidates[0]["content"]["parts"] if candidates else []
        text = "\n".join(str(p.get("text", "")) for p in parts)
        meta = data.get("usageMetadata") or {}
        in_tok = int(meta.get("promptTokenCount", 0))
        cache_tok = int(meta.get("cachedContentTokenCount", 0))
        out_tok = int(meta.get("candidatesTokenCount", 0))
        return text, in_tok, cache_tok, out_tok
