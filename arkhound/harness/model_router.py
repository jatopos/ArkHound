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
import time
from dataclasses import dataclass, field
from typing import Any

from arkhound.config import AppConfig, BudgetConfig, ModelTierConfig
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


class BudgetExceededError(RuntimeError):
    """Raised when cumulative LLM spend reaches the configured hard ceiling."""


class VOIModelRouter:
    """Cost-aware multi-tier LLM client with uncertainty-driven escalation decisions."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self._key_cycles: dict[int, itertools.cycle[str]] = {}
        self._client: Any = None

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
        max_retries: int = 3,
    ) -> LLMResponse:
        if self.db.get_total_spend_usd() >= self.cfg.budget.max_total_usd:
            raise BudgetExceededError(
                f"Configured budget ceiling (${self.cfg.budget.max_total_usd:.2f}) reached."
            )

        tier_cfg = self.cfg.get_tier_config(tier)
        last_exc: Exception | None = None

        for attempt in range(max_retries):
            api_key = self._next_api_key(tier, tier_cfg)
            t0 = time.perf_counter()
            try:
                parsed_tools: list[dict[str, Any]] = []
                if tier_cfg.provider == "anthropic":
                    text, in_tok, cache_tok, out_tok = await self._call_anthropic(
                        tier_cfg, api_key, system_prompt, cached_prefix, messages
                    )
                elif tier_cfg.provider == "gemini":
                    text, in_tok, cache_tok, out_tok = await self._call_gemini(
                        tier_cfg, api_key, system_prompt, cached_prefix, messages
                    )
                else:
                    text, in_tok, cache_tok, out_tok, parsed_tools = await self._call_openai_compat(
                        tier_cfg, api_key, system_prompt, cached_prefix, messages, tools=tools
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
                )
            except (BudgetExceededError, RuntimeError):
                raise
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code if exc.response is not None else 0
                if status in {401, 402, 403}:
                    raise BudgetExceededError(
                        f"Tier {tier} ({tier_cfg.model}) halted cleanly on HTTP {status}: {exc}"
                    ) from exc
                last_exc = exc
                await asyncio.sleep(min(20.0, 2.0 * (2**attempt)))
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                await asyncio.sleep(min(20.0, 2.0 * (2**attempt)))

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
    ) -> tuple[str, int, int, int, list[dict[str, Any]]]:
        url = f"{tier_cfg.base_url.rstrip('/')}/chat/completions"
        full_system = system_prompt if not cached_prefix else f"{system_prompt}\n\n{cached_prefix}"
        payload: dict[str, Any] = {
            "model": tier_cfg.model,
            "temperature": tier_cfg.temperature,
            "max_tokens": tier_cfg.max_tokens,
            "messages": [{"role": "system", "content": full_system}, *messages],
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        resp = await self._get_client().post(
            url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=tier_cfg.timeout_s,
        )
        resp.raise_for_status()
        data = resp.json()
        msg = data["choices"][0]["message"]
        text = str(msg.get("content") or "")
        raw_tcs = msg.get("tool_calls") or []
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
        return text, in_tok, cache_tok, out_tok, parsed_tools

    async def _call_anthropic(
        self,
        tier_cfg: ModelTierConfig,
        api_key: str,
        system_prompt: str,
        cached_prefix: str,
        messages: list[dict[str, str]],
    ) -> tuple[str, int, int, int]:
        url = f"{tier_cfg.base_url.rstrip('/')}/v1/messages"
        system_blocks: list[dict[str, Any]] = [{"type": "text", "text": system_prompt}]
        if cached_prefix:
            system_blocks.append(
                {
                    "type": "text",
                    "text": cached_prefix,
                    "cache_control": {"type": "ephemeral"},
                }
            )
        payload = {
            "model": tier_cfg.model,
            "max_tokens": tier_cfg.max_tokens,
            "temperature": tier_cfg.temperature,
            "system": system_blocks,
            "messages": messages,
        }
        resp = await self._get_client().post(
            url,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=payload,
            timeout=tier_cfg.timeout_s,
        )
        resp.raise_for_status()
        data = resp.json()
        parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
        text = "\n".join(parts)
        usage = data.get("usage") or {}
        cache_tok = int(usage.get("cache_read_input_tokens", 0))
        in_tok = int(usage.get("input_tokens", 0)) + cache_tok + int(usage.get("cache_creation_input_tokens", 0))
        out_tok = int(usage.get("output_tokens", 0))
        return text, in_tok, cache_tok, out_tok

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
