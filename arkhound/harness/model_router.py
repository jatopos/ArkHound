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
import email.utils
import itertools
import json
import logging
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from arkhound.config import AppConfig, BudgetConfig, ModelTierConfig
from arkhound.controller.state_db import StateDB

logger = logging.getLogger(__name__)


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


class TransientLLMError(RuntimeError):
    """Recoverable rate-limit (429/503/529) or stream/transport disconnect error."""

    def __init__(
        self,
        message: str,
        *,
        tier: int = 0,
        status_code: int = 0,
        is_rate_limit: bool = False,
        is_disconnect: bool = False,
        retry_after_s: float = 0.0,
    ) -> None:
        super().__init__(message)
        self.tier = tier
        self.status_code = status_code
        self.is_rate_limit = is_rate_limit
        self.is_disconnect = is_disconnect
        self.retry_after_s = retry_after_s


_TRANSIENT_EXC_NAMES: frozenset[str] = frozenset(
    {
        "TimeoutError",
        "ConnectError",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "ReadError",
        "WriteError",
        "CloseError",
        "RemoteProtocolError",
        "LocalProtocolError",
        "NetworkError",
        "TransportError",
        "StreamError",
        "ProxyError",
        "ProtocolError",
        "ConnectionResetError",
        "ConnectionAbortedError",
        "ConnectionRefusedError",
        "BrokenPipeError",
        "JSONDecodeError",
    }
)


def parse_retry_after_seconds(resp_obj: Any, *, max_seconds: float = 60.0) -> float:
    """Parse HTTP `Retry-After` (numeric seconds or RFC-7231 date) or rate-limit reset headers."""
    headers = getattr(resp_obj, "headers", None)
    if headers is None:
        return 0.0
    raw = (
        headers.get("retry-after")
        or headers.get("Retry-After")
        or headers.get("x-ratelimit-reset-after")
        or headers.get("X-RateLimit-Reset-After")
    )
    if not raw:
        return 0.0
    text = str(raw).strip()
    try:
        return max(0.0, min(max_seconds, float(text)))
    except ValueError:
        pass
    try:
        dt_val = email.utils.parsedate_to_datetime(text)
        if dt_val is not None:
            delta = dt_val.timestamp() - time.time()
            return max(0.0, min(max_seconds, delta))
    except (TypeError, ValueError, OverflowError):
        pass
    return 0.0


def classify_transient_error(exc: Exception) -> tuple[bool, bool, bool, int, float]:
    """Classify an LLM exception as `(is_transient, is_rate_limit, is_disconnect, status_code, retry_after_s)`."""
    if isinstance(exc, TransientLLMError):
        return True, exc.is_rate_limit, exc.is_disconnect, exc.status_code, exc.retry_after_s

    resp_obj = getattr(exc, "response", None)
    status = int(getattr(resp_obj, "status_code", 0) or 0)
    retry_after = parse_retry_after_seconds(resp_obj) if resp_obj is not None else 0.0

    if status in {420, 429, 503, 529}:
        return True, True, False, status, retry_after
    if status in {408, 500, 502, 504, 520, 521, 522, 523, 524}:
        return True, False, True, status, retry_after

    exc_name = type(exc).__name__
    if (
        isinstance(exc, (asyncio.TimeoutError, TimeoutError, ConnectionError, json.JSONDecodeError))
        or exc_name in _TRANSIENT_EXC_NAMES
    ):
        return True, False, True, status, retry_after

    msg = str(exc).lower()
    if any(
        tok in msg
        for tok in (
            "429",
            "rate limit",
            "rate_limit",
            "too many requests",
            "overloaded",
            "quota exceeded",
            "throttl",
            "1302",
            "1305",
            "并发",
            "限流",
            "频繁",
        )
    ):
        return True, True, False, status or 429, retry_after
    if any(
        tok in msg
        for tok in (
            "server disconnected",
            "connection reset",
            "broken pipe",
            "eof occurred",
            "premature end",
            "incomplete chunked",
            "timed out",
            "timeout",
            "bad gateway",
            "gateway timeout",
            "service unavailable",
            "temporarily unavailable",
            "busy",
        )
    ):
        return True, False, True, status, retry_after

    return False, False, False, status, retry_after


def is_transient_llm_exception(exc: Exception) -> bool:
    """Return True if an exception represents a recoverable 429/5xx/stream-disconnect failure."""
    if isinstance(exc, BudgetExceededError):
        return False
    is_trans, _, _, _, _ = classify_transient_error(exc)
    return is_trans


class VOIModelRouter:
    """Cost-aware multi-tier LLM client with uncertainty-driven escalation and 429/stream self-healing."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self._key_cycles: dict[int, itertools.cycle[str]] = {}
        self._client: Any = None
        self._client_reset_lock: asyncio.Lock | None = None
        self._pace_lock: asyncio.Lock | None = None
        self._last_dispatch_ts: float = 0.0
        self._rate_limit_until: float = 0.0
        self._dynamic_interval_s: float = max(0.0, float(cfg.budget.dispatch_interval_s))
        self._consecutive_ok: int = 0
        self._consecutive_transient: int = 0
        self._rate_limit_events: int = 0
        self._disconnect_events: int = 0
        self._client_resets: int = 0
        self._tier_fallbacks: int = 0
        self._backoff_scale: float = 1.0  # Test hook: scale sleep durations cleanly in unit tests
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
        if self._pace_lock is None:
            self._pace_lock = asyncio.Lock()
        return self._pace_lock

    def _get_client_reset_lock(self) -> asyncio.Lock:
        if self._client_reset_lock is None:
            self._client_reset_lock = asyncio.Lock()
        return self._client_reset_lock

    def get_health_snapshot(self) -> dict[str, Any]:
        """Return live self-healing telemetry (429 hits, stream disconnects, pool resets, tier fallbacks)."""
        return {
            "dynamic_interval_s": round(self._dynamic_interval_s, 3),
            "consecutive_transient": self._consecutive_transient,
            "rate_limit_events": self._rate_limit_events,
            "disconnect_events": self._disconnect_events,
            "client_resets": self._client_resets,
            "tier_fallbacks": self._tier_fallbacks,
        }

    async def _wait_pacing_slot(self, min_interval_s: float | None = None) -> None:
        """Stagger concurrent dispatches and honor AIMD + shared 429 cooldowns to prevent thundering herds."""
        base_interval = self.cfg.budget.dispatch_interval_s if min_interval_s is None else min_interval_s
        interval = max(0.0, base_interval, self._dynamic_interval_s) * self._backoff_scale
        async with self._get_pace_lock():
            now = time.monotonic()
            target_ts = max(self._rate_limit_until, self._last_dispatch_ts + interval)
            if target_ts > now:
                await asyncio.sleep(target_ts - now)
            self._last_dispatch_ts = time.monotonic()

    def _record_success_health(self) -> None:
        """Additive recovery: smoothly tighten dispatch pacing once calls stabilize."""
        self._consecutive_transient = 0
        self._consecutive_ok += 1
        base = max(0.0, float(self.cfg.budget.dispatch_interval_s))
        if self._consecutive_ok >= 3 and self._dynamic_interval_s > base:
            self._dynamic_interval_s = max(base, self._dynamic_interval_s * 0.75)
            self._consecutive_ok = 0

    def _record_transient_health(self, *, is_rate_limit: bool, shared_cooldown_s: float) -> None:
        """Multiplicative backoff: widen AIMD dispatch interval and pause peer workers together."""
        self._consecutive_ok = 0
        self._consecutive_transient += 1
        if is_rate_limit:
            self._rate_limit_events += 1
            self._dynamic_interval_s = min(6.0, max(0.6, max(self._dynamic_interval_s, 0.4) * 1.65))
        else:
            self._disconnect_events += 1
            self._dynamic_interval_s = min(4.0, max(0.4, max(self._dynamic_interval_s, 0.3) * 1.35))
        scaled_cool = max(0.0, shared_cooldown_s * self._backoff_scale)
        if scaled_cool > 0.0:
            self._rate_limit_until = max(self._rate_limit_until, time.monotonic() + scaled_cool)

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

    async def _reset_client(self) -> None:
        """Recycle the httpx AsyncClient pool after stream/TCP disconnects to drop broken keep-alive sockets."""
        async with self._get_client_reset_lock():
            old = self._client
            self._client = None
            if old is not None:
                self._client_resets += 1
                try:
                    await old.aclose()
                except Exception:  # noqa: BLE001
                    pass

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

    def _fallback_tiers_for(self, primary_tier: int) -> list[int]:
        """Return distinct alternate tiers whose `(provider, base_url, model)` differs and has valid API keys."""
        if primary_tier == 3:
            order = [2, 1]
        elif primary_tier == 2:
            order = [3, 1]
        else:
            order = [2, 3]
        primary_cfg = self.cfg.get_tier_config(primary_tier)
        seen_sigs: set[tuple[str, str, str]] = {
            (primary_cfg.provider, primary_cfg.base_url.rstrip("/"), primary_cfg.model)
        }
        out: list[int] = []
        for cand in order:
            c_cfg = self.cfg.get_tier_config(cand)
            sig = (c_cfg.provider, c_cfg.base_url.rstrip("/"), c_cfg.model)
            if sig in seen_sigs:
                continue
            if not c_cfg.resolve_api_keys():
                continue
            seen_sigs.add(sig)
            out.append(cand)
        return out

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
        allow_tier_fallback: bool = True,
    ) -> LLMResponse:
        if self.db.get_total_spend_usd() >= self.cfg.budget.max_total_usd:
            cur = self.cfg.budget.budget_currency
            raise BudgetExceededError(
                f"Configured budget ceiling ({self.cfg.budget.max_total_usd:.2f} {cur}) reached."
            )

        try:
            return await self._complete_single_tier(
                tier=tier,
                system_prompt=system_prompt,
                cached_prefix=cached_prefix,
                messages=messages,
                worker_session=worker_session,
                pattern=pattern,
                repo=repo,
                tools=tools,
                tool_choice=tool_choice,
                max_retries=max_retries,
            )
        except TransientLLMError as primary_exc:
            if not allow_tier_fallback:
                raise
            primary_cfg = self.cfg.get_tier_config(tier)
            last_exc: TransientLLMError = primary_exc
            for fb_tier in self._fallback_tiers_for(tier):
                fb_cfg = self.cfg.get_tier_config(fb_tier)
                self._tier_fallbacks += 1
                logger.warning(
                    "[ROUTER-FALLBACK] Tier %d (%s) hit transient exhaustion (%s); auto-falling back to Tier %d (%s)",
                    tier,
                    primary_cfg.model,
                    primary_exc,
                    fb_tier,
                    fb_cfg.model,
                )
                try:
                    return await self._complete_single_tier(
                        tier=fb_tier,
                        system_prompt=system_prompt,
                        cached_prefix=cached_prefix,
                        messages=messages,
                        worker_session=worker_session,
                        pattern=pattern,
                        repo=repo,
                        tools=tools,
                        tool_choice=tool_choice,
                        max_retries=max(2, min(max_retries, 3)),
                        max_rate_limit_retries=4,
                        max_transport_retries=3,
                    )
                except TransientLLMError as fb_exc:
                    last_exc = fb_exc
                    continue
            raise last_exc

    async def _complete_single_tier(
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
        max_rate_limit_retries: int = 10,
        max_transport_retries: int = 6,
    ) -> LLMResponse:
        tier_cfg = self.cfg.get_tier_config(tier)
        last_exc: Exception | None = None
        last_status = 0
        last_is_rl = False
        last_is_disc = False
        last_ra = 0.0
        rate_limit_hits = 0
        transport_hits = 0
        error_attempts = 0
        hard_timeout = max(15.0, float(tier_cfg.timeout_s) + 10.0)

        while error_attempts < max_retries:
            await self._wait_pacing_slot()
            api_key = self._next_api_key(tier, tier_cfg)
            t0 = time.perf_counter()
            try:
                parsed_tools: list[dict[str, Any]] = []
                if tier_cfg.provider == "anthropic":
                    text, in_tok, cache_tok, out_tok, parsed_tools = await asyncio.wait_for(
                        self._call_anthropic(
                            tier_cfg,
                            api_key,
                            system_prompt,
                            cached_prefix,
                            messages,
                            tools=tools,
                            tool_choice=tool_choice,
                        ),
                        timeout=hard_timeout,
                    )
                elif tier_cfg.provider == "gemini":
                    text, in_tok, cache_tok, out_tok = await asyncio.wait_for(
                        self._call_gemini(tier_cfg, api_key, system_prompt, cached_prefix, messages),
                        timeout=hard_timeout,
                    )
                else:
                    text, in_tok, cache_tok, out_tok, parsed_tools = await asyncio.wait_for(
                        self._call_openai_compat(
                            tier_cfg,
                            api_key,
                            system_prompt,
                            cached_prefix,
                            messages,
                            tools=tools,
                            tool_choice=tool_choice,
                        ),
                        timeout=hard_timeout,
                    )
                self._record_success_health()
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
                        "last_user_preview": str(messages[-1].get("content") or "")[:1500] if messages else "",
                        "response_text": text,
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
                )
            except (BudgetExceededError, TransientLLMError):
                raise
            except RuntimeError:
                raise
            except Exception as exc:  # noqa: BLE001
                is_trans, is_rl, is_disc, status, retry_after = classify_transient_error(exc)
                if status in {401, 402, 403}:
                    raise BudgetExceededError(
                        f"Tier {tier} ({tier_cfg.model}) halted cleanly on HTTP {status}: {exc}"
                    ) from exc
                last_exc = exc
                last_status = status
                last_is_rl = is_rl
                last_is_disc = is_disc
                last_ra = retry_after

                if is_rl and rate_limit_hits < max_rate_limit_retries:
                    rate_limit_hits += 1
                    base_backoff = min(35.0, 2.0 * (1.85 ** (rate_limit_hits - 1)))
                    backoff = max(retry_after, base_backoff) + random.uniform(0.3, 1.4)
                    shared_cool = min(30.0, max(retry_after, backoff * 0.75))
                    self._record_transient_health(is_rate_limit=True, shared_cooldown_s=shared_cool)
                    logger.warning(
                        "[ROUTER-HEAL] Tier %d (%s) HTTP %d rate-limit #%d/%d; sleeping %.1fs (shared cooldown %.1fs, pace %.2fs)",
                        tier,
                        tier_cfg.model,
                        status or 429,
                        rate_limit_hits,
                        max_rate_limit_retries,
                        backoff * self._backoff_scale,
                        shared_cool * self._backoff_scale,
                        self._dynamic_interval_s,
                    )
                    await asyncio.sleep(backoff * self._backoff_scale)
                    continue

                if is_disc and transport_hits < max_transport_retries:
                    transport_hits += 1
                    # Recycle broken keep-alive connections immediately so the retry opens a clean socket
                    await self._reset_client()
                    backoff = min(30.0, 2.0 * (1.8 ** (transport_hits - 1))) + random.uniform(0.25, 1.0)
                    shared_cool = min(15.0, backoff * 0.6)
                    self._record_transient_health(is_rate_limit=False, shared_cooldown_s=shared_cool)
                    logger.warning(
                        "[ROUTER-HEAL] Tier %d (%s) stream/transport disconnect #%d/%d (%s); reset pool & sleeping %.1fs",
                        tier,
                        tier_cfg.model,
                        transport_hits,
                        max_transport_retries,
                        f"{type(exc).__name__}: {exc}",
                        backoff * self._backoff_scale,
                    )
                    await asyncio.sleep(backoff * self._backoff_scale)
                    continue

                if is_trans:
                    # Exhausted dedicated transient retry budget; break immediately to allow tier fallback or scheduler requeue
                    break

                error_attempts += 1
                await asyncio.sleep(min(20.0, 2.0 * (2 ** (error_attempts - 1))) * self._backoff_scale)

        err_detail = f"{type(last_exc).__name__}: {last_exc}" if last_exc is not None else "unknown error"
        if last_is_rl or last_is_disc:
            raise TransientLLMError(
                f"Tier {tier} ({tier_cfg.model}) transient stream/rate-limit failure "
                f"(rl_retries={rate_limit_hits}, transport_retries={transport_hits}): {err_detail}",
                tier=tier,
                status_code=last_status,
                is_rate_limit=last_is_rl,
                is_disconnect=last_is_disc,
                retry_after_s=last_ra,
            )
        raise RuntimeError(f"Tier {tier} ({tier_cfg.model}) failed after {max_retries} attempts: {err_detail}")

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
    ) -> tuple[str, int, int, int, list[dict[str, Any]]]:
        base = tier_cfg.base_url.rstrip("/")
        parsed_url = urlparse(base)
        if not parsed_url.path or parsed_url.path == "/":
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
        if isinstance(data, dict) and data.get("error") and not data.get("choices"):
            raise ValueError(f"Gateway error payload: {json.dumps(data['error'], ensure_ascii=False)[:400]}")
        msg = data["choices"][0]["message"]
        text = str(msg.get("content") or "")
        if not text and msg.get("reasoning_content"):
            text = str(msg.get("reasoning_content") or "")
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
    ) -> tuple[str, int, int, int, list[dict[str, Any]]]:
        base = tier_cfg.base_url.rstrip("/")
        url = f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages"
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
        if isinstance(data, dict) and data.get("error") and not data.get("content"):
            raise ValueError(f"Gateway error payload: {json.dumps(data['error'], ensure_ascii=False)[:400]}")
        blocks = data.get("content") or []
        parts = [str(b.get("text") or "") for b in blocks if b.get("type") == "text"]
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
        return text, in_tok, cache_tok, out_tok, parsed_tools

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
