"""Cybernetic Active SLAM Scheduler: continuous async worker pool, batched triage, falsifier, and SemBisect."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import Observer, extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.controller.variant_hunter import find_variant_nodes
from arkhound.harness.model_router import (
    BudgetExceededError,
    TransientLLMError,
    VOIModelRouter,
    is_transient_llm_exception,
)
from arkhound.harness.patterns import (
    build_batch_triage_task,
    build_cwe_prompt,
    build_deep_audit_task,
    build_falsifier_task,
    build_hard_escalation_task,
    build_module_prefix,
    build_patch_advisor_task,
    build_sem_bisect_prompt,
    build_triage_task,
)
from arkhound.harness.runner import WorkerRunner
from arkhound.infra.control_theory import (
    ControlAction,
    CyberneticPIDController,
    SignalReliabilityController,
    audit_reasoning_grounding,
)
from arkhound.infra.git_archaeology import (
    AdvisoryMirror,
    BisectResult,
    SemBisectEngine,
    async_ensure_git_repo_ready,
)
from arkhound.infra.info_theory import (
    OnlineShardEntropyTracker,
    code_structural_entropy,
    compute_beacon_optimal_stopping,
    compute_disagreement_jsd,
    ib_compress_source_slice,
)
from arkhound.infra.trust_slam.repo_sharding import (
    SubModuleShard,
    assign_file_to_shard,
    build_shard_context_summary,
    partition_repo_into_shards,
)

logger = logging.getLogger(__name__)


_DEFENSIVE_NON_BUG_PHRASES: tuple[str, ...] = (
    "非实际漏洞",
    "不构成可利用缺陷",
    "低风险提示",
    "防御性疑点",
    "理论性 low",
    "风险但已有上限",
    "not exploitable",
    "informational only",
    "defensive nit",
)
_IMPOSSIBLE_WITNESS_MARKERS: frozenset[str] = frozenset(
    {"none", "n/a", "null", "无", "不存在", "无法构造", "impossible", "no witness"}
)


def _evaluate_oblivul_and_severity_gate(
    finding: FindingRecord,
    parsed: dict[str, Any],
) -> tuple[bool, str, float]:
    """ObliVul + VulTrial hard FP gate for SURVIVED candidates.

    Returns `(keep_survived, gate_note, confidence_penalty)`.
    """
    sev = str(parsed.get("verified_severity") or finding.severity_est or "").strip().upper()
    title_l = str(finding.title or "").strip().lower()
    if sev in {"LOW", "INFO", "INFORMATIONAL", "NONE"}:
        return False, f"[ANTI-LOW-GATE] Demoted severity={sev} finding to KILLED_FP", 0.0
    if title_l.startswith(("low:", "[low]", "info:", "[info]")) or any(p in title_l for p in _DEFENSIVE_NON_BUG_PHRASES):
        return False, "[ANTI-LOW-GATE] Demoted low/defensive non-bug title to KILLED_FP", 0.0

    if "concrete_witness" in parsed:
        witness = str(parsed.get("concrete_witness") or "").strip()
        w_low = witness.lower()
        if not witness:
            return True, "[OBLIVUL-NO-WITNESS] Empty concrete_witness; penalizing confidence", 0.15
        if w_low in _IMPOSSIBLE_WITNESS_MARKERS or any(
            m in w_low for m in ("无法构造触发", "不可能触发", "no concrete witness", "impossible to trigger")
        ):
            return False, f"[OBLIVUL-DISPROVED] Non-constructible witness ({witness[:80]}) -> KILLED_FP", 0.0
    return True, "", 0.0


def _node_shard_id(node: SurfaceNode) -> str:
    if isinstance(node.auth_summary, dict):
        sid = str(node.auth_summary.get("shard_id") or "").strip()
        if sid:
            return sid
    mg = str(node.module_group or "").split("::", 1)[0].strip()
    return mg or "."


def diversify_frontier(
    nodes: list[SurfaceNode],
    *,
    max_nodes: int | None,
    per_file_decay: float = 15.0,
    max_per_file: int | None = 4,
    per_shard_decay: float = 8.0,
    max_per_shard: int | None = None,
) -> list[SurfaceNode]:
    """Active SLAM two-level spatial diversity (per-file + per-shard).

    Prevents both a single noisy stub file and a single giant subsystem shard from
    starving sibling subsystems in large repositories.
    """
    if not nodes:
        return []
    distinct_shards = {_node_shard_id(n) for n in nodes if _node_shard_id(n) != "."}
    use_shard_div = len(distinct_shards) >= 2 and (per_shard_decay > 0.0 or (max_per_shard is not None and max_per_shard > 0))

    file_counts: dict[str, int] = {}
    shard_counts: dict[str, int] = {}
    scored: list[tuple[float, float, int, SurfaceNode]] = []
    for idx, node in enumerate(nodes):
        seen_file = file_counts.get(node.file_path, 0)
        file_counts[node.file_path] = seen_file + 1
        eff_score = node.priority_score - per_file_decay * seen_file
        if use_shard_div:
            sid = _node_shard_id(node)
            seen_shard = shard_counts.get(sid, 0)
            shard_counts[sid] = seen_shard + 1
            eff_score -= per_shard_decay * seen_shard
        scored.append((eff_score, node.priority_score, -idx, node))
    scored.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)

    has_file_cap = max_per_file is not None and max_per_file > 0
    has_shard_cap = use_shard_div and max_per_shard is not None and max_per_shard > 0
    if not has_file_cap and not has_shard_cap:
        ordered = [t[3] for t in scored]
        return ordered[:max_nodes] if max_nodes is not None else ordered

    primary: list[SurfaceNode] = []
    overflow: list[SurfaceNode] = []
    picked_per_file: dict[str, int] = {}
    picked_per_shard: dict[str, int] = {}
    for _, _, _, node in scored:
        f_cnt = picked_per_file.get(node.file_path, 0)
        sid = _node_shard_id(node)
        s_cnt = picked_per_shard.get(sid, 0)
        file_ok = (not has_file_cap) or (f_cnt < max_per_file)  # type: ignore[operator]
        shard_ok = (not has_shard_cap) or (s_cnt < max_per_shard)  # type: ignore[operator]
        if file_ok and shard_ok:
            picked_per_file[node.file_path] = f_cnt + 1
            picked_per_shard[sid] = s_cnt + 1
            primary.append(node)
        else:
            overflow.append(node)
    ordered = primary + overflow
    return ordered[:max_nodes] if max_nodes is not None else ordered


class CyberneticScheduler:
    """Closed-loop controller driving coverage frontier to zero with continuous async concurrency."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.runner = WorkerRunner(cfg, db, router)
        self.advisory_mirror = AdvisoryMirror.from_env_or_path(cfg.resolve_advisory_mirror_root())
        self._transient_requeue_base_s: float = 10.0
        self._max_node_transient_retries: int = 2

    @staticmethod
    def _read_source_slice(
        repo_root: Path,
        rel_path: str,
        start_line: int,
        end_line: int,
        *,
        pad_before: int = 0,
        pad_after: int = 0,
        max_lines: int = 240,
    ) -> str:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            return f"// [Source file unavailable: {rel_path}]"
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        lo = max(1, start_line - pad_before)
        hi = min(len(lines), max(lo, min(end_line + pad_after, lo + max_lines)))
        return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))

    async def _eval_sem_bisect_predicate(
        self,
        *,
        repo: str,
        session_id: str,
        tier: int,
        snapshot: str,
        diff_text: str,
        predicate: str,
    ) -> tuple[bool, str]:
        prompt = build_sem_bisect_prompt(snapshot, diff_text, predicate)
        resp = await self.router.complete(
            tier=tier,
            system_prompt="You are a precise C/C++ static semantics oracle for git bisect. Output JSON only.",
            cached_prefix="",
            messages=[{"role": "user", "content": prompt}],
            worker_session=session_id,
            pattern="sem_bisect",
            repo=repo,
        )
        parsed = extract_json_payload(resp.text) or {}
        return bool(parsed.get("has_flaw", False)), str(parsed.get("rationale", ""))

    async def bisect_finding_full(self, finding: FindingRecord, *, symbol_hint: str | None = None) -> BisectResult | None:
        """On-demand lazy O(log k) SemBisect-Blame returning full BisectResult (introducing + blame anchor + exposure hint)."""
        git_root = await async_ensure_git_repo_ready(self.cfg, finding.repo)
        if git_root is None or not (git_root / ".git").exists():
            return None
        git_engine = SemBisectEngine(git_root)
        baseline_ref = self.cfg.resolve_baseline_ref(finding.repo)
        node = self.db.get_surface_node(finding.node_id)
        bisect_res = await git_engine.semantic_bisect(
            ref=baseline_ref,
            file_path=finding.file_path,
            trigger_line=finding.trigger_line,
            predicate=finding.root_predicate or finding.root_cause,
            evaluator=lambda snap, diff, pred: self._eval_sem_bisect_predicate(
                repo=finding.repo,
                session_id=f"lazy-bisect-{finding.finding_id}",
                tier=2,
                snapshot=snap,
                diff_text=diff,
                predicate=pred,
            ),
            func_start=node.start_line if node else None,
            func_end=node.end_line if node else None,
            symbol_hint=symbol_hint or (node.symbol if node else None),
        )
        if bisect_res.introducing_commit:
            finding.intro_commit = bisect_res.introducing_commit
            self.db.upsert_finding(finding)
        return bisect_res

    async def bisect_finding(self, finding: FindingRecord, *, symbol_hint: str | None = None) -> str | None:
        """On-demand lazy O(log k) SemBisect-Blame for a single confirmed finding (used after L1 hits)."""
        res = await self.bisect_finding_full(finding, symbol_hint=symbol_hint)
        if res is None:
            return finding.intro_commit
        return res.introducing_commit

    async def batch_triage_nodes(
        self,
        nodes: list[SurfaceNode],
        *,
        module_prefix: str,
    ) -> tuple[list[SurfaceNode], list[SurfaceNode]]:
        """Zero-tool single-turn batch screening for 2-5 short sibling nodes; returns (clean_nodes, suspect_nodes)."""
        if len(nodes) < 2:
            return [], list(nodes)
        repo_name = nodes[0].repo
        repo_root = self.cfg.resolve_repo_path(repo_name)
        items = [
            (
                n,
                self._read_source_slice(
                    repo_root,
                    n.file_path,
                    n.start_line,
                    n.end_line,
                    pad_before=15,
                    pad_after=20,
                    max_lines=100,
                ),
            )
            for n in nodes
        ]
        res = await self.runner.run(
            repo=repo_name,
            repo_root=repo_root,
            pattern="batch_triage",
            tier=1,
            task_prompt=build_batch_triage_task(items),
            cached_prefix=module_prefix,
            max_turns=2,
            meter_extra=f"batch_n={len(nodes)}",
            allow_tools=False,
        )
        parsed = extract_json_payload(res.final_text) or {}
        raw_results = parsed.get("results") or []
        by_id = {str(r.get("node_id", "")): r for r in raw_results if isinstance(r, dict)}

        clean: list[SurfaceNode] = []
        suspect: list[SurfaceNode] = []
        for n in nodes:
            entry = by_id.get(n.node_id)
            if not entry:
                suspect.append(n)
                continue
            verdict = str(entry.get("verdict", "SUSPECT")).upper()
            conf = float(entry.get("confidence", 0.5))
            if verdict == "CLEAN" and conf >= 0.72:
                self.db.update_node_status(n.node_id, "AUDITED_CLEAN", assigned_tier=1)
                clean.append(n)
            else:
                suspect.append(n)
        return clean, suspect

    async def audit_single_node(
        self,
        node: SurfaceNode,
        *,
        module_prefix: str,
        mode: str = "0day",
        run_bisect: bool = False,
        check_upstream: bool = False,
        generate_remediation: bool = False,
        skip_triage: bool = False,
        exclude_locations: list[tuple[str, int]] | None = None,
        jsd_budget: list[int] | None = None,
        beacon_budget: list[int] | None = None,
        control_action: ControlAction | None = None,
        telemetry_out: dict[str, int] | None = None,
    ) -> list[FindingRecord]:
        """Run VOI-escalated audit pipeline with pre-loaded surrounding context & parallel tool calls."""
        repo_root = self.cfg.resolve_repo_path(node.repo)
        observer = Observer(self.db, repo_root, required_subdir=self.cfg.resolve_repo_subdir(node.repo))
        # Pre-load ±25/±30 lines so sibling methods (e.g. Lock-Delta twins) and file globals are visible on Turn 1!
        is_engine_window = node.archetype == "ENGINE_SUBDIR"
        src_slice = self._read_source_slice(
            repo_root,
            node.file_path,
            node.start_line,
            node.end_line,
            pad_before=15 if is_engine_window else 25,
            pad_after=15 if is_engine_window else 30,
            max_lines=480 if is_engine_window else 240,
        )
        # Information-Bottleneck context compression: collapse low-MI log/comment runs on long functions
        src_slice, ib_meta = ib_compress_source_slice(
            src_slice,
            compress_threshold=280 if is_engine_window else 135,
        )
        if ib_meta.get("compressed"):
            logger.debug(
                "[IB-SLICE] %s:%s compressed %d -> %d lines (ratio=%.2f)",
                Path(node.file_path).name,
                node.symbol,
                ib_meta["orig_lines"],
                ib_meta["kept_lines"],
                ib_meta["ratio"],
            )
        onsite = mode == "onsite"
        candidates: list[FindingRecord] = []
        triage_conf = 0.0
        triage_escalate = True

        # Cohesive ENGINE_SUBDIR windows go directly to focused multi-bug DeepAudit -> independent Falsifier
        if is_engine_window and (node.end_line - node.start_line) >= 60:
            skip_triage = True
        # When Tier-1 and Tier-2 use the exact same model, skip redundant per-node triage (batch_triage handles fast screening)
        if self.cfg.tier1.model == self.cfg.tier2.model:
            skip_triage = True

        if not skip_triage:
            # Stage 1: Tier-1 fast triage (capped turns; pre-loaded context cuts round-trips sharply)
            triage_turns = 3 if onsite else min(5, self.cfg.budget.max_worker_turns)
            triage_res = await self.runner.run(
                repo=node.repo,
                repo_root=repo_root,
                pattern="triage",
                tier=1,
                task_prompt=build_triage_task(node, src_slice),
                cached_prefix=module_prefix,
                max_turns=triage_turns,
                meter_extra=f"node={node.symbol}",
            )
            triage_obs = observer.ingest_audit_result(
                node_id=node.node_id,
                repo=node.repo,
                worker_session=triage_res.session_id,
                raw_output=triage_res.final_text,
            )
            candidates = list(triage_obs.get("findings", []))
            triage_conf = float(triage_obs.get("confidence", 0.5))
            triage_escalate = self.router.should_escalate_to_tier2(
                verdict=str(triage_obs.get("status", "CLEAN")),
                confidence=triage_conf,
                needs_escalation=bool(triage_obs.get("escalate", False)),
                has_findings=bool(candidates),
                budget=self.cfg.budget,
            )
            if not triage_escalate:
                self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=1)
                return []

        # Stage 2: Tier-2 DeepAudit (in onsite mode, skip redundant Tier-2 if Tier-1 already produced a high-conf finding)
        skip_tier2 = onsite and bool(candidates) and triage_conf >= 0.78
        if not skip_tier2:
            self.db.update_node_status(node.node_id, "TRIAGED", assigned_tier=2)
            logger.info("[DEEP] %s:%s (P=%.1f)", Path(node.file_path).name, node.symbol, node.priority_score)
            prior_evidence = self.db.get_evidence_for_node(node.node_id)
            span_lines = max(1, node.end_line - node.start_line + 1)
            has_delegates = bool((node.auth_summary or {}).get("delegated_targets"))
            if onsite:
                if is_engine_window or span_lines > 100 or has_delegates or node.priority_score >= 95.0:
                    deep_turns = min(8, self.cfg.budget.max_worker_turns)
                elif span_lines <= 40:
                    deep_turns = min(5, self.cfg.budget.max_worker_turns)
                else:
                    deep_turns = min(6, self.cfg.budget.max_worker_turns)
            else:
                deep_turns = self.cfg.budget.max_worker_turns
            if control_action is not None and control_action.deep_turn_delta != 0:
                deep_turns = max(4, min(self.cfg.budget.max_worker_turns, deep_turns + control_action.deep_turn_delta))
            deep_prompt = build_deep_audit_task(node, src_slice, prior_evidence, concise=onsite)
            if exclude_locations:
                rel_excl = [
                    f"{fp}:{ln}"
                    for fp, ln in exclude_locations
                    if fp == node.file_path or Path(fp).name == Path(node.file_path).name
                ]
                if rel_excl:
                    deep_prompt += (
                        "\n\n[CONTINUE EXPLORATION — ALREADY REPORTED LOCATIONS (DO NOT REPEAT)]:\n"
                        + ", ".join(rel_excl[:25])
                        + "\nIgnore those exact lines and look deeper for OTHER distinct bugs "
                        "(e.g., error-path leaks/UAF/double-free, integer overflows, missing bounds/null checks, "
                        "locking/race conditions, or caller/callee trust-boundary flaws).\n"
                    )
            deep_res = await self.runner.run(
                repo=node.repo,
                repo_root=repo_root,
                pattern="deep_audit",
                tier=2,
                task_prompt=deep_prompt,
                cached_prefix=module_prefix,
                max_turns=deep_turns,
                meter_extra=f"node={node.symbol}",
            )
            deep_obs = observer.ingest_audit_result(
                node_id=node.node_id,
                repo=node.repo,
                worker_session=deep_res.session_id,
                raw_output=deep_res.final_text,
            )
            if deep_obs.get("findings"):
                candidates = list(deep_obs["findings"])

            # Hard-Challenge Tier-3 Escalation: explicit model `needs_escalation`, turn exhaustion with
            # uncertainties, OR high Jensen-Shannon Disagreement Entropy between static prior & Tier-2 CLEAN.
            deep_uncertainties = [u for u in (deep_obs.get("uncertainties") or []) if str(u).strip()]
            explicit_escalation = bool(deep_obs.get("escalate")) or (
                deep_res.turns_used >= deep_turns and bool(deep_uncertainties)
            )
            jsd_escalation = False
            jsd_bits = 0.0
            beacon_escalation = False
            beacon_post = 0.0
            if not candidates and not explicit_escalation and (jsd_budget is None or jsd_budget[0] > 0):
                risk_sigs = list((node.auth_summary or {}).get("risk_signals") or [])
                code_h = code_structural_entropy(src_slice)
                deep_conf = float(deep_obs.get("confidence", 0.5))
                jsd_bits, p_stat, p_llm = compute_disagreement_jsd(
                    priority_score=node.priority_score,
                    risk_signals=risk_sigs,
                    code_entropy_bits=code_h,
                    pre_auth_reads=node.pre_auth_reads,
                    privilege_delta=node.privilege_delta,
                    llm_has_findings=False,
                    llm_confidence=deep_conf,
                    turns_used=deep_res.turns_used,
                )
                if jsd_bits >= 0.26 and p_stat >= 0.55 and (deep_res.turns_used <= 2 or deep_conf < 0.80):
                    jsd_escalation = True
                    if jsd_budget is not None:
                        jsd_budget[0] -= 1
                    deep_uncertainties.append(
                        "Independent second-pass verification requested: trace caller/callee guards, "
                        "bounds, and object lifetimes neutrally, and return CLEAN if properly guarded."
                    )

            # BEACON Bayesian Optimal Stopping: even if Tier-2 reported confident CLEAN, high-prior
            # high-surprisal/high-heat nodes still carry substantial posterior defect probability;
            # run one blind Tier-3 second opinion (without Tier-2's CLEAN rationale to avoid conformity bias).
            if (
                not candidates
                and not explicit_escalation
                and not jsd_escalation
                and (beacon_budget is None or beacon_budget[0] > 0)
            ):
                auth_meta = node.auth_summary if isinstance(node.auth_summary, dict) else {}
                risk_sigs = list(auth_meta.get("risk_signals") or [])
                surprisal_b = float(auth_meta.get("surprisal_bits", 0.0) or 0.0)
                git_h = float(auth_meta.get("pre_baseline_git_heat", 0.0) or 0.0)
                deep_conf = float(deep_obs.get("confidence", 0.85))
                should_recheck, beacon_post, _p0, _evi = compute_beacon_optimal_stopping(
                    priority_score=node.priority_score,
                    risk_signals=risk_sigs,
                    surprisal_bits=surprisal_b,
                    git_heat=git_h,
                    pre_auth_reads=node.pre_auth_reads,
                    privilege_delta=node.privilege_delta,
                    llm_confidence=deep_conf,
                    turns_used=deep_res.turns_used,
                )
                if should_recheck:
                    beacon_escalation = True
                    if beacon_budget is not None:
                        beacon_budget[0] -= 1
                    deep_uncertainties = [
                        "BEACON blind second-opinion audit on a high-prior boundary function. "
                        "Independently verify subtle invariants: uninitialized heap/stack reads on partial I/O, "
                        "loop index/bounds off-by-one, integer truncation, cross-function contract mismatches, "
                        "and UID/URI ownership checks. Return CLEAN if every invariant is strictly satisfied."
                    ]

            wants_hard_escalation = (
                not candidates
                and (
                    (explicit_escalation and (not onsite or node.priority_score >= 60.0))
                    or (jsd_escalation and (not onsite or node.priority_score >= 72.0))
                    or beacon_escalation
                )
            )
            if wants_hard_escalation:
                esc_turns = min(8, self.cfg.budget.max_worker_turns) if onsite else min(10, max(8, self.cfg.budget.max_worker_turns))
                if beacon_escalation:
                    esc_tag = f"BEACON_post={beacon_post:.2f}"
                elif jsd_escalation:
                    esc_tag = f"JSD={jsd_bits:.2f}"
                else:
                    esc_tag = f"uncertainties={len(deep_uncertainties)}"
                logger.info(
                    "[%s->T3] %s:%s (P=%.1f, turns=%d, %s)",
                    "BEACON-RECHECK" if beacon_escalation else "ESCALATE",
                    Path(node.file_path).name,
                    node.symbol,
                    node.priority_score,
                    esc_turns,
                    esc_tag,
                )
                # Blind BEACON recheck omits Tier-2's CLEAN observation to prevent conformity bias
                esc_evidence = [] if beacon_escalation else self.db.get_evidence_for_node(node.node_id)
                esc_prompt = build_hard_escalation_task(
                    node,
                    src_slice,
                    esc_evidence,
                    deep_uncertainties,
                    concise=onsite,
                )
                esc_res = await self.runner.run(
                    repo=node.repo,
                    repo_root=repo_root,
                    pattern="deep_escalate",
                    tier=3,
                    task_prompt=esc_prompt,
                    cached_prefix=module_prefix,
                    max_turns=esc_turns,
                    meter_extra=f"escalate={node.symbol}",
                )
                esc_obs = observer.ingest_audit_result(
                    node_id=node.node_id,
                    repo=node.repo,
                    worker_session=esc_res.session_id,
                    raw_output=esc_res.final_text,
                )
                if esc_obs.get("findings"):
                    candidates = list(esc_obs["findings"])

        if not candidates:
            self.db.delete_pending_findings_for_node(node.node_id)
            if not exclude_locations or node.status != "CONFIRMED":
                self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=2)
            return []

        # Deduplicate candidate findings targeting the exact same (file_path, trigger_line) before falsification
        deduped: list[FindingRecord] = []
        seen_loc: set[tuple[str, int]] = set()
        excl_list = exclude_locations or []
        conf_gate = control_action.candidate_conf_gate if control_action is not None else 0.50
        for c in sorted(candidates, key=lambda x: x.confidence, reverse=True):
            if onsite and c.confidence < conf_gate:
                continue
            if any(efp == c.file_path and abs(eln - c.trigger_line) <= 2 for efp, eln in excl_list):
                continue
            loc = (c.file_path, c.trigger_line)
            if loc in seen_loc:
                continue
            seen_loc.add(loc)
            deduped.append(c)
        candidates = deduped[:4] if onsite else deduped
        if not candidates:
            self.db.delete_pending_findings_for_node(node.node_id)
            if not exclude_locations or node.status != "CONFIRMED":
                self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=2)
            return []

        # Stage 3: Tier-3 Cold-Start Independent Falsifier (parallelized across candidates)
        self.db.update_node_status(node.node_id, "CANDIDATE", assigned_tier=3)
        survived: list[FindingRecord] = []
        git_root = self.cfg.resolve_git_repo_path(node.repo)
        git_engine = SemBisectEngine(git_root)
        base_falsify_turns = min(5, self.cfg.budget.max_worker_turns) if onsite else min(8, self.cfg.budget.max_worker_turns)
        falsify_turns = max(
            4,
            min(
                self.cfg.budget.max_worker_turns,
                base_falsify_turns + (control_action.falsify_turn_delta if control_action is not None else 0),
            ),
        )
        kept_ids: set[str] = {f.finding_id for f in candidates}
        falsify_sem = asyncio.Semaphore(max(1, min(len(candidates), self.cfg.budget.max_concurrency)))

        async def _falsify_one(finding: FindingRecord) -> FindingRecord | None:
            nonlocal git_root, git_engine
            async with falsify_sem:
                try:
                    return await _falsify_one_inner(finding)
                except BudgetExceededError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "[FALSIFY] Transient error on %s (%s:%d): %s",
                        finding.finding_id,
                        Path(finding.file_path).name,
                        finding.trigger_line,
                        exc,
                    )
                    return None

        async def _falsify_one_inner(finding: FindingRecord) -> FindingRecord | None:
            nonlocal git_root, git_engine
            if True:
                falsify_slice = self._read_source_slice(
                    repo_root,
                    finding.file_path,
                    finding.trigger_line,
                    finding.trigger_line,
                    pad_before=40,
                    pad_after=35,
                    max_lines=100,
                )
                pre_falsify_conf = float(finding.confidence or 0.0)
                falsify_prompt = build_falsifier_task(finding, node, source_context=falsify_slice, concise=onsite)
                falsify_res = await self.runner.run(
                    repo=node.repo,
                    repo_root=repo_root,
                    pattern="falsify",
                    tier=3,
                    task_prompt=falsify_prompt,
                    cached_prefix="",
                    max_turns=falsify_turns,
                    meter_extra=f"falsify={finding.finding_id}",
                )
                parsed = extract_json_payload(falsify_res.final_text) or {}
                verdict = str(parsed.get("verdict", "NEEDS_CONTEXT")).upper()

                # Information-seeking 1-shot tie-breaker: resolve high-conf NEEDS_CONTEXT with targeted lookup
                if verdict == "NEEDS_CONTEXT" and pre_falsify_conf >= 0.70:
                    prev_reason = str(parsed.get("reason", "")).strip() or "missing external symbol definition"
                    logger.info(
                        "[FALSIFY-RESOLVE] %s %s:%d returned NEEDS_CONTEXT (pre_conf=%.2f); running targeted resolution",
                        finding.finding_id,
                        Path(finding.file_path).name,
                        finding.trigger_line,
                        pre_falsify_conf,
                    )
                    resolve_prompt = (
                        falsify_prompt
                        + "\n\n### Mandatory Uncertainty Resolution (2nd Pass)\n"
                        + f"A prior falsification pass returned `NEEDS_CONTEXT` because: {prev_reason}\n"
                        + "Use `find_definition`, `resolve_constant_or_type`, or `trace_call_chain` (without `subdir` "
                        + "so cross-module headers/templates are searched repo-wide) to resolve that exact unknown NOW, "
                        + "then commit to `SURVIVED` or `KILLED_FP` if the code is in this repository."
                    )
                    falsify_res = await self.runner.run(
                        repo=node.repo,
                        repo_root=repo_root,
                        pattern="falsify_resolve",
                        tier=3,
                        task_prompt=resolve_prompt,
                        cached_prefix="",
                        max_turns=min(4, falsify_turns),
                        meter_extra=f"falsify_resolve={finding.finding_id}",
                    )
                    parsed = extract_json_payload(falsify_res.final_text) or parsed
                    verdict = str(parsed.get("verdict", verdict)).upper()

                finding.falsify_verdict = verdict
                finding.falsify_reason = str(parsed.get("reason", ""))
                if parsed.get("verified_trigger_line") is not None:
                    try:
                        v_line = int(parsed["verified_trigger_line"])
                        eff_cwe = str(parsed.get("verified_cwe_id") or finding.cwe_id or "")
                        ok_v, cal_v, _ = observer.verify_trigger_line(finding.file_path, v_line, cwe_id=eff_cwe)
                        if ok_v:
                            finding.trigger_line = cal_v
                    except (TypeError, ValueError):
                        pass
                if parsed.get("refined_root_predicate"):
                    finding.root_predicate = str(parsed["refined_root_predicate"])
                if parsed.get("verified_cwe_id"):
                    finding.cwe_id = str(parsed["verified_cwe_id"]).upper()
                if parsed.get("verified_severity"):
                    finding.severity_est = str(parsed["verified_severity"]).upper()
                if parsed.get("remediation"):
                    finding.remediation = str(parsed["remediation"])
                if parsed.get("confidence") is not None:
                    finding.confidence = float(parsed["confidence"])
                if parsed.get("concrete_witness") or parsed.get("causal_chain"):
                    edge = dict(finding.capability_edge or {})
                    if parsed.get("concrete_witness"):
                        edge["concrete_witness"] = str(parsed["concrete_witness"])[:400]
                    if isinstance(parsed.get("causal_chain"), list):
                        edge["causal_chain"] = [str(x)[:160] for x in parsed["causal_chain"][:6]]
                    finding.capability_edge = edge
                # ObliVul + VulTrial hard FP gate (reject LOW/defensive nits and non-constructible witnesses)
                if verdict == "SURVIVED":
                    keep_surv, gate_note, gate_pen = _evaluate_oblivul_and_severity_gate(finding, parsed)
                    if not keep_surv:
                        verdict = "KILLED_FP"
                        finding.falsify_verdict = "KILLED_FP"
                        finding.falsify_reason = f"{gate_note}; {finding.falsify_reason}".strip("; ")
                        logger.info("[FALSIFY-GATE] %s %s", finding.finding_id, gate_note)
                    elif gate_pen > 0.0:
                        logger.warning("[FALSIFY-GATE] %s %s", finding.finding_id, gate_note)
                        finding.confidence = round(max(0.10, finding.confidence - gate_pen), 2)
                # Programmatic grounding check on Falsifier's cited file:line proof evidence + VERA symbol audit
                if verdict == "SURVIVED":
                    ev_items = parsed.get("disproof_or_proof_evidence") or []
                    v_cnt, broken_refs = observer.verify_evidence_refs(ev_items, default_file=finding.file_path)
                    if broken_refs:
                        logger.warning(
                            "[FALSIFY-VERIFY] %s cited %d broken ref(s) (verified=%d): %s",
                            finding.finding_id,
                            len(broken_refs),
                            v_cnt,
                            ", ".join(broken_refs[:4]),
                        )
                        penalty = 0.20 if (v_cnt == 0 and len(broken_refs) >= 2) else min(0.12, 0.05 * len(broken_refs))
                        finding.confidence = round(max(0.10, finding.confidence - penalty), 2)
                    vera = audit_reasoning_grounding(
                        repo_root,
                        file_path=finding.file_path,
                        trigger_line=finding.trigger_line,
                        root_predicate=finding.root_predicate or "",
                        root_cause=finding.root_cause or "",
                    )
                    if not vera["grounded"]:
                        logger.warning(
                            "[VERA-CHECK] %s ungrounded reasoning (%s, missing=%s); penalizing confidence",
                            finding.finding_id,
                            vera["reason"],
                            vera["missing_symbols"][:4],
                        )
                        finding.confidence = round(max(0.10, finding.confidence - 0.18), 2)
                elif verdict == "KILLED_FP" and telemetry_out is not None:
                    telemetry_out["killed_fp"] = telemetry_out.get("killed_fp", 0) + 1
                elif verdict == "NEEDS_CONTEXT" and telemetry_out is not None:
                    telemetry_out["needs_context"] = telemetry_out.get("needs_context", 0) + 1
                logger.info(
                    "[FALSIFY] %s %s %s:%d -> %s (conf=%.2f)",
                    finding.finding_id,
                    finding.cwe_id or "CWE-?",
                    Path(finding.file_path).name,
                    finding.trigger_line,
                    verdict,
                    finding.confidence,
                )

                if verdict == "SURVIVED":
                    baseline_ref = self.cfg.resolve_baseline_ref(node.repo)
                    if check_upstream and ((git_root / ".git").exists() or self.advisory_mirror is not None):
                        up_res = await git_engine.check_upstream_patched(
                            release_tag=baseline_ref,
                            upstream_ref=self.cfg.upstream_ref,
                            file_path=finding.file_path,
                            trigger_line=finding.trigger_line,
                            predicate=finding.root_predicate or finding.root_cause,
                            evaluator=lambda snap, diff, pred, _r=node.repo, _s=falsify_res.session_id: self._eval_sem_bisect_predicate(
                                repo=_r, session_id=_s, tier=2, snapshot=snap, diff_text=diff, predicate=pred
                            ),
                            symbol_hint=node.symbol,
                            advisory_mirror=self.advisory_mirror,
                            repo_name=node.repo,
                            cwe_id=finding.cwe_id,
                            title=finding.title,
                        )
                        finding.upstream_status = up_res.status

                    if run_bisect:
                        if not (git_root / ".git").exists():
                            hydrated = await async_ensure_git_repo_ready(self.cfg, node.repo)
                            if hydrated is not None:
                                git_root = hydrated
                                git_engine = SemBisectEngine(git_root)
                    if run_bisect and (git_root / ".git").exists():
                        bisect_res = await git_engine.semantic_bisect(
                            ref=baseline_ref,
                            file_path=finding.file_path,
                            trigger_line=finding.trigger_line,
                            predicate=finding.root_predicate or finding.root_cause,
                            evaluator=lambda snap, diff, pred, _r=node.repo, _s=falsify_res.session_id: self._eval_sem_bisect_predicate(
                                repo=_r, session_id=_s, tier=2, snapshot=snap, diff_text=diff, predicate=pred
                            ),
                            func_start=node.start_line,
                            func_end=node.end_line,
                            symbol_hint=node.symbol,
                        )
                        finding.intro_commit = bisect_res.introducing_commit

                    if not finding.cwe_id or finding.cwe_id == "CWE-0":
                        c_slice = self._read_source_slice(
                            repo_root, finding.file_path, finding.trigger_line, finding.trigger_line, pad_before=25, pad_after=25
                        )
                        cwe_resp = await self.router.complete(
                            tier=2,
                            system_prompt="Classify root-cause CWE strictly as JSON.",
                            cached_prefix="",
                            messages=[{"role": "user", "content": build_cwe_prompt(finding, c_slice)}],
                            worker_session=falsify_res.session_id,
                            pattern="cwe_classify",
                            repo=node.repo,
                        )
                        cwe_json = extract_json_payload(cwe_resp.text) or {}
                        if cwe_json.get("cwe_id"):
                            finding.cwe_id = str(cwe_json["cwe_id"]).upper()

                    if generate_remediation:
                        c_slice = self._read_source_slice(
                            repo_root, finding.file_path, finding.trigger_line, finding.trigger_line, pad_before=30, pad_after=30
                        )
                        patch_resp = await self.router.complete(
                            tier=2,
                            system_prompt="Generate minimal defensive OpenHarmony C++ patches strictly as JSON.",
                            cached_prefix="",
                            messages=[{"role": "user", "content": build_patch_advisor_task(finding, c_slice)}],
                            worker_session=falsify_res.session_id,
                            pattern="patch_advisor",
                            repo=node.repo,
                        )
                        patch_json = extract_json_payload(patch_resp.text) or {}
                        if patch_json.get("unified_diff_suggestion"):
                            finding.remediation = (
                                f"{patch_json.get('patch_summary', '')}\n\n"
                                f"{patch_json['unified_diff_suggestion']}\n\n"
                                f"Regression Test Plan: {patch_json.get('regression_test_plan', '')}"
                            ).strip()

                    self.db.upsert_finding(finding)
                    return finding

                self.db.upsert_finding(finding)
                return None

        falsify_outcomes = await asyncio.gather(*(_falsify_one(f) for f in candidates))
        survived = [f for f in falsify_outcomes if f is not None]

        # Clean up superseded Tier-1 PENDING drafts so findings table stays crisp
        self.db.delete_pending_findings_for_node(node.node_id, keep_ids=kept_ids)
        final_node_status = (
            "CONFIRMED"
            if (survived or (exclude_locations and node.status == "CONFIRMED"))
            else "FALSIFIED"
        )
        self.db.update_node_status(
            node.node_id,
            final_node_status,
            assigned_tier=3,
        )
        return survived

    async def run_audit_loop(
        self,
        *,
        repo_filter: str | None = None,
        max_nodes: int | None = None,
        min_priority: float = 0.0,
        mode: str = "0day",
        run_bisect: bool = False,
        check_upstream: bool = False,
        generate_remediation: bool = False,
        variant_hunt: bool = False,
        target_new_findings: int | None = None,
        reexplore_covered: bool = False,
        deadline_monotonic: float | None = None,
        auto_recover_errors: bool = True,
    ) -> dict[str, Any]:
        """Drive the Active SLAM frontier via a continuous asyncio.Queue worker pool (zero batch barriers)."""
        recovered_error_nodes = 0
        if auto_recover_errors and not reexplore_covered:
            recovered_error_nodes = self.db.reset_error_nodes(repo=repo_filter)
            if recovered_error_nodes > 0:
                logger.info(
                    "[SELF-HEAL] Reset %d previously ERROR node(s) -> UNVISITED for automatic recovery",
                    recovered_error_nodes,
                )
        fetch_limit = max(max_nodes * 6, 120) if (max_nodes is not None and mode == "onsite") else max_nodes
        frontier = self.db.fetch_frontier_queue(
            status="UNVISITED",
            repo=repo_filter,
            limit=fetch_limit,
            min_priority=min_priority,
        )
        is_reexplore = False
        exclude_locs: list[tuple[str, int]] | None = None
        reserve_nodes: list[SurfaceNode] = []
        if mode == "onsite" and max_nodes is not None and len(frontier) > max_nodes:
            distinct_shards = {_node_shard_id(n) for n in frontier if _node_shard_id(n) != "."}
            shard_cap = (
                max(2, math.ceil(max_nodes / min(len(distinct_shards), 5)))
                if len(distinct_shards) >= 3
                else None
            )
            # Keep a bounded reserve pool (up to 2x max_nodes) so Online EIG can dynamically pull
            # sibling nodes when a shard yields a confirmed bug, while strictly capping audited nodes at `max_nodes`!
            pool_cap = min(len(frontier), max(max_nodes * 2, max_nodes + 12)) if len(distinct_shards) >= 2 else max_nodes
            diversified_pool = diversify_frontier(
                frontier,
                max_nodes=pool_cap,
                per_file_decay=15.0,
                max_per_file=4,
                per_shard_decay=10.0 if len(distinct_shards) >= 2 else 0.0,
                max_per_shard=shard_cap,
            )
            frontier = diversified_pool[:max_nodes]
            reserve_nodes = diversified_pool[max_nodes:]
        if not frontier and reexplore_covered:
            # All mapped nodes already visited: switch to exclusion-based deep re-exploration
            is_reexplore = True
            existing_survived = self.db.list_findings(repo=repo_filter, falsify_verdict="SURVIVED")
            exclude_locs = [(str(f["file_path"]), int(f["trigger_line"])) for f in existing_survived]
            re_limit = max_nodes if (max_nodes is not None and max_nodes > 0) else 15
            cand_nodes: list[SurfaceNode] = []
            for st_name in ("ERROR", "AUDITED_CLEAN", "FALSIFIED", "CONFIRMED"):
                cand_nodes.extend(
                    self.db.fetch_frontier_queue(
                        status=st_name,
                        repo=repo_filter,
                        limit=re_limit,
                        min_priority=0.0,
                    )
                )
            cand_nodes.sort(key=lambda n: n.priority_score, reverse=True)
            frontier = diversify_frontier(cand_nodes, max_nodes=re_limit, per_file_decay=4.0)
            logger.info(
                "[CONTINUE] All mapped nodes already covered; re-exploring %d top nodes (excluding %d known findings)",
                len(frontier),
                len(exclude_locs),
            )
        if not frontier:
            return {
                "processed_nodes": 0,
                "confirmed_findings": 0,
                "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
                "coverage": self.db.get_coverage_summary(),
            }

        # Precompute shared KV-cacheable prefix per (repo, module_group) cluster (with zero-copy mini-repo shard map)
        cluster_nodes: dict[tuple[str, str], list[SurfaceNode]] = {}
        for n in [*frontier, *reserve_nodes]:
            cluster_nodes.setdefault((n.repo, n.module_group), []).append(n)
        repo_shards: dict[str, dict[str, SubModuleShard]] = {}
        for rname in {k[0] for k in cluster_nodes}:
            rpath = self.cfg.resolve_repo_path(rname)
            if rpath.is_dir():
                repo_shards[rname] = partition_repo_into_shards(rpath)
        cluster_prefixes: dict[tuple[str, str], str] = {}
        for key, grp in cluster_nodes.items():
            shards_map = repo_shards.get(key[0]) or {}
            shard_ctx = None
            if len(shards_map) > 1:
                sid = _node_shard_id(grp[0])
                shard_obj = shards_map.get(sid) or shards_map.get(assign_file_to_shard(grp[0].file_path, shards_map))
                if shard_obj is not None and shard_obj.shard_id != ".":
                    shard_ctx = build_shard_context_summary(shard_obj)
            cluster_prefixes[key] = build_module_prefix(
                key[0], key[1], grp[0].archetype, grp, shard_context=shard_ctx
            )

        processed = 0
        batch_cleaned = 0
        total_confirmed = 0
        confirmed_records: list[FindingRecord] = []
        stop_event = asyncio.Event()
        eig_tracker = OnlineShardEntropyTracker()
        sig_ctrl = SignalReliabilityController()
        pid_ctrl = CyberneticPIDController()
        jsd_budget = [3 if mode == "onsite" else 6]
        beacon_budget = [3 if mode == "onsite" else 5]

        # Streamed zero-barrier pipeline with Online EIG priority pool:
        # direct deep-audit items + reserve siblings compete dynamically by live shard information gain!
        primary_clusters: dict[tuple[str, str], list[SurfaceNode]] = {}
        for n in frontier:
            primary_clusters.setdefault((n.repo, n.module_group), []).append(n)
        work_items: list[tuple[SurfaceNode, bool]] = []  # (node, skip_triage)
        packs: list[list[SurfaceNode]] = []
        if mode == "onsite" and not is_reexplore:
            for key, grp in primary_clusters.items():
                small: list[SurfaceNode] = []
                for n in grp:
                    has_ipc_sinks = bool((n.auth_summary or {}).get("sensitive_sinks"))
                    is_high_signal_ipc = n.archetype == "SA_IPC" and (
                        n.privilege_delta or has_ipc_sinks or (n.end_line - n.start_line) > 45
                    )
                    is_high_signal_sink = n.archetype == "NATIVE_SINK" and n.priority_score >= 60.0
                    if (
                        n.archetype != "ENGINE_SUBDIR"
                        and not is_high_signal_ipc
                        and not is_high_signal_sink
                        and (n.end_line - n.start_line) <= 65
                    ):
                        small.append(n)
                    else:
                        work_items.append((n, False))
                for i in range(0, len(small), 5):
                    chunk = small[i : i + 5]
                    if len(chunk) >= 2:
                        packs.append(chunk)
                    else:
                        work_items.extend((n, False) for n in chunk)
            for rn in reserve_nodes:
                work_items.append((rn, False))
        else:
            work_items = [(n, is_reexplore) for n in frontier]

        max_audit_budget = len(frontier)
        dispatched_deep = 0
        file_dispatched: dict[str, int] = {}
        pending_pool: list[tuple[SurfaceNode, bool, int]] = [(n, st, idx) for idx, (n, st) in enumerate(work_items)]
        pool_seq = len(pending_pool)
        producer_done = False
        pool_cond = asyncio.Condition()
        node_transient_retries: dict[str, int] = {}
        max_node_retries = max(0, int(self._max_node_transient_retries))
        outage_cooldown_until = 0.0
        outage_streak = 0
        transient_recoveries = 0

        async def _wait_outage_cooldown() -> None:
            while not stop_event.is_set():
                now_m = time.monotonic()
                if deadline_monotonic is not None and now_m >= deadline_monotonic:
                    return
                rem = outage_cooldown_until - now_m
                if rem <= 0.0:
                    return
                await asyncio.sleep(min(0.5, rem))

        worker_count = max(1, min(self.cfg.budget.max_concurrency, max(1, min(max_audit_budget, len(pending_pool) + len(packs) * 2))))
        logger.info(
            "[AUDIT] Pipeline started (%d direct+%d reserve nodes, %d batch-triage packs, budget=%d, mode=%s, workers=%d)",
            len(work_items) - len(reserve_nodes),
            len(reserve_nodes),
            len(packs),
            max_audit_budget,
            mode,
            worker_count,
        )

        async def _push_pool(node: SurfaceNode, skip_triage: bool) -> None:
            nonlocal pool_seq
            async with pool_cond:
                pending_pool.append((node, skip_triage, pool_seq))
                pool_seq += 1
                pool_cond.notify(1)

        async def _pop_next_eig() -> tuple[SurfaceNode, bool] | None:
            nonlocal dispatched_deep
            async with pool_cond:
                while True:
                    if stop_event.is_set() or (dispatched_deep + batch_cleaned) >= max_audit_budget:
                        return None
                    if pending_pool:
                        best_idx = 0
                        best_key: tuple[float, float, int] | None = None
                        for idx, (cand, _, seq) in enumerate(pending_pool):
                            sid = _node_shard_id(cand)
                            cand_sigs = list((cand.auth_summary or {}).get("risk_signals") or [])
                            f_pen = 12.0 * file_dispatched.get(cand.file_path, 0)
                            eff = cand.priority_score + eig_tracker.priority_delta(sid) + sig_ctrl.node_gain(cand_sigs) - f_pen
                            key_t = (eff, cand.priority_score, -seq)
                            if best_key is None or key_t > best_key:
                                best_key = key_t
                                best_idx = idx
                        node, skip_triage, _ = pending_pool.pop(best_idx)
                        dispatched_deep += 1
                        file_dispatched[node.file_path] = file_dispatched.get(node.file_path, 0) + 1
                        eig_tracker.mark_dispatched(_node_shard_id(node))
                        return node, skip_triage
                    if producer_done:
                        return None
                    await pool_cond.wait()

        async def _batch_producer() -> None:
            nonlocal batch_cleaned, processed
            if not packs:
                return
            bt_concurrency = max(1, min(self.cfg.budget.max_concurrency, 3))
            sem_bt = asyncio.Semaphore(bt_concurrency)

            async def _screen_pack(pack: list[SurfaceNode]) -> None:
                nonlocal batch_cleaned, processed
                if stop_event.is_set() or (deadline_monotonic is not None and time.monotonic() >= deadline_monotonic):
                    stop_event.set()
                    return
                async with sem_bt:
                    if stop_event.is_set() or (deadline_monotonic is not None and time.monotonic() >= deadline_monotonic):
                        stop_event.set()
                        return
                    pfx = cluster_prefixes[(pack[0].repo, pack[0].module_group)]
                    try:
                        cln, susp = await self.batch_triage_nodes(pack, module_prefix=pfx)
                        batch_cleaned += len(cln)
                        processed += len(cln)
                        for cn in cln:
                            eig_tracker.record_outcome(_node_shard_id(cn), is_clean=True)
                        for n in susp:
                            await _push_pool(n, True)
                    except BudgetExceededError:
                        stop_event.set()
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("Batch triage fallback on cluster: %s", exc)
                        for n in pack:
                            await _push_pool(n, False)

            await asyncio.gather(*(_screen_pack(p) for p in packs))

        async def _producer_with_sentinels() -> None:
            nonlocal producer_done
            try:
                await _batch_producer()
            finally:
                async with pool_cond:
                    producer_done = True
                    pool_cond.notify_all()

        async def _worker() -> None:
            nonlocal processed, total_confirmed, dispatched_deep, pool_seq
            nonlocal outage_cooldown_until, outage_streak, transient_recoveries
            while True:
                item = await _pop_next_eig()
                if item is None:
                    return
                node, skip_triage = item
                if stop_event.is_set():
                    continue
                await _wait_outage_cooldown()
                if stop_event.is_set():
                    continue
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    logger.info("[TIMEOUT] Reached soft challenge audit time budget; stopping cleanly to submit findings.")
                    stop_event.set()
                    async with pool_cond:
                        pool_cond.notify_all()
                    continue
                pfx = cluster_prefixes[(node.repo, node.module_group)]
                sid = _node_shard_id(node)
                node_sigs = list((node.auth_summary or {}).get("risk_signals") or [])
                ctrl_action = pid_ctrl.compute_action(
                    remaining_nodes=max(0, max_audit_budget - processed),
                    concurrency=worker_count,
                    deadline_monotonic=deadline_monotonic,
                )
                node_tel: dict[str, int] = {}
                t_node_start = time.monotonic()
                try:
                    surv = await self.audit_single_node(
                        node,
                        module_prefix=pfx,
                        mode=mode,
                        run_bisect=run_bisect,
                        check_upstream=check_upstream,
                        generate_remediation=generate_remediation,
                        skip_triage=skip_triage,
                        exclude_locations=exclude_locs,
                        jsd_budget=jsd_budget,
                        beacon_budget=beacon_budget,
                        control_action=ctrl_action,
                        telemetry_out=node_tel,
                    )
                    outage_streak = 0
                    killed_cnt = node_tel.get("killed_fp", 0)
                    eig_tracker.record_outcome(
                        sid,
                        survived_count=len(surv),
                        is_clean=(len(surv) == 0),
                        falsified_count=killed_cnt,
                    )
                    sig_ctrl.record_node_feedback(
                        node_sigs,
                        survived_count=len(surv),
                        killed_fp_count=killed_cnt,
                        is_clean=(len(surv) == 0),
                    )
                    pid_ctrl.record_step(
                        survived=len(surv),
                        killed_fp=killed_cnt,
                        duration_s=time.monotonic() - t_node_start,
                    )
                    if surv and sid != ".":
                        eig_delta = eig_tracker.priority_delta(sid)
                        eig_tag = "EIG-BOOST" if eig_delta >= 0 else "EIG-UPDATE"
                        logger.info(
                            "[%s] Shard %s yielded %d finding(s) -> live priority delta %+.1f",
                            eig_tag,
                            sid,
                            len(surv),
                            eig_delta,
                        )
                    processed += 1
                    total_confirmed += len(surv)
                    confirmed_records.extend(surv)
                    logger.info(
                        "[PROGRESS] %d/%d nodes | %d survived | $%.4f",
                        processed,
                        max_audit_budget,
                        total_confirmed,
                        self.db.get_total_spend_usd(),
                    )
                    if target_new_findings and target_new_findings > 0 and total_confirmed >= target_new_findings:
                        logger.info(
                            "[CONTINUE] Reached target %d new confirmed L1 findings; stopping wave cleanly.",
                            target_new_findings,
                        )
                        stop_event.set()
                        async with pool_cond:
                            pool_cond.notify_all()
                except BudgetExceededError:
                    logger.warning("Stopping audit pool cleanly: budget ceiling reached.")
                    self.db.delete_pending_findings_for_node(node.node_id)
                    self.db.update_node_status(node.node_id, "UNVISITED")
                    stop_event.set()
                    async with pool_cond:
                        pool_cond.notify_all()
                except Exception as exc:  # noqa: BLE001
                    self.db.delete_pending_findings_for_node(node.node_id)
                    if is_transient_llm_exception(exc):
                        outage_streak += 1
                        now_m = time.monotonic()
                        past_deadline = deadline_monotonic is not None and now_m >= deadline_monotonic
                        retries_so_far = node_transient_retries.get(node.node_id, 0)
                        if not past_deadline and retries_so_far < max_node_retries:
                            attempt_no = retries_so_far + 1
                            node_transient_retries[node.node_id] = attempt_no
                            transient_recoveries += 1
                            self.db.update_node_status(node.node_id, "UNVISITED")
                            base_cool = max(0.0, float(self._transient_requeue_base_s))
                            ra_hint = exc.retry_after_s if isinstance(exc, TransientLLMError) else 0.0
                            cool_s = min(45.0, max(base_cool * outage_streak, ra_hint if base_cool > 0 else 0.0))
                            if deadline_monotonic is not None:
                                cool_s = min(cool_s, max(0.0, deadline_monotonic - now_m - 1.0))
                            outage_cooldown_until = max(outage_cooldown_until, now_m + cool_s)
                            async with pool_cond:
                                dispatched_deep = max(0, dispatched_deep - 1)
                                file_dispatched[node.file_path] = max(0, file_dispatched.get(node.file_path, 1) - 1)
                                pending_pool.append((node, skip_triage, pool_seq))
                                pool_seq += 1
                                pool_cond.notify(1)
                            logger.warning(
                                "[SELF-HEAL] Transient 429/disconnect on %s (%s); requeued attempt %d/%d after %.1fs shared cooldown",
                                node.node_id,
                                exc,
                                attempt_no,
                                max_node_retries,
                                cool_s,
                            )
                            continue
                        if past_deadline:
                            self.db.update_node_status(node.node_id, "UNVISITED")
                            stop_event.set()
                            async with pool_cond:
                                pool_cond.notify_all()
                            continue
                    logger.error("Worker error on %s: %s", node.node_id, exc)
                    self.db.update_node_status(node.node_id, "ERROR")
                finally:
                    if processed % 5 == 0 and processed > 0:
                        self.db.save_checkpoint(
                            "scheduler:progress",
                            {
                                "mode": mode,
                                "processed": processed,
                                "batch_cleaned": batch_cleaned,
                                "confirmed": total_confirmed,
                                "spend_usd": self.db.get_total_spend_usd(),
                            },
                        )

        if not stop_event.is_set() and (pending_pool or packs):
            await asyncio.gather(_producer_with_sentinels(), *(_worker() for _ in range(worker_count)))

        # Optional bounded Variant-Hunt pass (`--variant-hunt`, OFF by default)
        variant_nodes_audited = 0
        variant_confirmed = 0
        if variant_hunt and confirmed_records and not stop_event.is_set():
            seeds_by_repo: dict[str, list[FindingRecord]] = {}
            for rec in confirmed_records:
                seeds_by_repo.setdefault(rec.repo, []).append(rec)

            variant_nodes: list[SurfaceNode] = []
            for rname, rseeds in seeds_by_repo.items():
                repo_root = self.cfg.resolve_repo_path(rname)
                arch = next((r.archetype for r in self.cfg.repos if r.name == rname), "SA_IPC")
                existing = {
                    (str(f["file_path"]), int(f["trigger_line"]))
                    for f in self.db.list_findings(repo=rname)
                }
                vnodes = find_variant_nodes(
                    repo_root=repo_root,
                    seeds=rseeds,
                    archetype=arch,
                    required_subdir=self.cfg.resolve_repo_subdir(rname),
                    existing_locs=existing,
                    max_per_seed=3,
                    max_total=12,
                )
                if vnodes:
                    self.db.upsert_surface_nodes(vnodes)
                    variant_nodes.extend(vnodes)

            if variant_nodes:
                vqueue: asyncio.Queue[SurfaceNode] = asyncio.Queue()
                for vn in variant_nodes:
                    vqueue.put_nowait(vn)
                vworkers = max(1, min(self.cfg.budget.max_concurrency, vqueue.qsize()))

                async def _variant_worker() -> None:
                    nonlocal variant_nodes_audited, variant_confirmed, total_confirmed
                    while not stop_event.is_set():
                        try:
                            vn = vqueue.get_nowait()
                        except asyncio.QueueEmpty:
                            return
                        pfx = build_module_prefix(vn.repo, vn.module_group, vn.archetype, [vn])
                        try:
                            vsurv = await self.audit_single_node(
                                vn,
                                module_prefix=pfx,
                                mode=mode,
                                run_bisect=run_bisect,
                                check_upstream=check_upstream,
                                generate_remediation=generate_remediation,
                                skip_triage=True,
                            )
                            variant_nodes_audited += 1
                            variant_confirmed += len(vsurv)
                            total_confirmed += len(vsurv)
                        except BudgetExceededError:
                            logger.warning("Stopping variant-hunt cleanly: budget ceiling reached.")
                            self.db.update_node_status(vn.node_id, "UNVISITED")
                            stop_event.set()
                        except Exception as exc:  # noqa: BLE001
                            logger.error("Variant worker error on %s: %s", vn.node_id, exc)
                            self.db.update_node_status(vn.node_id, "ERROR")
                        finally:
                            vqueue.task_done()

                await asyncio.gather(*(_variant_worker() for _ in range(vworkers)))

        self.db.save_checkpoint(
            "scheduler:last_run",
            {
                "mode": mode,
                "processed": processed,
                "batch_cleaned": batch_cleaned,
                "confirmed": total_confirmed,
                "variant_nodes_audited": variant_nodes_audited,
                "variant_confirmed": variant_confirmed,
                "spend_usd": self.db.get_total_spend_usd(),
            },
        )
        return {
            "mode": mode,
            "processed_nodes": processed,
            "batch_screened_clean": batch_cleaned,
            "confirmed_findings": total_confirmed,
            "variant_nodes_audited": variant_nodes_audited,
            "variant_confirmed": variant_confirmed,
            "recovered_error_nodes": recovered_error_nodes,
            "transient_recoveries": transient_recoveries,
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            "coverage": self.db.get_coverage_summary(),
        }
