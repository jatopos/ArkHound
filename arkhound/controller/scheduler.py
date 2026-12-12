"""Cybernetic Active SLAM Scheduler: coordinates coverage frontier, VOI-Router, falsifier, and SemBisect."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import Observer, extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.harness.model_router import BudgetExceededError, VOIModelRouter
from arkhound.harness.patterns import (
    build_cwe_prompt,
    build_deep_audit_task,
    build_falsifier_task,
    build_module_prefix,
    build_patch_advisor_task,
    build_sem_bisect_prompt,
    build_triage_task,
)
from arkhound.harness.runner import WorkerRunner
from arkhound.infra.git_archaeology import SemBisectEngine

logger = logging.getLogger(__name__)


class CyberneticScheduler:
    """Closed-loop controller driving coverage frontier to zero under strict budget & falsification gates."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.runner = WorkerRunner(cfg, db, router)

    @staticmethod
    def _read_source_slice(repo_root: Path, rel_path: str, start_line: int, end_line: int) -> str:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            return f"// [Source file unavailable: {rel_path}]"
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        lo = max(1, start_line)
        hi = min(len(lines), max(lo, min(end_line, lo + 240)))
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

    async def audit_single_node(
        self,
        node: SurfaceNode,
        *,
        module_prefix: str,
        run_bisect: bool = False,
        check_upstream: bool = False,
        generate_remediation: bool = False,
    ) -> list[FindingRecord]:
        """Run VOI-escalated audit pipeline: Tier-1 Triage -> Tier-2 DeepAudit -> Tier-3 Falsifier."""
        repo_root = self.cfg.resolve_repo_path(node.repo)
        observer = Observer(self.db, repo_root)
        src_slice = self._read_source_slice(repo_root, node.file_path, node.start_line, node.end_line)

        # Stage 1: Tier-1 fast triage (uses shared repo/module KV cache prefix)
        triage_res = await self.runner.run(
            repo=node.repo,
            repo_root=repo_root,
            pattern="triage",
            tier=1,
            task_prompt=build_triage_task(node, src_slice),
            cached_prefix=module_prefix,
            max_turns=min(6, self.cfg.budget.max_worker_turns),
            meter_extra=f"node={node.symbol}",
        )
        triage_obs = observer.ingest_audit_result(
            node_id=node.node_id,
            repo=node.repo,
            worker_session=triage_res.session_id,
            raw_output=triage_res.final_text,
        )

        candidates: list[FindingRecord] = list(triage_obs.get("findings", []))
        escalate = self.router.should_escalate_to_tier2(
            verdict=str(triage_obs.get("status", "CLEAN")),
            confidence=float(triage_obs.get("confidence", 0.5)),
            needs_escalation=bool(triage_obs.get("escalate", False)),
            has_findings=bool(candidates),
            budget=self.cfg.budget,
        )

        if not escalate:
            self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=1)
            return []

        # Stage 2: Tier-2 deep interprocedural audit
        self.db.update_node_status(node.node_id, "TRIAGED", assigned_tier=2)
        prior_evidence = self.db.get_evidence_for_node(node.node_id)
        deep_res = await self.runner.run(
            repo=node.repo,
            repo_root=repo_root,
            pattern="deep_audit",
            tier=2,
            task_prompt=build_deep_audit_task(node, src_slice, prior_evidence),
            cached_prefix=module_prefix,
            max_turns=self.cfg.budget.max_worker_turns,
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

        if not candidates:
            self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=2)
            return []

        # Stage 3: Tier-3 Cold-Start Independent Falsifier (zero upstream dialogue history!)
        self.db.update_node_status(node.node_id, "CANDIDATE", assigned_tier=3)
        survived: list[FindingRecord] = []
        git_root = self.cfg.resolve_git_repo_path(node.repo)
        git_engine = SemBisectEngine(git_root)

        for finding in candidates:
            falsify_slice = self._read_source_slice(
                repo_root, finding.file_path, finding.trigger_line - 40, finding.trigger_line + 35
            )
            falsify_res = await self.runner.run(
                repo=node.repo,
                repo_root=repo_root,
                pattern="falsify",
                tier=3,
                task_prompt=build_falsifier_task(finding, node, source_context=falsify_slice),
                cached_prefix="",  # Cold-start: intentionally no anchoring prefix from triage/deep audit
                max_turns=min(10, self.cfg.budget.max_worker_turns),
                meter_extra=f"falsify={finding.finding_id}",
            )
            parsed = extract_json_payload(falsify_res.final_text) or {}
            verdict = str(parsed.get("verdict", "NEEDS_CONTEXT")).upper()
            finding.falsify_verdict = verdict
            finding.falsify_reason = str(parsed.get("reason", ""))
            if parsed.get("verified_trigger_line") is not None:
                try:
                    v_line = int(parsed["verified_trigger_line"])
                    if v_line > 0 and observer.verify_code_ref(finding.file_path, v_line)[0]:
                        finding.trigger_line = v_line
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

            if verdict == "SURVIVED":
                baseline_ref = self.cfg.resolve_baseline_ref(node.repo)
                # Optional Stage 4a: Forward upstream dedup (avoid submitting already-fixed Ndays as 0day)
                if check_upstream and (git_root / ".git").exists():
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
                    )
                    finding.upstream_status = up_res.status

                # Optional Stage 4b: Backward O(log k) SemBisect-Blame for L2 introducing commit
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

                # Canonical L3 CWE normalization if missing or generic
                if not finding.cwe_id or finding.cwe_id == "CWE-0":
                    c_slice = self._read_source_slice(
                        repo_root, finding.file_path, finding.trigger_line - 25, finding.trigger_line + 25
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

                # Optional defensive patch suggestion for PR-Delta governance
                if generate_remediation:
                    c_slice = self._read_source_slice(
                        repo_root, finding.file_path, finding.trigger_line - 30, finding.trigger_line + 30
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

                survived.append(finding)

            self.db.upsert_finding(finding)

        self.db.update_node_status(
            node.node_id,
            "CONFIRMED" if survived else "FALSIFIED",
            assigned_tier=3,
        )
        return survived

    async def run_audit_loop(
        self,
        *,
        repo_filter: str | None = None,
        max_nodes: int | None = None,
        min_priority: float = 0.0,
        run_bisect: bool = False,
        check_upstream: bool = False,
        generate_remediation: bool = False,
    ) -> dict[str, Any]:
        """Drive the Active SLAM frontier forward in module-clustered concurrent batches."""
        processed = 0
        total_confirmed = 0
        sem = asyncio.Semaphore(self.cfg.budget.max_concurrency)

        async def _guarded(node: SurfaceNode, prefix: str) -> list[FindingRecord]:
            async with sem:
                return await self.audit_single_node(
                    node,
                    module_prefix=prefix,
                    run_bisect=run_bisect,
                    check_upstream=check_upstream,
                    generate_remediation=generate_remediation,
                )

        while True:
            if max_nodes is not None and processed >= max_nodes:
                break
            batch_limit = self.cfg.budget.max_concurrency
            if max_nodes is not None:
                batch_limit = min(batch_limit, max_nodes - processed)

            batch = self.db.fetch_next_cluster_batch(
                status="UNVISITED",
                repo=repo_filter,
                limit=batch_limit,
                min_priority=min_priority,
            )
            if not batch:
                break

            first = batch[0]
            module_prefix = build_module_prefix(first.repo, first.module_group, first.archetype, batch)

            try:
                results = await asyncio.gather(*(_guarded(n, module_prefix) for n in batch), return_exceptions=True)
            except BudgetExceededError:
                logger.warning("Stopping audit loop cleanly: budget ceiling reached.")
                break

            budget_hit = False
            for node, res in zip(batch, results, strict=True):
                processed += 1
                if isinstance(res, BudgetExceededError):
                    budget_hit = True
                    self.db.update_node_status(node.node_id, "UNVISITED")
                elif isinstance(res, Exception):
                    logger.error("Worker error on %s: %s", node.node_id, res)
                    self.db.update_node_status(node.node_id, "ERROR")
                else:
                    total_confirmed += len(res)

            self.db.save_checkpoint(
                "scheduler:last_batch",
                {
                    "processed": processed,
                    "confirmed": total_confirmed,
                    "spend_usd": self.db.get_total_spend_usd(),
                },
            )
            if budget_hit:
                break

        return {
            "processed_nodes": processed,
            "confirmed_findings": total_confirmed,
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            "coverage": self.db.get_coverage_summary(),
        }
