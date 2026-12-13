"""Cybernetic Active SLAM Scheduler: continuous async worker pool, batched triage, falsifier, and SemBisect."""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.observer import Observer, extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.controller.variant_hunter import find_variant_nodes
from arkhound.harness.model_router import BudgetExceededError, VOIModelRouter
from arkhound.harness.patterns import (
    build_batch_triage_task,
    build_cwe_prompt,
    build_deep_audit_task,
    build_falsifier_task,
    build_module_prefix,
    build_patch_advisor_task,
    build_repo_hunter_specs,
    build_sem_bisect_prompt,
    build_triage_task,
)
from arkhound.harness.runner import WorkerRunner
from arkhound.infra.git_archaeology import AdvisoryMirror, BisectResult, SemBisectEngine
from arkhound.infra.trust_slam.git_heat import compute_pre_baseline_git_heat

logger = logging.getLogger(__name__)


class CyberneticScheduler:
    """Closed-loop controller driving coverage frontier to zero with continuous async concurrency."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.runner = WorkerRunner(cfg, db, router)
        self.advisory_mirror = AdvisoryMirror.from_env_or_path(cfg.resolve_advisory_mirror_root())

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
        git_root = self.cfg.resolve_git_repo_path(finding.repo)
        if not (git_root / ".git").exists():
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
        onsite = mode == "onsite"
        candidates: list[FindingRecord] = []
        triage_conf = 0.0
        triage_escalate = True

        # Cohesive ENGINE_SUBDIR windows go directly to focused multi-bug DeepAudit -> independent Falsifier
        if is_engine_window and (node.end_line - node.start_line) >= 60:
            skip_triage = True
        # When Tier-1 and Tier-2 use the exact same model (e.g., deepseek-flash onsite), skip redundant per-node triage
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
            prior_evidence = self.db.get_evidence_for_node(node.node_id)
            deep_turns = min(10, self.cfg.budget.max_worker_turns) if onsite else self.cfg.budget.max_worker_turns
            deep_res = await self.runner.run(
                repo=node.repo,
                repo_root=repo_root,
                pattern="deep_audit",
                tier=2,
                task_prompt=build_deep_audit_task(node, src_slice, prior_evidence),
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

        if not candidates:
            self.db.delete_pending_findings_for_node(node.node_id)
            self.db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=2)
            return []

        # Deduplicate candidate findings targeting the exact same (file_path, trigger_line) before falsification
        deduped: list[FindingRecord] = []
        seen_loc: set[tuple[str, int]] = set()
        for c in sorted(candidates, key=lambda x: x.confidence, reverse=True):
            loc = (c.file_path, c.trigger_line)
            if loc in seen_loc:
                continue
            seen_loc.add(loc)
            deduped.append(c)
        candidates = deduped[:6] if onsite else deduped

        # Stage 3: Tier-3 Cold-Start Independent Falsifier
        self.db.update_node_status(node.node_id, "CANDIDATE", assigned_tier=3)
        survived: list[FindingRecord] = []
        git_root = self.cfg.resolve_git_repo_path(node.repo)
        git_engine = SemBisectEngine(git_root)
        falsify_turns = min(8, self.cfg.budget.max_worker_turns) if onsite else min(10, self.cfg.budget.max_worker_turns)
        kept_ids: set[str] = set()

        for finding in candidates:
            kept_ids.add(finding.finding_id)
            falsify_slice = self._read_source_slice(
                repo_root,
                finding.file_path,
                finding.trigger_line,
                finding.trigger_line,
                pad_before=40,
                pad_after=35,
                max_lines=100,
            )
            falsify_res = await self.runner.run(
                repo=node.repo,
                repo_root=repo_root,
                pattern="falsify",
                tier=3,
                task_prompt=build_falsifier_task(finding, node, source_context=falsify_slice),
                cached_prefix="",
                max_turns=falsify_turns,
                meter_extra=f"falsify={finding.finding_id}",
            )
            parsed = extract_json_payload(falsify_res.final_text) or {}
            verdict = str(parsed.get("verdict", "NEEDS_CONTEXT")).upper()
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

                survived.append(finding)

            self.db.upsert_finding(finding)

        # Clean up superseded Tier-1 PENDING drafts so findings table stays crisp
        self.db.delete_pending_findings_for_node(node.node_id, keep_ids=kept_ids)
        self.db.update_node_status(
            node.node_id,
            "CONFIRMED" if survived else "FALSIFIED",
            assigned_tier=3,
        )
        return survived

    @staticmethod
    def _collect_hunter_file_sample(repo_root: Path, subdir: str | None, limit: int = 30) -> list[str]:
        """Collect representative production C/C++/IDL relative paths so Repo Hunters see repo layout on Turn 1."""
        scan_root = (repo_root / subdir.replace("\\", "/").strip("/")) if subdir else repo_root
        if not scan_root.exists():
            return []
        skip_parts = {"test", "tests", "unittest", "fuzztest", "mock", "mocks", "benchmark", "benchmarks", "demo", "sample", "liteos", "liteos_m", "mini"}
        exts = {".cpp", ".cc", ".c", ".cxx", ".h", ".hpp", ".idl"}
        prioritized: list[tuple[int, str]] = []
        for p in scan_root.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in exts:
                continue
            rel = p.relative_to(repo_root).as_posix()
            parts_low = {part.lower() for part in p.relative_to(repo_root).parts}
            if parts_low & skip_parts:
                continue
            rank = 0
            rel_low = rel.lower()
            if "/services/" in rel_low or rel_low.startswith("services/") or "/server/" in rel_low or "/hdi_service/" in rel_low:
                rank = 0
            elif p.suffix.lower() in {".cpp", ".cc", ".c"}:
                rank = 1
            else:
                rank = 2
            prioritized.append((rank, rel))
            if len(prioritized) >= 400:
                break
        prioritized.sort(key=lambda t: (t[0], t[1]))
        return [rel for _, rel in prioritized[:limit]]

    async def run_repo_hunters(
        self,
        target: RepoTarget,
        *,
        max_turns: int = 12,
        mode: str = "onsite",
        run_bisect: bool = False,
        check_upstream: bool = False,
        generate_remediation: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        """Run 3 parallel Repo-Wide Autonomous Hypothesis Hunters + Cold-Start Independent Falsifier."""
        t0 = time.perf_counter()
        repo_root = self.cfg.resolve_repo_path(target.name)
        git_root = self.cfg.resolve_git_repo_path(target.name)
        baseline_ref = self.cfg.resolve_baseline_ref(target.name)
        subdir_norm = target.subdir.replace("\\", "/").strip("/") if target.subdir else None
        subdir_prefix = f"{subdir_norm}/" if subdir_norm else ""

        # 1. Pre-Baseline Git-Heat (strictly <= baseline_ref) filtered to scope & non-test code
        raw_heat = compute_pre_baseline_git_heat(git_root, baseline_ref) if baseline_ref else {}
        skip_tokens = ("test/", "unittest/", "fuzztest/", "mock/", "benchmark/", "liteos/", "mini/")
        hot_files: list[tuple[str, float]] = []
        for fp, sc in raw_heat.items():
            fp_low = fp.lower()
            if subdir_prefix and not fp.startswith(subdir_prefix):
                continue
            if any(tok in fp_low for tok in skip_tokens):
                continue
            if not fp_low.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".idl")):
                continue
            hot_files.append((fp, sc))
        hot_files.sort(key=lambda kv: (-kv[1], kv[0]))

        # 2. Top static OH-TrustSLAM entry hints from DB
        top_nodes = self.db.fetch_frontier_queue(status="UNVISITED", repo=target.name, limit=24)
        top_entries = [
            f"P={n.priority_score:.1f} | `{n.file_path}:{n.start_line}-{n.end_line}` | `{n.symbol}` ({n.archetype})"
            for n in top_nodes
            if not subdir_prefix or n.file_path.startswith(subdir_prefix)
        ]
        file_sample = self._collect_hunter_file_sample(repo_root, subdir_norm, limit=45)

        specs = build_repo_hunter_specs(
            repo=target.name,
            archetype=target.archetype,
            subdir=subdir_norm,
            hot_files=hot_files[:36],
            top_entries=top_entries[:24],
            file_sample=file_sample,
        )

        # Idempotency check: create/reuse synthetic hunter SurfaceNode per (repo, subdir, hunter_name)
        active_hunters: list[tuple[str, str, SurfaceNode]] = []
        for hunter_name, task_prompt in specs:
            h_node_id = f"hunter::{target.name}::{subdir_norm or 'root'}::{hunter_name}"
            existing_node = self.db.get_surface_node(h_node_id)
            if (
                not force
                and existing_node is not None
                and existing_node.status in {"CONFIRMED", "FALSIFIED", "AUDITED_CLEAN"}
            ):
                continue
            h_node = SurfaceNode(
                node_id=h_node_id,
                repo=target.name,
                module_group=f"hunter:{subdir_norm or 'root'}",
                archetype=target.archetype,
                file_path=subdir_norm or ".",
                start_line=1,
                end_line=1,
                symbol=hunter_name,
                priority_score=99.0,
                status="TRIAGED",
                assigned_tier=2,
            )
            self.db.upsert_surface_nodes([h_node])
            active_hunters.append((hunter_name, task_prompt, h_node))

        if not active_hunters:
            return {
                "hunters_run": 0,
                "skipped_already_done": len(specs),
                "raw_candidates": 0,
                "confirmed_findings": 0,
                "elapsed_seconds": round(time.perf_counter() - t0, 2),
                "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            }

        observer = Observer(self.db, repo_root, required_subdir=subdir_norm)
        stop_event = asyncio.Event()

        async def _run_one_hunter(hunter_name: str, task_prompt: str, h_node: SurfaceNode) -> tuple[SurfaceNode, list[FindingRecord]]:
            if stop_event.is_set():
                return h_node, []
            try:
                res = await self.runner.run(
                    repo=target.name,
                    repo_root=repo_root,
                    pattern=hunter_name,
                    tier=2,
                    task_prompt=task_prompt,
                    cached_prefix="",
                    max_turns=max_turns,
                    meter_extra=f"hunter={hunter_name}",
                )
                obs = observer.ingest_audit_result(
                    node_id=h_node.node_id,
                    repo=target.name,
                    worker_session=res.session_id,
                    raw_output=res.final_text,
                )
                return h_node, list(obs.get("findings", []))
            except BudgetExceededError:
                logger.warning("Repo hunter %s stopped cleanly: budget ceiling reached.", hunter_name)
                stop_event.set()
                self.db.update_node_status(h_node.node_id, "UNVISITED")
                return h_node, []
            except Exception as exc:  # noqa: BLE001
                logger.error("Repo hunter %s failed: %s", hunter_name, exc)
                self.db.update_node_status(h_node.node_id, "ERROR")
                return h_node, []

        hunter_outputs = await asyncio.gather(*(_run_one_hunter(hn, tp, node) for hn, tp, node in active_hunters))

        # Deduplicate hunter candidates against each other & existing SURVIVED DB findings
        existing_survived_locs = [
            (str(f["file_path"]), int(f["trigger_line"]))
            for f in self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
        ]
        node_by_id: dict[str, SurfaceNode] = {node.node_id: node for _, _, node in active_hunters}
        raw_candidates: list[FindingRecord] = []
        for h_node, cands in hunter_outputs:
            if not cands and h_node.status == "TRIAGED":
                self.db.delete_pending_findings_for_node(h_node.node_id)
                self.db.update_node_status(h_node.node_id, "AUDITED_CLEAN", assigned_tier=2)
            raw_candidates.extend(cands)

        deduped: list[FindingRecord] = []
        seen_locs: list[tuple[str, int]] = list(existing_survived_locs)
        for cand in sorted(raw_candidates, key=lambda x: x.confidence, reverse=True):
            if any(sf == cand.file_path and abs(sl - cand.trigger_line) <= 5 for sf, sl in seen_locs):
                continue
            seen_locs.append((cand.file_path, cand.trigger_line))
            deduped.append(cand)
        if mode == "onsite":
            deduped = deduped[:18]

        # Cold-Start Independent Adversarial Falsifier (parallel, bounded by max_concurrency)
        sem = asyncio.Semaphore(max(1, self.cfg.budget.max_concurrency))
        git_engine = SemBisectEngine(git_root)
        falsify_turns = min(8, self.cfg.budget.max_worker_turns) if mode == "onsite" else min(10, self.cfg.budget.max_worker_turns)
        survived_by_node: dict[str, list[FindingRecord]] = {node.node_id: [] for _, _, node in active_hunters}
        kept_ids_by_node: dict[str, set[str]] = {node.node_id: set() for _, _, node in active_hunters}

        async def _falsify_one(finding: FindingRecord) -> FindingRecord | None:
            if stop_event.is_set():
                return None
            h_node = node_by_id.get(finding.node_id)
            kept_ids_by_node.setdefault(finding.node_id, set()).add(finding.finding_id)
            async with sem:
                if stop_event.is_set():
                    return None
                try:
                    f_slice = self._read_source_slice(
                        repo_root,
                        finding.file_path,
                        finding.trigger_line,
                        finding.trigger_line,
                        pad_before=40,
                        pad_after=35,
                        max_lines=100,
                    )
                    falsify_res = await self.runner.run(
                        repo=target.name,
                        repo_root=repo_root,
                        pattern="falsify",
                        tier=3,
                        task_prompt=build_falsifier_task(finding, h_node, source_context=f_slice),
                        cached_prefix="",
                        max_turns=falsify_turns,
                        meter_extra=f"hunter_falsify={finding.finding_id}",
                    )
                    parsed = extract_json_payload(falsify_res.final_text) or {}
                    verdict = str(parsed.get("verdict", "NEEDS_CONTEXT")).upper()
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

                    if verdict == "SURVIVED":
                        if run_bisect and (git_root / ".git").exists():
                            bres = await git_engine.semantic_bisect(
                                ref=baseline_ref,
                                file_path=finding.file_path,
                                trigger_line=finding.trigger_line,
                                predicate=finding.root_predicate or finding.root_cause,
                                evaluator=lambda snap, diff, pred, _s=falsify_res.session_id: self._eval_sem_bisect_predicate(
                                    repo=target.name, session_id=_s, tier=2, snapshot=snap, diff_text=diff, predicate=pred
                                ),
                            )
                            finding.intro_commit = bres.introducing_commit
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
                                repo=target.name,
                            )
                            cwe_json = extract_json_payload(cwe_resp.text) or {}
                            if cwe_json.get("cwe_id"):
                                finding.cwe_id = str(cwe_json["cwe_id"]).upper()
                        self.db.upsert_finding(finding)
                        return finding

                    self.db.upsert_finding(finding)
                    return None
                except BudgetExceededError:
                    stop_event.set()
                    return None
                except Exception as exc:  # noqa: BLE001
                    logger.error("Hunter falsifier error on %s: %s", finding.finding_id, exc)
                    return None

        confirmed: list[FindingRecord] = []
        if deduped and not stop_event.is_set():
            f_results = await asyncio.gather(*(_falsify_one(c) for c in deduped))
            for item in f_results:
                if item is not None:
                    confirmed.append(item)
                    survived_by_node.setdefault(item.node_id, []).append(item)

        # Finalize synthetic hunter node statuses & prune skipped/duplicate PENDING drafts
        for _, _, h_node in active_hunters:
            kept = kept_ids_by_node.get(h_node.node_id, set())
            self.db.delete_pending_findings_for_node(h_node.node_id, keep_ids=kept)
            cur = self.db.get_surface_node(h_node.node_id)
            if cur is not None and cur.status == "TRIAGED":
                self.db.update_node_status(
                    h_node.node_id,
                    "CONFIRMED" if survived_by_node.get(h_node.node_id) else "FALSIFIED",
                    assigned_tier=3,
                )

        return {
            "hunters_run": len(active_hunters),
            "hot_files_used": len(hot_files),
            "raw_candidates": len(raw_candidates),
            "deduped_candidates": len(deduped),
            "confirmed_findings": len(confirmed),
            "elapsed_seconds": round(time.perf_counter() - t0, 2),
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
        }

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
    ) -> dict[str, Any]:
        """Drive the Active SLAM frontier via a continuous asyncio.Queue worker pool (zero batch barriers)."""
        frontier = self.db.fetch_frontier_queue(
            status="UNVISITED",
            repo=repo_filter,
            limit=max_nodes,
            min_priority=min_priority,
        )
        if not frontier:
            return {
                "processed_nodes": 0,
                "confirmed_findings": 0,
                "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
                "coverage": self.db.get_coverage_summary(),
            }

        # Precompute shared KV-cacheable prefix per (repo, module_group) cluster
        cluster_nodes: dict[tuple[str, str], list[SurfaceNode]] = {}
        for n in frontier:
            cluster_nodes.setdefault((n.repo, n.module_group), []).append(n)
        cluster_prefixes: dict[tuple[str, str], str] = {
            key: build_module_prefix(key[0], key[1], grp[0].archetype, grp)
            for key, grp in cluster_nodes.items()
        }

        processed = 0
        batch_cleaned = 0
        total_confirmed = 0
        confirmed_records: list[FindingRecord] = []
        stop_event = asyncio.Event()

        # In onsite mode, run high-concurrency zero-tool batch pre-screening on short sibling nodes first!
        work_items: list[tuple[SurfaceNode, bool]] = []  # (node, skip_triage)
        if mode == "onsite":
            packs: list[list[SurfaceNode]] = []
            for key, grp in cluster_nodes.items():
                small: list[SurfaceNode] = []
                for n in grp:
                    # Never send ENGINE_SUBDIR windows, high-signal SA_IPC thin wrappers, or high-signal NATIVE_SINK
                    # memory/race/memcpy_s sinks (P>=60) to zero-tool batch_triage — they need tool inspection of callers/headers!
                    is_high_signal_ipc = n.archetype == "SA_IPC" and (n.privilege_delta or n.pre_auth_reads > 0)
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

            if packs:
                sem_bt = asyncio.Semaphore(max(1, self.cfg.budget.max_concurrency))

                async def _screen_pack(pack: list[SurfaceNode]) -> tuple[list[SurfaceNode], list[SurfaceNode]]:
                    if stop_event.is_set():
                        return [], []
                    async with sem_bt:
                        pfx = cluster_prefixes[(pack[0].repo, pack[0].module_group)]
                        try:
                            return await self.batch_triage_nodes(pack, module_prefix=pfx)
                        except BudgetExceededError:
                            stop_event.set()
                            return [], []

                pack_results = await asyncio.gather(*(_screen_pack(p) for p in packs), return_exceptions=True)
                for p, res in zip(packs, pack_results, strict=True):
                    if isinstance(res, Exception):
                        logger.warning("Batch triage fallback on cluster: %s", res)
                        work_items.extend((n, False) for n in p)
                    else:
                        cln, susp = res
                        batch_cleaned += len(cln)
                        processed += len(cln)
                        work_items.extend((n, True) for n in susp)
        else:
            work_items = [(n, False) for n in frontier]

        queue: asyncio.Queue[tuple[SurfaceNode, bool]] = asyncio.Queue()
        for item in work_items:
            queue.put_nowait(item)

        worker_count = max(1, min(self.cfg.budget.max_concurrency, max(1, queue.qsize())))

        async def _worker() -> None:
            nonlocal processed, total_confirmed
            while not stop_event.is_set():
                try:
                    node, skip_triage = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                pfx = cluster_prefixes[(node.repo, node.module_group)]
                try:
                    surv = await self.audit_single_node(
                        node,
                        module_prefix=pfx,
                        mode=mode,
                        run_bisect=run_bisect,
                        check_upstream=check_upstream,
                        generate_remediation=generate_remediation,
                        skip_triage=skip_triage,
                    )
                    processed += 1
                    total_confirmed += len(surv)
                    confirmed_records.extend(surv)
                except BudgetExceededError:
                    logger.warning("Stopping audit pool cleanly: budget ceiling reached.")
                    self.db.update_node_status(node.node_id, "UNVISITED")
                    stop_event.set()
                except Exception as exc:  # noqa: BLE001
                    logger.error("Worker error on %s: %s", node.node_id, exc)
                    self.db.update_node_status(node.node_id, "ERROR")
                finally:
                    queue.task_done()
                    if processed % 5 == 0:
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

        if not stop_event.is_set() and not queue.empty():
            await asyncio.gather(*(_worker() for _ in range(worker_count)))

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
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            "coverage": self.db.get_coverage_summary(),
        }
