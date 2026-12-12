"""Command-line interface for ArkHound."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from arkhound.adapters import ReportPackager
from arkhound.config import RepoTarget, load_config
from arkhound.controller import CyberneticScheduler, StateDB, ZeroStrategyWatchdog
from arkhound.controller.observer import extract_json_payload
from arkhound.eval import evaluate_nday_benchmark, render_stats_markdown
from arkhound.harness import VOIModelRouter
from arkhound.harness.patterns import build_sem_bisect_prompt
from arkhound.infra.git_archaeology import SemBisectEngine
from arkhound.infra.trust_slam import TrustSlamCartographer


def _cmd_map(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        carto = TrustSlamCartographer(cfg, db)
        targets = [r for r in cfg.repos if not args.repo or r.name == args.repo]
        if not targets and args.repo:
            targets = [RepoTarget(name=args.repo, rel_path=args.repo, archetype=args.archetype)]

        total = 0
        for target in targets:
            try:
                nodes = carto.map_repository(target)
                total += len(nodes)
                pre_auth = sum(1 for n in nodes if n.pre_auth_reads > 0)
                deltas = sum(1 for n in nodes if n.privilege_delta)
                print(
                    f"[OH-TrustSLAM] {target.name} ({target.archetype}): "
                    f"mapped {len(nodes)} entry nodes (pre_auth={pre_auth}, privilege_delta={deltas})"
                )
            except FileNotFoundError as exc:
                print(f"[SKIP] {exc}", file=sys.stderr)
        print(f"Total trust-boundary nodes persisted to {cfg.db_path}: {total}")
        return 0
    finally:
        db.close()


def _cmd_pr_delta(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        carto = TrustSlamCartographer(cfg, db)
        target = next(
            (r for r in cfg.repos if r.name == args.repo),
            RepoTarget(name=args.repo, rel_path=args.repo, archetype=args.archetype),
        )
        impacted = carto.map_pr_delta(target, base_ref=args.base, head_ref=args.head)
        print(f"[PR-Delta] {target.name} ({args.base}..{args.head}): {len(impacted)} impacted trust-boundary nodes")
        for node in impacted[:25]:
            print(
                f"  - P={node.priority_score:5.1f} | {node.file_path}:{node.start_line}-{node.end_line} "
                f"| {node.symbol} (pre_auth={node.pre_auth_reads}, delta={node.privilege_delta})"
            )
        return 0
    finally:
        db.close()


def _cmd_audit(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)

    async def _run() -> None:
        router = VOIModelRouter(cfg, db)
        scheduler = CyberneticScheduler(cfg, db, router)
        watchdog = ZeroStrategyWatchdog(db, max_restarts=args.max_restarts)
        try:
            async def _task() -> None:
                summary = await scheduler.run_audit_loop(
                    repo_filter=args.repo,
                    max_nodes=args.max_nodes,
                    min_priority=args.min_priority,
                    run_bisect=args.bisect,
                    check_upstream=args.check_upstream,
                    generate_remediation=args.remediation,
                )
                print(json.dumps(summary, ensure_ascii=False, indent=2))

            await watchdog.supervise("audit_loop", _task)
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    finally:
        db.close()


def _cmd_bisect(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    repo_root = Path(args.repo_path) if args.repo_path else cfg.resolve_repo_path(args.repo)
    engine = SemBisectEngine(repo_root)

    async def _run() -> None:
        router = VOIModelRouter(cfg, db)
        try:
            async def _eval(snapshot: str, diff_text: str, predicate: str) -> tuple[bool, str]:
                resp = await router.complete(
                    tier=args.tier,
                    system_prompt="You are a precise C/C++ git-bisect semantic oracle. Output JSON only.",
                    cached_prefix="",
                    messages=[{"role": "user", "content": build_sem_bisect_prompt(snapshot, diff_text, predicate)}],
                    worker_session="cli-bisect",
                    pattern="sem_bisect",
                    repo=args.repo,
                )
                parsed = extract_json_payload(resp.text) or {}
                return bool(parsed.get("has_flaw", False)), str(parsed.get("rationale", ""))

            res = await engine.semantic_bisect(
                ref=args.ref or cfg.release_tag,
                file_path=args.file_path,
                trigger_line=args.line,
                predicate=args.predicate,
                evaluator=_eval,
            )
            print(
                json.dumps(
                    {
                        "introducing_commit": res.introducing_commit,
                        "blame_anchor_commit": res.blame_anchor_commit,
                        "history_length": res.history_length,
                        "steps_evaluated": res.steps_evaluated,
                        "confidence": res.confidence,
                        "rationale": res.rationale,
                        "trace": res.evaluated_trace,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    finally:
        db.close()


def _cmd_sanitize(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        packager = ReportPackager(cfg, db)
        out_dir = Path(args.output)
        findings = db.list_findings(repo=args.repo, falsify_verdict="SURVIVED")
        if not findings:
            print("No SURVIVED findings available to export.")
            return 0
        for idx, f in enumerate(findings, start=1):
            zip_path = packager.export_finding_bundle(f["finding_id"], out_dir, index=idx)
            print(f"[EXPORTED] {f['finding_id']} ({f['repo']}) -> {zip_path}")
        return 0
    finally:
        db.close()


def _cmd_stats(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        bench = evaluate_nday_benchmark(db, args.benchmark) if args.benchmark else None
        md = render_stats_markdown(db, bench)
        if args.output:
            Path(args.output).write_text(md, encoding="utf-8")
            print(f"Wrote stats report to {args.output}")
        else:
            print(md)
        return 0
    finally:
        db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arkhound",
        description="ArkHound: Cybernetic OpenHarmony Source Security Auditing & Git Archaeology Framework",
    )
    parser.add_argument("-c", "--config", default=None, help="Path to config.yaml")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_map = sub.add_parser("map", help="Run zero-token OH-TrustSLAM static cartography")
    p_map.add_argument("--repo", default=None, help="Filter to a single repository name")
    p_map.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER"])
    p_map.set_defaults(func=_cmd_map)

    p_pr = sub.add_parser("pr-delta", help="Run incremental PR-Delta trust-boundary diff mapping")
    p_pr.add_argument("--repo", required=True, help="Target repository name")
    p_pr.add_argument("--base", required=True, help="Base git ref (e.g. OpenHarmony-7.0-Release)")
    p_pr.add_argument("--head", default="HEAD", help="Head git ref")
    p_pr.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER"])
    p_pr.set_defaults(func=_cmd_pr_delta)

    p_audit = sub.add_parser("audit", help="Run cybernetic VOI-Router + Independent Falsifier audit loop")
    p_audit.add_argument("--repo", default=None, help="Filter to a single repository name")
    p_audit.add_argument("--max-nodes", type=int, default=None, help="Cap number of entry nodes processed")
    p_audit.add_argument("--min-priority", type=float, default=0.0, help="Minimum static priority score")
    p_audit.add_argument("--bisect", action="store_true", help="Run SemBisect-Blame for confirmed findings")
    p_audit.add_argument("--check-upstream", action="store_true", help="Check upstream commits post-release")
    p_audit.add_argument("--remediation", action="store_true", help="Generate defensive C++ remediation plans")
    p_audit.add_argument("--max-restarts", type=int, default=10, help="Zero-strategy watchdog max restarts")
    p_audit.set_defaults(func=_cmd_audit)

    p_bis = sub.add_parser("bisect", help="Run standalone O(log k) SemBisect-Blame git archaeology")
    p_bis.add_argument("--repo", required=True, help="Repository name")
    p_bis.add_argument("--repo-path", default=None, help="Optional explicit local git repo path")
    p_bis.add_argument("--file-path", required=True, help="Relative source file path")
    p_bis.add_argument("--line", type=int, required=True, help="Trigger line number on baseline")
    p_bis.add_argument("--predicate", required=True, help="Boolean root-cause predicate to test across commits")
    p_bis.add_argument("--ref", default=None, help="Baseline git tag/commit (defaults to config.release_tag)")
    p_bis.add_argument("--tier", type=int, default=2, help="Model tier for semantic predicate oracle")
    p_bis.set_defaults(func=_cmd_bisect)

    p_san = sub.add_parser("sanitize", help="Export PII-sanitized report.md + ai_audit.log bundles")
    p_san.add_argument("--repo", default=None, help="Optional repository filter")
    p_san.add_argument("-o", "--output", default="./exports", help="Output directory for anonymized ZIPs")
    p_san.set_defaults(func=_cmd_sanitize)

    p_stats = sub.add_parser("stats", help="Print Active SLAM coverage, cost telemetry, and Nday ablation report")
    p_stats.add_argument("--benchmark", default=None, help="Optional ground-truth Nday JSON file for scoring")
    p_stats.add_argument("-o", "--output", default=None, help="Optional Markdown output path")
    p_stats.set_defaults(func=_cmd_stats)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
