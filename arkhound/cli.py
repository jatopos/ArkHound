"""Command-line interface for ArkHound."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from arkhound.adapters import CompetitionPlatformClient, ReportPackager, SubmissionGuardError
from arkhound.config import RepoTarget, load_config
from arkhound.controller import (
    CompetitionOrchestrator,
    CyberneticScheduler,
    OnsiteAutoLauncher,
    PortfolioOptimizer,
    StateDB,
    TrustChainAnalyzer,
    ZeroStrategyWatchdog,
    run_onsite_selftest,
)
from arkhound.controller.observer import extract_json_payload
from arkhound.eval import evaluate_nday_benchmark, render_stats_html, render_stats_markdown
from arkhound.harness import VOIModelRouter
from arkhound.harness.patterns import build_sem_bisect_prompt
from arkhound.infra.git_archaeology import AdvisoryMirror, SemBisectEngine, ensure_git_repo_ready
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
                delegated = sum(1 for n in nodes if n.auth_summary.get("delegated_service_auth"))
                print(
                    f"[OH-TrustSLAM] {target.name} ({target.archetype}): "
                    f"mapped {len(nodes)} entry nodes "
                    f"(pre_auth={pre_auth}, privilege_delta={deltas}, 1hop_service_auth={delegated})"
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
    if args.concurrency is not None and args.concurrency > 0:
        cfg.budget.max_concurrency = args.concurrency
    db = StateDB(cfg.db_path)

    # Auto-map zero-token OH-TrustSLAM surface if requested or when PR-Delta scope is specified
    if args.pr_base or args.auto_map:
        carto = TrustSlamCartographer(cfg, db)
        existing_cov = {r["repo"]: int(r["total"]) for r in db.get_coverage_summary()}
        targets = [r for r in cfg.repos if not args.repo or r.name == args.repo]
        if not targets and args.repo:
            targets = [RepoTarget(name=args.repo, rel_path=args.repo, archetype=args.archetype)]
        for target in targets:
            if args.pr_base:
                impacted = carto.map_pr_delta(target, base_ref=args.pr_base, head_ref=args.pr_head)
                print(
                    f"[OH-TrustSLAM PR-Delta] {target.name} ({args.pr_base}..{args.pr_head}): "
                    f"mapped {len(impacted)} impacted trust-boundary nodes",
                    flush=True,
                )
            elif existing_cov.get(target.name, 0) == 0:
                nodes = carto.map_repository(target)
                pre_auth = sum(1 for n in nodes if n.pre_auth_reads > 0)
                print(
                    f"[OH-TrustSLAM Auto-Map] {target.name} ({target.archetype}): "
                    f"mapped {len(nodes)} entry nodes (pre_auth={pre_auth})",
                    flush=True,
                )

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
                    mode=args.mode,
                    run_bisect=args.bisect,
                    check_upstream=args.check_upstream,
                    generate_remediation=args.remediation,
                    variant_hunt=args.variant_hunt,
                    target_new_findings=args.target_new_findings or None,
                    reexplore_covered=bool(args.reexplore_covered),
                )
                print(json.dumps(summary, ensure_ascii=False, indent=2))

            await watchdog.supervise("audit_loop", _task)
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_compete(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.concurrency is not None and args.concurrency > 0:
        cfg.budget.max_concurrency = args.concurrency
    db = StateDB(cfg.db_path)
    game_id = args.game_id if args.game_id is not None else cfg.platform.game_id
    if game_id is None:
        print("Error: --game-id is required (or set platform.game_id in config.yaml).", file=sys.stderr)
        db.close()
        return 2
    from arkhound.controller.competition_mode import _infer_repo_target

    target = next(
        (r for r in cfg.repos if r.name == args.repo and (not args.subdir or r.subdir == args.subdir)),
        None,
    )
    if target is None:
        inferred = _infer_repo_target(cfg, {"title": args.subdir or args.repo, "repository": args.repo})
        if inferred is not None:
            if args.archetype:
                inferred.archetype = args.archetype
            if args.subdir:
                inferred.subdir = args.subdir
            target = inferred
        else:
            target = RepoTarget(
                name=args.repo,
                rel_path=args.repo,
                archetype=args.archetype,
                subdir=args.subdir,
            )

    async def _run() -> None:
        router = VOIModelRouter(cfg, db)
        watchdog = ZeroStrategyWatchdog(db, max_restarts=args.max_restarts)
        try:
            async def _task() -> None:
                orch = CompetitionOrchestrator(cfg, db, router)
                try:
                    res = await orch.solve_challenge(
                        game_id=game_id,
                        challenge_id=args.challenge_id,
                        target=target,
                        max_nodes=args.max_nodes,
                        min_priority=args.min_priority,
                        dry_run=not args.live,
                        variant_hunt=args.variant_hunt,
                        allow_cooldown=args.allow_cooldown,
                        target_new_findings=args.target_new_findings or None,
                        reexplore_covered=bool(args.reexplore_covered),
                    )
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                finally:
                    await orch.aclose()

            await watchdog.supervise(f"compete_{game_id}_{args.challenge_id}", _task)
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_compete_all(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.concurrency is not None and args.concurrency > 0:
        cfg.budget.max_concurrency = args.concurrency
    db = StateDB(cfg.db_path)
    game_id = args.game_id if args.game_id is not None else cfg.platform.game_id
    if game_id is None:
        print("Error: --game-id is required (or set platform.game_id in config.yaml).", file=sys.stderr)
        db.close()
        return 2

    async def _run() -> None:
        router = VOIModelRouter(cfg, db)
        watchdog = ZeroStrategyWatchdog(db, max_restarts=args.max_restarts)
        try:
            async def _task() -> None:
                orch = CompetitionOrchestrator(cfg, db, router)
                try:
                    res = await orch.solve_all_challenges(
                        game_id=game_id,
                        max_nodes_per_challenge=args.max_nodes,
                        min_priority=args.min_priority,
                        dry_run=not args.live,
                        variant_hunt=args.variant_hunt,
                        include_solved=args.include_solved,
                        max_challenges=args.max_challenges,
                        allow_cooldown=args.allow_cooldown,
                        max_waves=args.max_waves,
                        parallel_challenges=args.parallel_challenges,
                    )
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                finally:
                    await orch.aclose()

            await watchdog.supervise(f"compete_all_{game_id}", _task)
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_onsite_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    allow_external = bool(args.allow_external_llm)
    if not allow_external:
        cfg.offline_mode = True
    if args.concurrency is not None and args.concurrency > 0:
        cfg.budget.max_concurrency = args.concurrency
    db = StateDB(cfg.db_path)
    game_id = args.game_id if args.game_id is not None else cfg.platform.game_id
    if game_id is None:
        print("Error: --game-id is required (or set platform.game_id in config.yaml).", file=sys.stderr)
        db.close()
        return 2

    async def _run() -> None:
        router = VOIModelRouter(cfg, db)
        launcher = OnsiteAutoLauncher(cfg, db, router)
        try:
            res = await launcher.run(
                game_id=game_id,
                archive_path=Path(args.archive) if args.archive else None,
                sha256_path=Path(args.sha256_file) if args.sha256_file else None,
                output_dir=Path(args.output_dir) if args.output_dir else None,
                passphrase=args.passphrase,
                skip_decrypt=bool(args.skip_decrypt),
                key_regex=args.key_regex,
                poll_interval_s=args.poll_interval,
                max_nodes=args.max_nodes,
                min_priority=args.min_priority,
                max_waves=args.max_waves,
                parallel_challenges=args.parallel_challenges,
                max_restarts=args.max_restarts,
                dry_run=not args.live,
                allow_cooldown=bool(args.allow_cooldown),
                variant_hunt=bool(args.variant_hunt),
                zstd_threads=args.zstd_threads,
                allow_external_llm=allow_external,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
        finally:
            await router.aclose()

    try:
        asyncio.run(_run())
        return 0
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_onsite_selftest(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    allow_external = bool(args.allow_external_llm)
    if not allow_external:
        cfg.offline_mode = True
    db = StateDB(cfg.db_path)
    try:
        report = asyncio.run(
            run_onsite_selftest(
                cfg,
                db,
                demo_archive=Path(args.demo_archive) if args.demo_archive else None,
                demo_passphrase=args.demo_passphrase,
                test_repo_dir=Path(args.test_repo_dir) if args.test_repo_dir else None,
                game_id=args.game_id,
                skip_llm=bool(args.skip_llm),
                skip_demo=bool(args.skip_demo),
                skip_test_repo=bool(args.skip_test_repo),
                skip_platform=bool(args.skip_platform),
                allow_external_llm=allow_external,
            )
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("overall_ok") else 1
    finally:
        db.close()


def _cmd_platform(args: argparse.Namespace) -> int:
    import getpass
    import os

    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)

    async def _run() -> None:
        client = CompetitionPlatformClient(cfg, db)
        try:
            action = args.platform_action
            if action == "config":
                out = {"config": await client.get_config(), "captcha": await client.get_captcha()}
            elif action == "login":
                password = os.environ.get(args.password_env, "")
                if not password:
                    if sys.stdin.isatty():
                        password = getpass.getpass("Platform Password: ")
                    else:
                        raise RuntimeError(
                            f"Missing environment variable {args.password_env} (avoid passing passwords on CLI)."
                        )
                out = await client.login(args.username, password, captcha_token=args.captcha_token)
            elif action == "whoami":
                out = await client.whoami()
            elif action == "games":
                out = await client.list_games(count=args.count, skip=args.skip)
            elif action == "game":
                out = await client.get_game(args.game_id)
            elif action == "check-game":
                out = await client.check_game(args.game_id)
            elif action == "teams":
                out = await client.list_teams()
            elif action == "details":
                out = await client.get_game_details(args.game_id)
            elif action == "challenge":
                out = await client.get_challenge_status(args.game_id, args.challenge_id)
            elif action == "status":
                out = await client.poll_submission_status(args.game_id, args.challenge_id, args.submission_id)
            elif action == "zeroday-mine":
                out = await client.list_zeroday_tickets(game_id=args.game_id)
            else:
                raise ValueError(f"Unsupported platform action: {action}")
            print(json.dumps(out, ensure_ascii=False, indent=2))
        finally:
            await client.aclose()

    try:
        asyncio.run(_run())
        return 0
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_bisect(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    if args.repo_path:
        repo_root = Path(args.repo_path)
    else:
        repo_root = ensure_git_repo_ready(cfg, args.repo) or cfg.resolve_git_repo_path(args.repo)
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
                        "exposure_commit_hint": res.exposure_commit_hint,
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
    except SubmissionGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _cmd_portfolio(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        target_names = {r.name for r in cfg.repos}
        chains = TrustChainAnalyzer(db, target_repos=target_names).find_chains(max_hops=args.max_hops)
        portfolios = PortfolioOptimizer(db).build_portfolios(max_per_repo=args.max_per_repo)
        payload = {
            "cross_repo_chains": [
                {
                    "chain_id": c.chain_id,
                    "severity": c.combined_severity,
                    "score": c.combined_score,
                    "repos": c.repos,
                    "finding_ids": c.finding_ids,
                    "summary": c.summary,
                }
                for c in chains
            ],
            "per_repo_portfolios": [
                {
                    "repo": p.repo,
                    "selected": [
                        {
                            "finding_id": f["finding_id"],
                            "severity": f["severity_est"],
                            "confidence": f["confidence"],
                            "location": f"{f['file_path']}:{f['trigger_line']}",
                            "cwe_id": f.get("cwe_id"),
                            "upstream_status": f.get("upstream_status"),
                            "title": f["title"],
                        }
                        for f in p.selected_findings
                    ],
                    "excluded_upstream_patched": p.excluded_upstream_patched,
                    "excluded_quota_overflow": p.excluded_quota_overflow,
                }
                for p in portfolios
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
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


def _cmd_advisory_check(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    mirror_dir = Path(args.advisory_dir) if args.advisory_dir else cfg.resolve_advisory_mirror_root()
    if mirror_dir is None or not mirror_dir.exists():
        print(
            "Error: advisory mirror directory not found (pass --advisory-dir, set advisory_mirror_root in config, or set ARKHOUND_ADVISORY_DIR).",
            file=sys.stderr,
        )
        return 2
    mirror = AdvisoryMirror(mirror_dir)
    loaded = mirror.load()
    matches = mirror.search(
        repo=args.repo,
        file_path=args.file_path,
        symbol=args.symbol,
        cwe_id=args.cwe,
        title=args.title or "",
        limit=args.limit,
    )
    print(
        json.dumps(
            {
                "mirror_root": str(mirror_dir),
                "total_advisories_indexed": loaded,
                "repo": args.repo,
                "likely_duplicate_0day": bool(matches and matches[0].score >= 0.70),
                "matches": [m.to_dict() for m in matches],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    db = StateDB(cfg.db_path)
    try:
        bench = evaluate_nday_benchmark(db, args.benchmark) if args.benchmark else None
        md = render_stats_markdown(db, bench)
        if args.output:
            Path(args.output).write_text(md, encoding="utf-8")
            print(f"Wrote Markdown stats report to {args.output}")
        else:
            print(md)
        if args.html:
            html_out = render_stats_html(
                db,
                benchmark_result=bench,
                target_repos={r.name for r in cfg.repos},
            )
            Path(args.html).write_text(html_out, encoding="utf-8")
            print(f"Wrote single-file HTML dashboard to {args.html}")
        return 0
    finally:
        db.close()


def _cmd_ui(args: argparse.Namespace) -> int:
    try:
        from arkhound.web import run_server
    except ImportError as exc:
        print(
            "Web UI dependencies missing. Install with: pip install -e '.[web]'",
            file=sys.stderr,
        )
        raise SystemExit(2) from exc

    cfg_path = Path(args.config).resolve() if args.config else None
    print(f"ArkHound Cybernetic Observatory listening at http://{args.host}:{args.port}")
    run_server(config_path=cfg_path, host=args.host, port=args.port)
    return 0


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
    p_map.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER", "ENGINE_SUBDIR", "NATIVE_LIB"])
    p_map.set_defaults(func=_cmd_map)

    p_pr = sub.add_parser("pr-delta", help="Run incremental PR-Delta trust-boundary diff mapping")
    p_pr.add_argument("--repo", required=True, help="Target repository name")
    p_pr.add_argument("--base", required=True, help="Base git ref (e.g. OpenHarmony-7.0-Release)")
    p_pr.add_argument("--head", default="HEAD", help="Head git ref")
    p_pr.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER", "ENGINE_SUBDIR", "NATIVE_LIB"])
    p_pr.set_defaults(func=_cmd_pr_delta)

    p_audit = sub.add_parser("audit", help="Run cybernetic VOI-Router + Independent Falsifier audit loop")
    p_audit.add_argument("--repo", default=None, help="Filter to a single repository name")
    p_audit.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER", "ENGINE_SUBDIR", "NATIVE_LIB"])
    p_audit.add_argument("--auto-map", action="store_true", help="Automatically run zero-token OH-TrustSLAM mapping when workspace has no nodes")
    p_audit.add_argument("--pr-base", default=None, help="Optional PR-Delta base git ref to restrict audit to changed trust boundaries")
    p_audit.add_argument("--pr-head", default="HEAD", help="Optional PR-Delta head git ref (default: HEAD)")
    p_audit.add_argument("--max-nodes", type=int, default=None, help="Cap number of entry nodes processed")
    p_audit.add_argument("--min-priority", type=float, default=0.0, help="Minimum static priority score")
    p_audit.add_argument("--mode", default="0day", choices=["0day", "onsite"], help="0day deep mode or onsite high-speed batch mode")
    p_audit.add_argument("--concurrency", type=int, default=None, help="Override max concurrent async workers (e.g. 12)")
    p_audit.add_argument("--bisect", action="store_true", help="Run SemBisect-Blame eagerly for confirmed findings")
    p_audit.add_argument("--check-upstream", action="store_true", help="Check upstream commits post-release")
    p_audit.add_argument("--remediation", action="store_true", help="Generate defensive C++ remediation plans")
    p_audit.add_argument("--variant-hunt", action="store_true", help="Run bounded sibling/twin variant hunt after SURVIVED hits (off by default)")
    p_audit.add_argument("--target-new-findings", type=int, default=0, help="Stop wave early once N new SURVIVED findings are confirmed")
    p_audit.add_argument("--reexplore-covered", action="store_true", help="If all mapped nodes are covered, re-audit top nodes while excluding previously found locations")
    p_audit.add_argument("--max-restarts", type=int, default=10, help="Zero-strategy watchdog max restarts")
    p_audit.set_defaults(func=_cmd_audit)

    p_comp = sub.add_parser("compete", help="Run timed multi-track Nday/onsite orchestrator (dry-run by default)")
    p_comp.add_argument("--game-id", type=int, default=None, help="Platform game ID (defaults to config.platform.game_id)")
    p_comp.add_argument("--challenge-id", type=int, required=True, help="Platform challenge ID (integer)")
    p_comp.add_argument("--repo", required=True, help="Target repository name")
    p_comp.add_argument("--subdir", default=None, help="Optional repository subdirectory (e.g. ecmascript/regexp)")
    p_comp.add_argument("--archetype", default="SA_IPC", choices=["SA_IPC", "DSOFTBUS_NET", "MEDIA_PARSER", "ENGINE_SUBDIR", "NATIVE_LIB"])
    p_comp.add_argument("--concurrency", type=int, default=None, help="Override max concurrent async workers (e.g. 12)")
    p_comp.add_argument("--max-nodes", type=int, default=45, help="Max entry nodes to audit")
    p_comp.add_argument("--min-priority", type=float, default=20.0, help="Minimum static priority threshold")
    p_comp.add_argument("--variant-hunt", action="store_true", help="Enable bounded sibling/twin variant expansion")
    p_comp.add_argument("--target-new-findings", type=int, default=0, help="Stop wave early once N new SURVIVED findings are confirmed")
    p_comp.add_argument("--reexplore-covered", action="store_true", help="If all mapped nodes are covered, re-audit top nodes while excluding previously found locations")
    p_comp.add_argument("--live", action="store_true", help="Enable live platform submissions (otherwise dry-run)")
    p_comp.add_argument("--allow-cooldown", action="store_true", help="Allow waiting out platform cooldowns (still strictly enforces locks/bans)")
    p_comp.add_argument("--max-restarts", type=int, default=10, help="Zero-strategy watchdog max restarts")
    p_comp.set_defaults(func=_cmd_compete)

    p_call = sub.add_parser("compete-all", help="Zero-human full-contest onsite runner (auto-discovers unsolved challenges, fastest-first)")
    p_call.add_argument("--game-id", type=int, default=None, help="Platform game ID (defaults to config.platform.game_id)")
    p_call.add_argument("--concurrency", type=int, default=4, help="Max concurrent async workers (default: 4, 16 GB RAM safe)")
    p_call.add_argument("--max-nodes", type=int, default=45, help="Max entry nodes per challenge")
    p_call.add_argument("--min-priority", type=float, default=25.0, help="Minimum static priority threshold")
    p_call.add_argument("--max-challenges", type=int, default=None, help="Optional cap on number of challenges to process")
    p_call.add_argument("--max-waves", type=int, default=1, help="Number of progressive contest waves (wave >= 2 expands coverage)")
    p_call.add_argument("--parallel-challenges", type=int, default=2, help="Number of challenges to audit concurrently (default: 2, repo-exclusive)")
    p_call.add_argument("--include-solved", action="store_true", help="Also re-run already solved challenges")
    p_call.add_argument("--variant-hunt", action="store_true", help="Enable bounded sibling/twin variant expansion")
    p_call.add_argument("--live", action="store_true", help="Enable live platform submissions (otherwise dry-run)")
    p_call.add_argument("--allow-cooldown", action="store_true", help="Requeue cooling-down challenges instead of skipping them")
    p_call.add_argument("--max-restarts", type=int, default=20, help="Zero-strategy watchdog max restarts")
    p_call.set_defaults(func=_cmd_compete_all)

    p_ons = sub.add_parser(
        "onsite-run",
        help="Full unattended onsite loop: poll notices for key -> verify SHA-256 -> streaming decrypt -> watchdog compete-all",
    )
    p_ons.add_argument("--game-id", type=int, default=None, help="Platform game ID (defaults to config.platform.game_id)")
    p_ons.add_argument("--archive", default="~/target.tar.zst.enc", help="Encrypted target archive path")
    p_ons.add_argument("--sha256-file", default="~/target.tar.zst.enc.sha256", help="Optional SHA-256 checksum file")
    p_ons.add_argument("--output-dir", default="~/openharmony_target", help="Target directory for decrypted source tree")
    p_ons.add_argument("--passphrase", default=None, help="Optional explicit passphrase (skips notice polling)")
    p_ons.add_argument("--skip-decrypt", action="store_true", help="Skip archive decryption (e.g. testing against ~/openharmony_target_test)")
    p_ons.add_argument("--key-regex", default=None, help="Optional custom regex with 1 capture group to parse passphrase from notices")
    p_ons.add_argument("--poll-interval", type=float, default=10.0, help="Notice polling interval in seconds (default: 10)")
    p_ons.add_argument("--zstd-threads", type=int, default=0, help="zstd decompression threads (default: 0 = auto all cores, matching zstd -d -T0)")
    p_ons.add_argument("--concurrency", type=int, default=8, help="Max concurrent async workers (default: 8)")
    p_ons.add_argument("--max-nodes", type=int, default=65, help="Max entry nodes per challenge per wave (default: 65)")
    p_ons.add_argument("--min-priority", type=float, default=25.0, help="Minimum static priority threshold")
    p_ons.add_argument("--max-waves", type=int, default=3, help="Number of progressive contest waves (default: 3)")
    p_ons.add_argument("--parallel-challenges", type=int, default=2, help="Number of challenges to audit concurrently (default: 2, repo-exclusive)")
    p_ons.add_argument(
        "--variant-hunt",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable bounded sibling/twin variant expansion (default: enabled; pass --no-variant-hunt to disable)",
    )
    p_ons.add_argument(
        "--allow-cooldown",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Requeue cooling-down challenges instead of skipping (default: enabled; pass --no-allow-cooldown to disable)",
    )
    p_ons.add_argument("--live", action="store_true", help="Enable live platform submissions (otherwise dry-run)")
    p_ons.add_argument(
        "--allow-external-llm",
        action="store_true",
        help="Testing opt-in: allow external/public LLM endpoints (e.g. old platform practice); DO NOT use in onsite finals",
    )
    p_ons.add_argument("--max-restarts", type=int, default=20, help="Zero-strategy watchdog max restarts")
    p_ons.set_defaults(func=_cmd_onsite_run)

    p_st = sub.add_parser(
        "onsite-selftest",
        help="Run the 4-item official pre-contest sign-off checklist (dual-model LLM gateway, demo decrypt, offline test repo, platform auth)",
    )
    p_st.add_argument("--game-id", type=int, default=None, help="Platform game ID to probe (defaults to config.platform.game_id)")
    p_st.add_argument("--demo-archive", default="~/demo.tar.zst.enc", help="Path to demo encrypted archive (default: ~/demo.tar.zst.enc)")
    p_st.add_argument("--demo-passphrase", default="demo123", help="Demo archive passphrase (default: demo123)")
    p_st.add_argument("--test-repo-dir", default="~/openharmony_target_test", help="Offline test source directory (default: ~/openharmony_target_test)")
    p_st.add_argument("--skip-llm", action="store_true", help="Skip LLM gateway dual-model connectivity check")
    p_st.add_argument("--skip-demo", action="store_true", help="Skip ~/demo.tar.zst.enc streaming decrypt check")
    p_st.add_argument("--skip-test-repo", action="store_true", help="Skip ~/openharmony_target_test offline git archaeology check")
    p_st.add_argument("--skip-platform", action="store_true", help="Skip platform cookie auth and notice check")
    p_st.add_argument(
        "--allow-external-llm",
        action="store_true",
        help="Testing opt-in: probe configured external/public LLM tiers instead of strict Tsinghua gateway allowlist",
    )
    p_st.set_defaults(func=_cmd_onsite_selftest)

    p_plat = sub.add_parser("platform", help="Interact with the official OpenHarmony CTF backend (cookie auth)")
    plat_sub = p_plat.add_subparsers(dest="platform_action", required=True)
    plat_sub.add_parser("config", help="Fetch /api/config and /api/captcha").set_defaults(func=_cmd_platform)

    p_plogin = plat_sub.add_parser("login", help="Log in to cookie jar (halting on CAPTCHA/PoW for user action)")
    p_plogin.add_argument("--username", required=True)
    p_plogin.add_argument("--password-env", default="HARMONY_CTF_PASSWORD")
    p_plogin.add_argument("--captcha-token", default=None)
    p_plogin.set_defaults(func=_cmd_platform)

    plat_sub.add_parser("whoami", help="Verify cookie session via /api/account/profile").set_defaults(func=_cmd_platform)
    plat_sub.add_parser("teams", help="List user teams via /api/team").set_defaults(func=_cmd_platform)

    p_pgames = plat_sub.add_parser("games", help="List visible contests via /api/game")
    p_pgames.add_argument("--count", type=int, default=50)
    p_pgames.add_argument("--skip", type=int, default=0)
    p_pgames.set_defaults(func=_cmd_platform)

    p_pgame = plat_sub.add_parser("game", help="Fetch single contest metadata via /api/game/{gameId}")
    p_pgame.add_argument("game_id", type=int)
    p_pgame.set_defaults(func=_cmd_platform)

    p_pchk = plat_sub.add_parser("check-game", help="Check contest join status via /api/game/{gameId}/check")
    p_pchk.add_argument("game_id", type=int)
    p_pchk.set_defaults(func=_cmd_platform)

    p_pdet = plat_sub.add_parser("details", help="Inspect game challenges and canSubmitZeroDay gate")
    p_pdet.add_argument("game_id", type=int)
    p_pdet.set_defaults(func=_cmd_platform)

    p_pch = plat_sub.add_parser("challenge", help="Inspect safe compact challenge tracks, cooldown, lock & ban state")
    p_pch.add_argument("game_id", type=int)
    p_pch.add_argument("challenge_id", type=int)
    p_pch.set_defaults(func=_cmd_platform)

    p_pst = plat_sub.add_parser("status", help="Poll submission status via /status/{submissionId}")
    p_pst.add_argument("game_id", type=int)
    p_pst.add_argument("challenge_id", type=int)
    p_pst.add_argument("submission_id", type=int)
    p_pst.set_defaults(func=_cmd_platform)

    p_pzd = plat_sub.add_parser("zeroday-mine", help="List current user's 0day tickets")
    p_pzd.add_argument("--game-id", type=int, default=None)
    p_pzd.set_defaults(func=_cmd_platform)

    p_bis = sub.add_parser("bisect", help="Run standalone O(log k) SemBisect-Blame git archaeology")
    p_bis.add_argument("--repo", required=True, help="Repository name")
    p_bis.add_argument("--repo-path", default=None, help="Optional explicit local git repo path")
    p_bis.add_argument("--file-path", required=True, help="Relative source file path")
    p_bis.add_argument("--line", type=int, required=True, help="Trigger line number on baseline")
    p_bis.add_argument("--predicate", required=True, help="Boolean root-cause predicate to test across commits")
    p_bis.add_argument("--ref", default=None, help="Baseline git tag/commit (defaults to config.release_tag)")
    p_bis.add_argument("--tier", type=int, default=2, help="Model tier for semantic predicate oracle")
    p_bis.set_defaults(func=_cmd_bisect)

    p_port = sub.add_parser("portfolio", help="Compute cross-repo trust chains and Top-3 per-repo selection")
    p_port.add_argument("--max-per-repo", type=int, default=3, help="Quota cap per repository")
    p_port.add_argument("--max-hops", type=int, default=3, help="Max hops for capability chain search")
    p_port.set_defaults(func=_cmd_portfolio)

    p_san = sub.add_parser("sanitize", help="Export PII-sanitized report.md + ai_audit.log bundles")
    p_san.add_argument("--repo", default=None, help="Optional repository filter")
    p_san.add_argument("-o", "--output", default="./exports", help="Output directory for anonymized ZIPs")
    p_san.set_defaults(func=_cmd_sanitize)

    p_adv = sub.add_parser("advisory-check", help="Zero-LLM 0day deduplication check against local openharmony/security mirror")
    p_adv.add_argument("--repo", required=True, help="Target OpenHarmony repository name")
    p_adv.add_argument("--file-path", default=None, help="Optional candidate relative file path")
    p_adv.add_argument("--symbol", default=None, help="Optional candidate symbol/function name")
    p_adv.add_argument("--cwe", default=None, help="Optional candidate CWE ID (e.g. CWE-362)")
    p_adv.add_argument("--title", default="", help="Optional candidate title/summary keywords")
    p_adv.add_argument("--advisory-dir", default=None, help="Path to local openharmony/security clone")
    p_adv.add_argument("--limit", type=int, default=5, help="Max advisory matches to display")
    p_adv.set_defaults(func=_cmd_advisory_check)

    p_stats = sub.add_parser("stats", help="Print Active SLAM coverage, cost telemetry, and Nday ablation report")
    p_stats.add_argument("--benchmark", default=None, help="Optional ground-truth Nday JSON file for scoring")
    p_stats.add_argument("-o", "--output", default=None, help="Optional Markdown output path")
    p_stats.add_argument("--html", default=None, help="Optional single-file HTML dashboard output path")
    p_stats.set_defaults(func=_cmd_stats)

    p_ui = sub.add_parser("ui", help="Launch the ArkHound Cybernetic Observatory web frontend & API server")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    if not args.verbose:
        for noisy in ("httpx", "httpcore", "urllib3"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
