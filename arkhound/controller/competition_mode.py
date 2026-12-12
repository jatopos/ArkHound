"""Timed Onsite / Nday Multi-Track Competition Orchestrator.

Coordinates:
1. OH-TrustSLAM static mapping on the challenge repo.
2. Cybernetic VOI-Router audit + Independent Cold-Start Falsifier + SemBisect-Blame (L2) + CWE (L3).
3. Strict trackId-bound sequential submission (L1 -> L2 -> L3) through `CompetitionPlatformClient`.
   Defaults to safe `dry_run=True` unless explicitly enabled.
"""

from __future__ import annotations

import logging
from typing import Any

from arkhound.adapters.platform_client import CompetitionPlatformClient, SubmissionGuardError
from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.scheduler import CyberneticScheduler
from arkhound.controller.state_db import StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.infra.trust_slam import TrustSlamCartographer

logger = logging.getLogger(__name__)


class CompetitionOrchestrator:
    """Zero-manual-intervention multi-track solver for timed Nday / onsite evaluations."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.cartographer = TrustSlamCartographer(cfg, db)
        self.scheduler = CyberneticScheduler(cfg, db, router)
        self.platform = CompetitionPlatformClient(cfg, db)

    async def aclose(self) -> None:
        await self.platform.aclose()

    async def solve_challenge(
        self,
        *,
        challenge_id: str,
        target: RepoTarget,
        max_nodes: int = 30,
        min_priority: float = 20.0,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Run end-to-end Map -> Audit/Falsify/Bisect -> Multi-Track L1/L2/L3 submission."""
        mapped_nodes = self.cartographer.map_repository(target)
        audit_summary = await self.scheduler.run_audit_loop(
            repo_filter=target.name,
            max_nodes=max_nodes,
            min_priority=min_priority,
            run_bisect=True,
            check_upstream=False,
            generate_remediation=False,
        )

        survived = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
        submissions: list[dict[str, Any]] = []

        for finding in survived:
            fid = finding["finding_id"]
            track_report: dict[str, Any] = {
                "finding_id": fid,
                "l1": f"{finding['file_path']}:{finding['trigger_line']}",
                "l2": finding.get("intro_commit"),
                "l3": finding.get("cwe_id"),
                "results": [],
            }
            try:
                r1 = await self.platform.submit_level(
                    challenge_id=challenge_id,
                    finding_id=fid,
                    level=1,
                    answer=f"{finding['file_path']}:{finding['trigger_line']}",
                    dry_run=dry_run,
                )
                track_report["results"].append({"level": 1, "response": r1})

                # In live mode, proceed to L2/L3 only after L1 yields a valid trackId
                if not dry_run and finding.get("intro_commit"):
                    r2 = await self.platform.submit_level(
                        challenge_id=challenge_id,
                        finding_id=fid,
                        level=2,
                        answer=str(finding["intro_commit"]),
                        dry_run=False,
                    )
                    track_report["results"].append({"level": 2, "response": r2})

                    if finding.get("cwe_id"):
                        r3 = await self.platform.submit_level(
                            challenge_id=challenge_id,
                            finding_id=fid,
                            level=3,
                            answer=str(finding["cwe_id"]),
                            dry_run=False,
                        )
                        track_report["results"].append({"level": 3, "response": r3})
                elif dry_run:
                    if finding.get("intro_commit"):
                        track_report["results"].append(
                            {
                                "level": 2,
                                "response": {
                                    "dry_run": True,
                                    "validated_commit": self.platform.validate_level2(str(finding["intro_commit"])),
                                },
                            }
                        )
                    if finding.get("cwe_id"):
                        track_report["results"].append(
                            {
                                "level": 3,
                                "response": {
                                    "dry_run": True,
                                    "validated_cwe": self.platform.validate_level3(str(finding["cwe_id"])),
                                },
                            }
                        )
            except SubmissionGuardError as exc:
                logger.warning("Submission guard halted track %s: %s", fid, exc)
                track_report["blocked_reason"] = str(exc)

            submissions.append(track_report)

        return {
            "challenge_id": challenge_id,
            "repo": target.name,
            "mapped_nodes": len(mapped_nodes),
            "audit_summary": audit_summary,
            "dry_run": dry_run,
            "submissions": submissions,
        }
