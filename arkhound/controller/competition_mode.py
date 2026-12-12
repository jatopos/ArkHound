"""Timed Onsite / Nday Multi-Track Competition Orchestrator (aligned with OpenHarmony CTF API).

Coordinates:
1. Live challenge preflight state check (cooldown / lock / ban guard).
2. OH-TrustSLAM static mapping on the challenge repo.
3. Cybernetic VOI-Router audit + Cold-Start Falsifier + SemBisect-Blame (L2) + CWE (L3).
4. Strict trackId-bound sequential submission (L1 -> L2 -> L3) via `CompetitionPlatformClient`:
   - Auto-prefixes L1 relative path with `target.rel_path` (e.g. `base/sensors/medical_sensor/...`)
   - Advances to L2/L3 ONLY when L1 is Accepted / FlagSubmitted with a valid `trackId`
   - Halts track immediately on `banDetected` or `WrongAnswer`
   - Defaults safely to `dry_run=True` unless explicitly invoked with `--live`.
"""

from __future__ import annotations

import logging
from typing import Any

from arkhound.adapters.platform_client import CompetitionPlatformClient, SubmissionGuardError
from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.scheduler import CyberneticScheduler
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.infra.trust_slam import TrustSlamCartographer

logger = logging.getLogger(__name__)


def _format_l1_path(target: RepoTarget, rel_file: str, line_no: int) -> str:
    cleaned_file = rel_file.replace("\\", "/").lstrip("/")
    prefix = target.l1_path_prefix.replace("\\", "/").strip("/")
    if prefix and not cleaned_file.startswith(prefix + "/") and cleaned_file != prefix:
        full_rel = f"{prefix}/{cleaned_file}"
    else:
        full_rel = cleaned_file
    return f"{full_rel}:{line_no}"


def _extract_status_label(resp: dict[str, Any]) -> str:
    polled = resp.get("polledStatus")
    if isinstance(polled, str):
        return polled
    if isinstance(polled, dict):
        for k in ("status", "message"):
            if polled.get(k):
                return str(polled[k])
    return str(resp.get("message") or "")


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
        game_id: int,
        challenge_id: int,
        target: RepoTarget,
        max_nodes: int = 30,
        min_priority: float = 20.0,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Run end-to-end Preflight -> Map -> Audit/Falsify/Bisect -> Multi-Track L1/L2/L3 submission."""
        challenge_state: dict[str, Any] | None = None
        if not dry_run:
            challenge_state = await self.platform.get_challenge_status(game_id, challenge_id)
            ok, reason = self.platform.check_challenge_state_guards(challenge_state, level=1)
            if not ok:
                raise SubmissionGuardError(f"Aborted before audit: {reason}")

        mapped_nodes = self.cartographer.map_repository(target)
        # Fast onsite mode with LAZY L2 bisect: skip expensive git bisect until a finding's L1 hits a real Track!
        audit_summary = await self.scheduler.run_audit_loop(
            repo_filter=target.name,
            max_nodes=max_nodes,
            min_priority=min_priority,
            mode="onsite",
            run_bisect=False,
            check_upstream=False,
            generate_remediation=False,
        )

        survived = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
        # Nday/onsite tracks all score equal 10 pts regardless of severity -> rank by confidence primary, severity secondary!
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        survived.sort(
            key=lambda f: (
                float(f.get("confidence", 0.0)),
                sev_rank.get(str(f.get("severity_est", "")).upper(), 0),
            ),
            reverse=True,
        )
        deduped_survived: list[dict[str, Any]] = []
        seen_l1_locs: set[tuple[str, int]] = set()
        for f in survived:
            loc = (str(f["file_path"]), int(f["trigger_line"]))
            if loc in seen_l1_locs:
                continue
            seen_l1_locs.add(loc)
            deduped_survived.append(f)
        survived = deduped_survived
        submissions: list[dict[str, Any]] = []

        for finding in survived:
            fid = finding["finding_id"]
            l1_answer = _format_l1_path(target, str(finding["file_path"]), int(finding["trigger_line"]))
            track_report: dict[str, Any] = {
                "finding_id": fid,
                "l1": l1_answer,
                "l2": finding.get("intro_commit"),
                "l3": finding.get("cwe_id"),
                "results": [],
            }
            try:
                r1 = await self.platform.submit_level(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    finding_id=fid,
                    level=1,
                    answer=l1_answer,
                    dry_run=dry_run,
                )
                track_report["results"].append({"level": 1, "response": r1})

                if not dry_run:
                    if r1.get("banDetected"):
                        track_report["blocked_reason"] = "Ban indicator detected on Level 1; halting track."
                        submissions.append(track_report)
                        continue
                    st1 = _extract_status_label(r1)
                    active_track = r1.get("trackId") or r1.get("activeTrackId")
                    if st1 not in {"Accepted", "FlagSubmitted"} or not active_track:
                        track_report["halted_after_l1"] = f"L1 status={st1!r}, trackId={active_track!r}"
                        submissions.append(track_report)
                        continue

                    # On-demand lazy L2 SemBisect-Blame ONLY after L1 hit a valid Track!
                    intro_commit = finding.get("intro_commit")
                    if not intro_commit:
                        f_obj = FindingRecord(
                            finding_id=fid,
                            node_id=str(finding["node_id"]),
                            repo=str(finding["repo"]),
                            file_path=str(finding["file_path"]),
                            trigger_line=int(finding["trigger_line"]),
                            title=str(finding["title"]),
                            root_cause=str(finding["root_cause"]),
                            root_predicate=str(finding.get("root_predicate") or finding["root_cause"]),
                            cwe_id=finding.get("cwe_id"),
                            falsify_verdict=str(finding.get("falsify_verdict", "SURVIVED")),
                            severity_est=str(finding.get("severity_est", "MEDIUM")),
                            confidence=float(finding.get("confidence", 0.5)),
                        )
                        intro_commit = await self.scheduler.bisect_finding(f_obj)
                        track_report["l2"] = intro_commit

                    if intro_commit:
                        r2 = await self.platform.submit_level(
                            game_id=game_id,
                            challenge_id=challenge_id,
                            finding_id=fid,
                            level=2,
                            answer=str(intro_commit),
                            track_id_override=str(active_track),
                            dry_run=False,
                        )
                        track_report["results"].append({"level": 2, "response": r2})
                        if r2.get("banDetected"):
                            track_report["blocked_reason"] = "Ban indicator detected on Level 2; halting track."
                            submissions.append(track_report)
                            continue
                        st2 = _extract_status_label(r2)
                        if st2 in {"Accepted", "FlagSubmitted"} and finding.get("cwe_id"):
                            r3 = await self.platform.submit_level(
                                game_id=game_id,
                                challenge_id=challenge_id,
                                finding_id=fid,
                                level=3,
                                answer=str(finding["cwe_id"]),
                                track_id_override=str(active_track),
                                dry_run=False,
                            )
                            track_report["results"].append({"level": 3, "response": r3})
                else:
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
            "game_id": game_id,
            "challenge_id": challenge_id,
            "repo": target.name,
            "mapped_nodes": len(mapped_nodes),
            "challenge_preflight": challenge_state,
            "audit_summary": audit_summary,
            "dry_run": dry_run,
            "submissions": submissions,
        }
