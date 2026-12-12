"""Competition platform API client with trackId state machine and anti-Trap / 10-attempt guardrails.

Enforces OpenHarmony CTF platform rules deterministically outside the LLM:
- Level 1 format: strict `relative/path.cpp:positive_int` (no trackId).
- Level 2 format: strict 40-char lowercase/uppercase hex git commit SHA (requires L1 trackId).
- Level 3 format: strict `CWE-<integer>` (requires same trackId).
- Hard attempt cap (`safe_attempt_cap` <= 10) and cooldown/ban checks before every request.
- Mandatory independent falsifier survival gate to prevent blind guessing or Trap bans.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.state_db import StateDB

L1_RE = re.compile(r"^[^:\s]+:\d+$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CWE_RE = re.compile(r"^CWE-[1-9]\d*$")


class SubmissionGuardError(RuntimeError):
    """Raised when a submission fails format validation, attempt cap, or falsifier gates."""


class CompetitionPlatformClient:
    """Deterministic submission gateway protecting teams from Trap bans and attempt exhaustion."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ModuleNotFoundError as exc:
                raise SubmissionGuardError("Live platform submission requires httpx (`pip install httpx`).") from exc
            self._client = httpx.AsyncClient(
                base_url=self.cfg.platform.base_url.rstrip("/"),
                timeout=30.0,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _headers(self) -> dict[str, str]:
        token = self.cfg.platform.resolve_token()
        if not token:
            raise SubmissionGuardError(
                f"Platform token missing. Export environment variable {self.cfg.platform.token_env}."
            )
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    @staticmethod
    def validate_level1(answer: str, repo_root: Path | None = None) -> tuple[str, int]:
        cleaned = answer.strip().replace("\\", "/").lstrip("/")
        if not L1_RE.match(cleaned):
            raise SubmissionGuardError(f"Invalid Level 1 format (expected rel/path:line): {answer!r}")
        rel_path, line_str = cleaned.rsplit(":", 1)
        line_no = int(line_str)
        if line_no <= 0:
            raise SubmissionGuardError(f"Level 1 line number must be positive: {line_no}")
        if repo_root is not None:
            target = repo_root / rel_path
            if not target.is_file():
                raise SubmissionGuardError(f"Level 1 file missing on baseline: {rel_path}")
            total_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
            if line_no > total_lines:
                raise SubmissionGuardError(f"Level 1 line {line_no} exceeds baseline file length ({total_lines})")
        return rel_path, line_no

    @staticmethod
    def validate_level2(commit_sha: str) -> str:
        cleaned = commit_sha.strip()
        if not SHA40_RE.match(cleaned):
            raise SubmissionGuardError(f"Invalid Level 2 commit hash (expected 40-char SHA): {commit_sha!r}")
        return cleaned.lower()

    @staticmethod
    def validate_level3(cwe_id: str) -> str:
        cleaned = cwe_id.strip().upper()
        if not CWE_RE.match(cleaned):
            raise SubmissionGuardError(f"Invalid Level 3 CWE format (expected CWE-<int>): {cwe_id!r}")
        return cleaned

    def _check_finding_guards(self, finding_id: str) -> dict[str, Any]:
        matches = [f for f in self.db.list_findings() if f["finding_id"] == finding_id]
        if not matches:
            raise SubmissionGuardError(f"Finding not found in StateDB: {finding_id}")
        finding = matches[0]
        if finding["falsify_verdict"] != "SURVIVED":
            raise SubmissionGuardError(
                f"Blocked submission for {finding_id}: falsify_verdict={finding['falsify_verdict']} (must be SURVIVED)."
            )
        hard_cap = min(self.cfg.platform.safe_attempt_cap, self.cfg.platform.max_attempts_per_vuln)
        if int(finding["submit_attempts"]) >= hard_cap:
            raise SubmissionGuardError(
                f"Blocked submission for {finding_id}: reached safe attempt cap ({finding['submit_attempts']}/{hard_cap})."
            )
        return finding

    async def get_challenge_status(self, challenge_id: str) -> dict[str, Any]:
        resp = await self._get_client().get(
            f"/api/contests/{self.cfg.platform.contest_id}/challenges/{challenge_id}",
            headers=self._headers(),
        )
        resp.raise_for_status()
        return dict(resp.json())

    async def submit_level(
        self,
        *,
        challenge_id: str,
        finding_id: str,
        level: int,
        answer: str,
        dry_run: bool | None = None,
    ) -> dict[str, Any]:
        """Submit Level 1/2/3 with full format, falsifier, attempt-cap, and trackId enforcement."""
        finding = self._check_finding_guards(finding_id)
        repo_root = self.cfg.resolve_repo_path(finding["repo"])

        payload: dict[str, Any] = {"level": level}
        if level == 1:
            rel_path, line_no = self.validate_level1(answer, repo_root if repo_root.exists() else None)
            payload["answer"] = f"{rel_path}:{line_no}"
            # Rule: Level 1 MUST NOT carry an old trackId
        elif level == 2:
            if not finding.get("platform_track"):
                raise SubmissionGuardError(f"Level 2 requires an active trackId from Level 1 ({finding_id}).")
            payload["answer"] = self.validate_level2(answer)
            payload["trackId"] = finding["platform_track"]
        elif level == 3:
            if not finding.get("platform_track"):
                raise SubmissionGuardError(f"Level 3 requires an active trackId from Level 1 ({finding_id}).")
            payload["answer"] = self.validate_level3(answer)
            payload["trackId"] = finding["platform_track"]
        else:
            raise SubmissionGuardError(f"Unsupported level: {level} (expected 1, 2, or 3)")

        effective_dry_run = (not self.cfg.platform.auto_submit) if dry_run is None else dry_run
        if effective_dry_run:
            return {
                "dry_run": True,
                "challenge_id": challenge_id,
                "finding_id": finding_id,
                "payload": payload,
            }

        status = await self.get_challenge_status(challenge_id)
        if status.get("cooldownRemaining", 0) > 0 or status.get("locked") or status.get("banned"):
            raise SubmissionGuardError(f"Challenge {challenge_id} is in cooldown/locked/banned state: {status}")

        resp = await self._get_client().post(
            f"/api/contests/{self.cfg.platform.contest_id}/challenges/{challenge_id}/submit",
            headers=self._headers(),
            json=payload,
        )
        resp.raise_for_status()
        result = dict(resp.json())
        returned_track = result.get("trackId") if level == 1 else finding.get("platform_track")
        self.db.increment_submit_attempts(finding_id, track_id=returned_track)
        return result
