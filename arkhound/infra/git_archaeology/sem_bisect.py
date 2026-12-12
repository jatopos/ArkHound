"""SemBisect-Blame: O(log k) Semantic Binary Search over Git history.

Solves two high-leverage competition problems with one clean mechanism:
1. Backward mode (Onsite L2, 4/10 pts): Traces the exact vulnerability-introducing commit
   across renames, refactors, and formatting noise using `git log --follow -L` +
   `git blame -w -M -C -C` + O(log k) LLM semantic predicate checks.
2. Forward mode (0day Dedup): Checks commits between `release_tag` and `upstream_ref`
   to catch already-patched Ndays before wasting non-withdrawable submission quota.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

PredicateEvaluator = Callable[[str, str, str], Awaitable[tuple[bool, str]]]
# Signature: async def eval_predicate(code_snapshot: str, commit_diff: str, predicate: str) -> (has_flaw, rationale)

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


@dataclass(slots=True)
class CommitRecord:
    sha: str
    subject: str
    author_date: str
    file_path: str


@dataclass(slots=True)
class BisectResult:
    introducing_commit: str | None
    blame_anchor_commit: str | None
    history_length: int
    steps_evaluated: int
    confidence: float
    rationale: str
    evaluated_trace: list[dict[str, object]] = field(default_factory=list)


@dataclass(slots=True)
class UpstreamCheckResult:
    status: str  # CLEAN_0DAY | PATCHED_UPSTREAM | MODIFIED_REVIEW_NEEDED | UNVERIFIED
    post_release_commits: list[CommitRecord] = field(default_factory=list)
    rationale: str = ""


class SemBisectEngine:
    """Deterministic Git history slicer paired with O(log k) semantic bisect."""

    def __init__(self, repo_path: str | Path) -> None:
        self.repo_path = Path(repo_path)

    def _run_git(self, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(self.repo_path), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=check,
        )

    def is_valid_commit(self, sha: str) -> bool:
        if not SHA40_RE.match(sha.strip()):
            return False
        proc = self._run_git(["cat-file", "-t", sha.strip()], check=False)
        return proc.returncode == 0 and proc.stdout.strip() == "commit"

    def get_blame_anchor(self, ref: str, file_path: str, line_no: int) -> str | None:
        """Fast whitespace/move/copy-resilient `git blame -w -M -C -C` anchor."""
        proc = self._run_git(
            ["blame", "-w", "-M", "-C", "-C", "--porcelain", "-L", f"{line_no},{line_no}", ref, "--", file_path],
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        first_token = proc.stdout.splitlines()[0].split()[0]
        return first_token if SHA40_RE.match(first_token) else None

    def extract_semantic_history(
        self,
        ref: str,
        file_path: str,
        start_line: int,
        end_line: int,
        *,
        max_commits: int = 40,
    ) -> list[CommitRecord]:
        """Return oldest-to-newest non-trivial commits touching `[start_line, end_line]`."""
        # Prefer `git log -L` for line-range tracking; fallback to `--follow` on file if -L fails.
        proc = self._run_git(
            [
                "log",
                "--no-merges",
                f"--max-count={max_commits}",
                "--format=%H%x1f%s%x1f%ai",
                "-L",
                f"{start_line},{end_line}:{file_path}",
                ref,
            ],
            check=False,
        )
        records: list[CommitRecord] = []
        seen: set[str] = set()
        if proc.returncode == 0 and proc.stdout.strip():
            for line in proc.stdout.splitlines():
                if "\x1f" not in line:
                    continue
                parts = line.split("\x1f", 2)
                if len(parts) != 3 or not SHA40_RE.match(parts[0]):
                    continue
                sha, subject, date_str = parts
                if sha in seen:
                    continue
                seen.add(sha)
                if self._is_formatting_only_commit(sha, file_path):
                    continue
                records.append(CommitRecord(sha=sha, subject=subject, author_date=date_str, file_path=file_path))

        if not records:
            fallback = self._run_git(
                [
                    "log",
                    "--follow",
                    "--no-merges",
                    f"--max-count={max_commits}",
                    "--format=%H%x1f%s%x1f%ai",
                    ref,
                    "--",
                    file_path,
                ],
                check=False,
            )
            for line in fallback.stdout.splitlines():
                if "\x1f" not in line:
                    continue
                sha, subject, date_str = line.split("\x1f", 2)
                if sha in seen or not SHA40_RE.match(sha):
                    continue
                seen.add(sha)
                records.append(CommitRecord(sha=sha, subject=subject, author_date=date_str, file_path=file_path))

        # Reverse so index 0 is oldest and index k-1 is newest (at `ref`)
        records.reverse()
        return records

    def _is_formatting_only_commit(self, sha: str, file_path: str) -> bool:
        """Filter commits whose diff disappears under `-w` (whitespace/reformat only)."""
        proc = self._run_git(["diff-tree", "-p", "-w", "--ignore-blank-lines", sha, "--", file_path], check=False)
        if proc.returncode != 0:
            return False
        changed_code_lines = [
            ln
            for ln in proc.stdout.splitlines()
            if (ln.startswith("+") or ln.startswith("-"))
            and not ln.startswith("+++")
            and not ln.startswith("---")
            and ln[1:].strip()
            and not ln[1:].strip().startswith("//")
            and not ln[1:].strip().startswith("/*")
            and not ln[1:].strip().startswith("*")
        ]
        return len(changed_code_lines) == 0

    def get_snapshot_and_diff(
        self,
        sha: str,
        file_path: str,
        center_line: int,
        *,
        radius: int = 55,
    ) -> tuple[str, str]:
        """Read bounded source snapshot at `sha` plus the commit's patch for `file_path`."""
        show_file = self._run_git(["show", f"{sha}:{file_path}"], check=False)
        snapshot = ""
        if show_file.returncode == 0:
            lines = show_file.stdout.splitlines()
            lo = max(1, center_line - radius)
            hi = min(len(lines), center_line + radius)
            snapshot = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(lo, hi + 1))

        show_diff = self._run_git(["show", "--format=%H %s", "-U5", sha, "--", file_path], check=False)
        diff_text = show_diff.stdout[:8000] if show_diff.returncode == 0 else ""
        return snapshot, diff_text

    async def semantic_bisect(
        self,
        *,
        ref: str,
        file_path: str,
        trigger_line: int,
        predicate: str,
        evaluator: PredicateEvaluator,
        func_start: int | None = None,
        func_end: int | None = None,
    ) -> BisectResult:
        """Execute O(log k) binary search to locate the exact vulnerability-introducing commit."""
        anchor = self.get_blame_anchor(ref, file_path, trigger_line)
        start_ln = func_start or max(1, trigger_line - 25)
        end_ln = func_end or (trigger_line + 25)
        history = self.extract_semantic_history(ref, file_path, start_ln, end_ln)

        if not history:
            return BisectResult(
                introducing_commit=anchor,
                blame_anchor_commit=anchor,
                history_length=0,
                steps_evaluated=0,
                confidence=0.4 if anchor else 0.0,
                rationale="Empty git -L history; fell back to git blame -w -M -C -C anchor.",
            )

        if len(history) == 1:
            return BisectResult(
                introducing_commit=history[0].sha,
                blame_anchor_commit=anchor,
                history_length=1,
                steps_evaluated=0,
                confidence=0.85,
                rationale=f"Single semantic commit in range history: {history[0].subject}",
            )

        lo, hi = 0, len(history) - 1
        steps = 0
        trace: list[dict[str, object]] = []

        while lo < hi:
            mid = (lo + hi) // 2
            commit = history[mid]
            snapshot, diff_text = self.get_snapshot_and_diff(commit.sha, commit.file_path, trigger_line)
            has_flaw, rationale = await evaluator(snapshot, diff_text, predicate)
            steps += 1
            trace.append(
                {
                    "index": mid,
                    "sha": commit.sha,
                    "subject": commit.subject,
                    "has_flaw": has_flaw,
                    "rationale": rationale,
                }
            )
            if has_flaw:
                hi = mid
            else:
                lo = mid + 1

        chosen = history[lo]
        # Verify final boundary commit directly
        snap, diff_text = self.get_snapshot_and_diff(chosen.sha, chosen.file_path, trigger_line)
        confirmed, final_rationale = await evaluator(snap, diff_text, predicate)
        steps += 1
        trace.append(
            {
                "index": lo,
                "sha": chosen.sha,
                "subject": chosen.subject,
                "has_flaw": confirmed,
                "rationale": final_rationale,
                "boundary_check": True,
            }
        )

        confidence = 0.9 if confirmed else 0.55
        if anchor and anchor == chosen.sha:
            confidence = min(0.96, confidence + 0.05)

        return BisectResult(
            introducing_commit=chosen.sha,
            blame_anchor_commit=anchor,
            history_length=len(history),
            steps_evaluated=steps,
            confidence=confidence,
            rationale=f"Converged via O(log k) bisect at index {lo}/{len(history) - 1}: {final_rationale}",
            evaluated_trace=trace,
        )

    async def check_upstream_patched(
        self,
        *,
        release_tag: str,
        upstream_ref: str,
        file_path: str,
        trigger_line: int,
        predicate: str,
        evaluator: PredicateEvaluator | None = None,
    ) -> UpstreamCheckResult:
        """Forward-mode check: detect if upstream commits after `release_tag` already fixed the flaw."""
        proc = self._run_git(
            [
                "log",
                "--no-merges",
                "--format=%H%x1f%s%x1f%ai",
                f"{release_tag}..{upstream_ref}",
                "--",
                file_path,
            ],
            check=False,
        )
        if proc.returncode != 0:
            return UpstreamCheckResult(
                status="UNVERIFIED",
                rationale=f"Could not compare {release_tag}..{upstream_ref} (ref missing locally).",
            )

        post_commits: list[CommitRecord] = []
        for line in proc.stdout.splitlines():
            if "\x1f" not in line:
                continue
            sha, subject, date_str = line.split("\x1f", 2)
            if SHA40_RE.match(sha):
                post_commits.append(CommitRecord(sha=sha, subject=subject, author_date=date_str, file_path=file_path))

        if not post_commits:
            return UpstreamCheckResult(
                status="CLEAN_0DAY",
                post_release_commits=[],
                rationale="No upstream commits modified this file after the release baseline.",
            )

        if evaluator is None:
            return UpstreamCheckResult(
                status="MODIFIED_REVIEW_NEEDED",
                post_release_commits=post_commits,
                rationale=f"{len(post_commits)} post-release upstream commit(s) modified this file; manual or LLM check required.",
            )

        latest = post_commits[0]
        snap, diff_text = self.get_snapshot_and_diff(latest.sha, file_path, trigger_line)
        still_has_flaw, rationale = await evaluator(snap, diff_text, predicate)
        if not still_has_flaw:
            return UpstreamCheckResult(
                status="PATCHED_UPSTREAM",
                post_release_commits=post_commits,
                rationale=f"Upstream appears to have remediated the flaw by {latest.sha[:12]}: {rationale}",
            )
        return UpstreamCheckResult(
            status="CLEAN_0DAY",
            post_release_commits=post_commits,
            rationale=f"File changed post-release, but flaw predicate still holds at {latest.sha[:12]}: {rationale}",
        )
