"""SemBisect-Blame: O(log k) Semantic Binary Search over Git history.

Upgraded engineering guarantees:
1. True historical path tracking across `git mv` / renames (`--follow --name-status`).
2. Symbol-anchored function snapshots (resilient to large line-number drifts over years).
3. Formatting/comment-only commit filtering (`diff-tree -w --ignore-blank-lines`).
4. Phase-2 external exposure hint when `history[0]` already contains the pattern.
5. Forward-mode check (`release_tag..upstream_ref`) to catch already-patched Ndays.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import subprocess
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .advisory_mirror import AdvisoryMirror

logger = logging.getLogger(__name__)

PredicateEvaluator = Callable[[str, str, str], Awaitable[tuple[bool, str]]]

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CPP_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "else", "for", "while", "switch", "catch", "do", "return", "sizeof", "decltype", "namespace", "try"}
)
GENERIC_METHOD_NAMES: frozenset[str] = frozenset(
    {
        "ReadFromParcel",
        "Marshalling",
        "Unmarshalling",
        "OnRemoteRequest",
        "Init",
        "Start",
        "Stop",
        "Release",
        "Reset",
        "Open",
        "Close",
        "Read",
        "Write",
        "Callback",
        "OnCallback",
        "GetInstance",
    }
)
FUNC_HEADER_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|virtual\s+)?(?:[\w:<>&*\s]+?)\s+((?:[A-Za-z_]\w*::)?[A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:\{|$)",
)


@dataclass(slots=True)
class CommitRecord:
    sha: str
    subject: str
    author_date: str
    file_path: str  # Exact path as it existed in this commit (tracks renames)


@dataclass(slots=True)
class BisectResult:
    introducing_commit: str | None
    blame_anchor_commit: str | None
    exposure_commit_hint: str | None
    history_length: int
    steps_evaluated: int
    confidence: float
    rationale: str
    evaluated_trace: list[dict[str, object]] = field(default_factory=list)


@dataclass(slots=True)
class UpstreamCheckResult:
    status: str  # CLEAN_0DAY | PATCHED_UPSTREAM | KNOWN_ADVISORY | MODIFIED_REVIEW_NEEDED | UNVERIFIED
    post_release_commits: list[CommitRecord] = field(default_factory=list)
    matched_advisories: list[dict[str, object]] = field(default_factory=list)
    rationale: str = ""


class SemBisectEngine:
    """Deterministic Git history slicer paired with O(log k) semantic bisect."""

    def __init__(self, repo_path: str | Path) -> None:
        self.repo_path = Path(repo_path)
        self._is_partial_clone_cached: bool | None = None

    def _run_git(
        self,
        args: list[str],
        *,
        check: bool = True,
        timeout_s: float = 15.0,
    ) -> subprocess.CompletedProcess[str]:
        cmd = ["git", "-C", str(self.repo_path), *args]
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=124,
                stdout="",
                stderr=f"git timed out after {timeout_s}s",
            )
        if check and proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, cmd, output=stdout, stderr=stderr)
        return subprocess.CompletedProcess(args=cmd, returncode=proc.returncode, stdout=stdout, stderr=stderr)

    def is_valid_commit(self, sha: str) -> bool:
        if not SHA40_RE.match(sha.strip()):
            return False
        proc = self._run_git(["cat-file", "-t", sha.strip()], check=False, timeout_s=5.0)
        return proc.returncode == 0 and proc.stdout.strip() == "commit"

    def is_shallow_repo(self) -> bool:
        """Detect shallow git clones where L2 blame/bisect history would silently fail."""
        proc = self._run_git(["rev-parse", "--is-shallow-repository"], check=False, timeout_s=5.0)
        return proc.returncode == 0 and proc.stdout.strip().lower() == "true"

    def is_blobless_partial_clone(self) -> bool:
        """Detect `blob:none` promisor partial clones so we avoid 100s+ serial network blob fetches."""
        if self._is_partial_clone_cached is not None:
            return self._is_partial_clone_cached
        proc = self._run_git(["config", "--get", "remote.origin.partialclonefilter"], check=False, timeout_s=3.0)
        self._is_partial_clone_cached = proc.returncode == 0 and "blob:none" in proc.stdout.lower()
        return self._is_partial_clone_cached

    def resolve_valid_ref(self, ref: str) -> str:
        """Verify `ref` resolves to a local commit; fall back to `HEAD` in untagged offline contest repos."""
        cleaned = (ref or "").strip() or "HEAD"
        chk = self._run_git(["rev-parse", "--verify", f"{cleaned}^{{commit}}"], check=False, timeout_s=5.0)
        if chk.returncode == 0:
            return cleaned
        head_chk = self._run_git(["rev-parse", "--verify", "HEAD^{commit}"], check=False, timeout_s=5.0)
        if head_chk.returncode == 0:
            logger.warning("Ref %r not found in %s; falling back to HEAD.", cleaned, self.repo_path)
            return "HEAD"
        return cleaned

    def is_ancestor(self, commit_sha: str, target_ref: str) -> bool:
        """Deterministic `git merge-base --is-ancestor` check."""
        proc = self._run_git(
            ["merge-base", "--is-ancestor", commit_sha.strip(), target_ref.strip()],
            check=False,
            timeout_s=5.0,
        )
        return proc.returncode == 0

    def get_blame_anchor(self, ref: str, file_path: str, line_no: int) -> str | None:
        """Fast whitespace/move-resilient `git blame -w -M` anchor (avoids slow repo-wide `-C -C`)."""
        proc = self._run_git(
            ["blame", "-w", "-M", "--porcelain", "-L", f"{line_no},{line_no}", ref, "--", file_path],
            check=False,
            timeout_s=8.0,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        first_token = proc.stdout.splitlines()[0].split()[0]
        return first_token if SHA40_RE.match(first_token) else None

    def detect_enclosing_symbol(self, ref: str, file_path: str, line_no: int) -> str | None:
        """Find enclosing C/C++ function name (supports both K&R and OpenHarmony Allman `{` on next line)."""
        proc = self._run_git(["show", f"{ref}:{file_path}"], check=False)
        if proc.returncode != 0:
            return None
        lines = proc.stdout.splitlines()
        upper = min(len(lines), max(1, line_no))
        for idx in range(upper - 1, max(-1, upper - 180), -1):
            cur = lines[idx]
            nxt = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
            # Handle multi-line parameter lists where '{' appears on the next line or 2 lines down
            nxt2 = lines[idx + 2].strip() if idx + 2 < len(lines) else ""
            has_open_brace = cur.rstrip().endswith("{") or nxt.startswith("{") or nxt2.startswith("{")
            if not has_open_brace:
                continue
            m = FUNC_HEADER_RE.match(cur)
            if not m:
                # Also handle multi-line signature where `Class::Method(` is on line `idx` and `) {` is below
                m_multi = re.match(
                    r"^\s*(?:static\s+|inline\s+|virtual\s+)?(?:[\w:<>&*\s]+?)\s+([A-Za-z_]\w*::[A-Za-z_]\w*)\s*\(",
                    cur,
                )
                if m_multi:
                    sym = m_multi.group(1)
                    if sym.split("::")[-1] not in CPP_CONTROL_KEYWORDS:
                        return sym
                continue
            sym = m.group(1)
            short = sym.split("::")[-1]
            if short in CPP_CONTROL_KEYWORDS or len(short) < 3:
                continue
            return sym
        return None

    def _extract_rename_aware_file_history(
        self,
        ref: str,
        file_path: str,
        *,
        max_commits: int = 150,
    ) -> dict[str, CommitRecord]:
        """Map commit SHA -> CommitRecord carrying the exact historical path across file renames."""
        proc = self._run_git(
            [
                "log",
                "--follow",
                "-M20%",
                "--no-merges",
                f"--max-count={max_commits}",
                "--name-status",
                "--format=__COMMIT__%x1f%H%x1f%s%x1f%ai",
                ref,
                "--",
                file_path,
            ],
            check=False,
            timeout_s=12.0,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            # Fast tree-only fallback for blobless partial clones when `--follow` times out fetching remote blobs
            proc = self._run_git(
                [
                    "log",
                    "--no-renames",
                    "--no-merges",
                    f"--max-count={max_commits}",
                    "--name-status",
                    "--format=__COMMIT__%x1f%H%x1f%s%x1f%ai",
                    ref,
                    "--",
                    file_path,
                ],
                check=False,
                timeout_s=10.0,
            )
        mapping: dict[str, CommitRecord] = {}
        cur_sha = ""
        cur_subj = ""
        cur_date = ""
        cur_path = file_path

        for raw in proc.stdout.splitlines():
            if raw.startswith("__COMMIT__\x1f"):
                parts = raw.split("\x1f", 3)
                if len(parts) == 4 and SHA40_RE.match(parts[1]):
                    cur_sha, cur_subj, cur_date = parts[1], parts[2], parts[3]
                    mapping[cur_sha] = CommitRecord(
                        sha=cur_sha,
                        subject=cur_subj,
                        author_date=cur_date,
                        file_path=cur_path,
                    )
                continue
            if not cur_sha or not raw.strip():
                continue
            cols = raw.split("\t")
            status = cols[0]
            if status.startswith(("R", "C")) and len(cols) >= 3:
                mapping[cur_sha].file_path = cols[2]
                cur_path = cols[1]
            elif len(cols) >= 2:
                mapping[cur_sha].file_path = cols[1]
                cur_path = cols[1]

        return mapping

    def _extract_cross_file_symbol_history(
        self,
        ref: str,
        symbol: str,
        *,
        file_path: str = "",
        max_commits: int = 20,
    ) -> list[CommitRecord]:
        """Recover cross-file ancestry when a function was moved/extracted (scoped & bounded for large repos)."""
        short_sym = symbol.split("::")[-1]
        if short_sym in CPP_CONTROL_KEYWORDS or len(short_sym) < 3:
            return []
        search_token = symbol if (short_sym in GENERIC_METHOD_NAMES and "::" in symbol) else short_sym
        if search_token in GENERIC_METHOD_NAMES:
            return []
        path_scope: list[str] = []
        if file_path:
            parts = Path(file_path).parts
            if len(parts) >= 2:
                path_scope = ["--", "/".join(parts[:2])]
        proc = self._run_git(
            [
                "log",
                "--no-merges",
                f"--max-count={max_commits}",
                "--name-status",
                "--format=__COMMIT__%x1f%H%x1f%s%x1f%ai",
                "-S",
                search_token,
                ref,
                *path_scope,
            ],
            check=False,
            timeout_s=10.0,
        )
        origin_files: set[str] = set()
        for raw in proc.stdout.splitlines():
            if raw.startswith("__COMMIT__\x1f") or not raw.strip():
                continue
            cols = raw.split("\t")
            for col in cols[1:]:
                if Path(col).suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}:
                    origin_files.add(col)
                    if len(origin_files) >= 6:
                        break
            if len(origin_files) >= 6:
                break

        if not origin_files:
            return []

        hist_proc = self._run_git(
            [
                "log",
                "--no-merges",
                f"--max-count={max_commits}",
                "--name-status",
                "--format=__COMMIT__%x1f%H%x1f%s%x1f%ai",
                ref,
                "--",
                *sorted(origin_files),
            ],
            check=False,
        )
        records: list[CommitRecord] = []
        seen: set[str] = set()
        cur_sha = ""
        cur_subj = ""
        cur_date = ""

        for raw in hist_proc.stdout.splitlines():
            if raw.startswith("__COMMIT__\x1f"):
                parts = raw.split("\x1f", 3)
                if len(parts) == 4 and SHA40_RE.match(parts[1]):
                    cur_sha, cur_subj, cur_date = parts[1], parts[2], parts[3]
                else:
                    cur_sha = ""
                continue
            if not cur_sha or cur_sha in seen or not raw.strip():
                continue
            cols = raw.split("\t")
            status = cols[0]
            cand_path = cols[2] if (status.startswith(("R", "C")) and len(cols) >= 3) else (cols[1] if len(cols) >= 2 else "")
            if not cand_path or cand_path not in origin_files:
                continue
            if self._is_formatting_only_commit(cur_sha, cand_path):
                continue
            seen.add(cur_sha)
            records.append(CommitRecord(sha=cur_sha, subject=cur_subj, author_date=cur_date, file_path=cand_path))

        return records

    def extract_semantic_history(
        self,
        ref: str,
        file_path: str,
        start_line: int,
        end_line: int,
        *,
        symbol_hint: str | None = None,
        max_commits: int = 120,
    ) -> list[CommitRecord]:
        """Return oldest-to-newest non-trivial commits touching `[start_line, end_line]`, preserving renames & moves."""
        ref = self.resolve_valid_ref(ref)
        rename_map = self._extract_rename_aware_file_history(ref, file_path, max_commits=max(max_commits, 150))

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
                hist_path = rename_map[sha].file_path if sha in rename_map else file_path
                if len(records) < 16 and self._is_formatting_only_commit(sha, hist_path):
                    continue
                records.append(CommitRecord(sha=sha, subject=subject, author_date=date_str, file_path=hist_path))

        # If `git log -L` stopped at a file creation or heavy-rewrite rename (`A`/`R` status on earliest_hit),
        # check `rename_map` first, and only fall back to scoped `git log -S` when still stuck at that boundary!
        is_rename_boundary = False
        if len(records) <= 1:
            earliest_hit = records[0].sha if records else None
            if earliest_hit:
                st_proc = self._run_git(
                    ["diff-tree", "--no-commit-id", "--name-status", "-r", "-M20%", earliest_hit],
                    check=False,
                    timeout_s=5.0,
                )
                for ln in st_proc.stdout.splitlines():
                    cols = ln.split("\t")
                    if cols and cols[0].startswith(("R", "A")) and file_path in cols[1:]:
                        is_rename_boundary = True
                        break
            if (is_rename_boundary or not records) and len(rename_map) > len(records):
                # `rename_map` is ordered newest-first from `git log --follow`.
                # Only pull commits OLDER than `earliest_hit` (across a rename/copy boundary); never re-inject newer
                # commits that `git log -L` already excluded for not touching the target line range!
                rename_shas = list(rename_map.keys())
                cut_idx = (rename_shas.index(earliest_hit) + 1) if (earliest_hit and earliest_hit in rename_map) else 0
                for sha_older in rename_shas[cut_idx : cut_idx + 25]:
                    rec = rename_map[sha_older]
                    if rec.sha in seen:
                        continue
                    seen.add(rec.sha)
                    if len(records) < 16 and self._is_formatting_only_commit(rec.sha, rec.file_path):
                        continue
                    records.append(rec)

        # Only pay for cross-file `git log -S` when file-level history is empty OR stopped at an `A`/`R` boundary.
        if symbol_hint and (len(records) == 0 or (len(records) == 1 and is_rename_boundary)):
            topo_proc = self._run_git(["rev-list", "--reverse", "--topo-order", ref], check=False, timeout_s=10.0)
            order_idx = (
                {sha: idx for idx, sha in enumerate(topo_proc.stdout.splitlines())}
                if (topo_proc.returncode == 0 and topo_proc.stdout.strip())
                else {}
            )
            earliest_idx = min((order_idx.get(r.sha, 10**9) for r in records), default=10**9)
            sym_records = self._extract_cross_file_symbol_history(
                ref, symbol_hint, file_path=file_path, max_commits=min(max_commits, 20)
            )
            for rec in sym_records:
                if rec.sha not in seen and order_idx.get(rec.sha, 10**9) < earliest_idx:
                    seen.add(rec.sha)
                    records.append(rec)
            if order_idx:
                records.sort(key=lambda r: order_idx.get(r.sha, 10**9))
            else:
                records.sort(key=lambda r: r.author_date)
            return records

        # Guarantee oldest-to-newest chronological order even when records combined `-L` and `--follow`
        if rename_map:
            oldest_first = {sha: idx for idx, sha in enumerate(reversed(list(rename_map.keys())))}
            if all(r.sha in oldest_first for r in records):
                records.sort(key=lambda r: oldest_first[r.sha])
                return records
        records.reverse()
        return records

    def _is_formatting_only_commit(self, sha: str, file_path: str) -> bool:
        """Filter commits whose diff disappears under `-w` (skipped on blobless partial clones to avoid serial promisor fetches)."""
        if self.is_blobless_partial_clone():
            return False
        proc = self._run_git(
            ["diff-tree", "--root", "-p", "-M", "-w", "--ignore-blank-lines", sha, "--", file_path],
            check=False,
            timeout_s=8.0,
        )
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
        symbol_hint: str | None = None,
        radius: int = 55,
    ) -> tuple[str, str]:
        """Read symbol-anchored source snapshot at `sha:file_path` plus commit patch."""
        show_file = self._run_git(["show", f"{sha}:{file_path}"], check=False)
        snapshot = ""
        if show_file.returncode == 0:
            lines = show_file.stdout.splitlines()
            anchor_line = center_line
            if symbol_hint:
                short_sym = symbol_hint.split("::")[-1]
                for idx, txt in enumerate(lines, start=1):
                    if symbol_hint in txt and "(" in txt:
                        anchor_line = idx
                        break
                    if short_sym in txt and "(" in txt and (
                        FUNC_HEADER_RE.match(txt) or f"::{short_sym}(" in txt or f" {short_sym}(" in txt
                    ):
                        anchor_line = idx
                        break
            lo = max(1, anchor_line - 15 if symbol_hint else anchor_line - radius)
            hi = min(len(lines), anchor_line + radius * 2 if symbol_hint else anchor_line + radius)
            snapshot = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(lo, hi + 1))

        show_diff = self._run_git(["show", "-M", "--format=%H %s", "-U5", sha, "--", file_path], check=False)
        diff_text = ""
        if show_diff.returncode == 0:
            raw_diff = show_diff.stdout
            if len(raw_diff) <= 8000 or not symbol_hint:
                diff_text = raw_diff[:8000]
            else:
                # Information-Bottleneck diff centering: keep commit header + hunk around `symbol_hint`
                short_sym = symbol_hint.split("::")[-1]
                pos = raw_diff.find(short_sym)
                if pos != -1 and pos > 1200:
                    header_end = raw_diff.find("\n@@")
                    header = raw_diff[: header_end if header_end != -1 else 600][:1000]
                    win_lo = max(len(header), pos - 1200)
                    win_hi = min(len(raw_diff), pos + 5800)
                    diff_text = header + "\n... [IB-centered diff around " + short_sym + "] ...\n" + raw_diff[win_lo:win_hi]
                else:
                    diff_text = raw_diff[:8000]
        return snapshot, diff_text

    def trace_exposure_commit(self, ref: str, symbol: str | None, current_file: str) -> str | None:
        """Locate the earliest commit that wired `symbol` into another file (bounded & scoped for large repos)."""
        if not symbol:
            return None
        short_sym = symbol.split("::")[-1]
        if short_sym in CPP_CONTROL_KEYWORDS or short_sym in GENERIC_METHOD_NAMES or len(short_sym) < 4:
            return None
        scope = ["/".join(Path(current_file).parts[:2])] if len(Path(current_file).parts) >= 2 else []
        proc = self._run_git(
            [
                "log",
                "--no-merges",
                "--reverse",
                "--max-count=10",
                "-S",
                short_sym,
                "--format=%H",
                ref,
                "--",
                *scope,
                ":!" + current_file,
            ],
            check=False,
            timeout_s=8.0,
        )
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            sha = line.strip()
            if SHA40_RE.match(sha):
                return sha
        return None

    @staticmethod
    def _extract_symbol_body_norm(source: str, symbol_hint: str | None) -> str | None:
        """Extract whitespace-normalized body of `symbol_hint` for deterministic commit-diff verification."""
        if not source or not symbol_hint:
            return None
        short_sym = symbol_hint.split("::")[-1]
        lines = source.splitlines()
        start_idx: int | None = None
        for idx, txt in enumerate(lines):
            if (symbol_hint in txt or f" {short_sym}(" in txt or f"::{short_sym}(" in txt or txt.lstrip().startswith(f"{short_sym}(")) and "(" in txt:
                nxt = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
                nxt2 = lines[idx + 2].strip() if idx + 2 < len(lines) else ""
                if "{" in txt or nxt.startswith("{") or nxt2.startswith("{"):
                    start_idx = idx
                    break
        if start_idx is None:
            return None
        depth = 0
        opened = False
        body_lines: list[str] = []
        for idx in range(start_idx, min(len(lines), start_idx + 400)):
            ln = lines[idx]
            body_lines.append(ln)
            depth += ln.count("{") - ln.count("}")
            if "{" in ln:
                opened = True
            if opened and depth <= 0:
                break
        if not opened:
            return None
        # Normalize whitespace & strip single-line comments
        cleaned = [re.sub(r"//.*$", "", ln).strip() for ln in body_lines]
        return "\n".join(c for c in cleaned if c)

    def commit_modifies_symbol_body(self, sha: str, file_path: str, symbol_hint: str | None) -> bool:
        """Return False if `sha` left `symbol_hint`'s normalized body byte-for-byte identical to `sha~1`."""
        if not symbol_hint:
            return True
        cur_p = self._run_git(["show", f"{sha}:{file_path}"], check=False, timeout_s=6.0)
        if cur_p.returncode != 0:
            return True
        cur_body = self._extract_symbol_body_norm(cur_p.stdout, symbol_hint)
        if not cur_body:
            return True
        prev_p = self._run_git(["show", f"{sha}~1:{file_path}"], check=False, timeout_s=6.0)
        if prev_p.returncode != 0:
            # Parent didn't have this file (file creation / rename) -> commit introduced it
            return True
        prev_body = self._extract_symbol_body_norm(prev_p.stdout, symbol_hint)
        if not prev_body:
            # Function did not exist in parent -> commit introduced it
            return True
        return cur_body != prev_body

    @staticmethod
    def _diff_touches_symbol(diff_text: str, symbol_hint: str | None) -> bool:
        """Return True if a commit diff actually modifies executable code inside/affecting `symbol_hint`."""
        if not diff_text:
            return False
        changed_code = [
            ln[1:].strip()
            for ln in diff_text.splitlines()
            if (ln.startswith("+") or ln.startswith("-"))
            and not ln.startswith(("+++", "---"))
            and ln[1:].strip()
            and not ln[1:].strip().startswith(("//", "/*", "*"))
        ]
        if not changed_code:
            return False
        if not symbol_hint:
            return True
        short_sym = symbol_hint.split("::")[-1]
        return any(short_sym in c for c in changed_code)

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
        symbol_hint: str | None = None,
        include_exposure_hint: bool = False,
    ) -> BisectResult:
        """Execute O(log k) binary search to locate the exact vulnerability-introducing commit."""
        ref = await asyncio.to_thread(self.resolve_valid_ref, ref)
        anchor = await asyncio.to_thread(self.get_blame_anchor, ref, file_path, trigger_line)
        resolved_sym = symbol_hint or await asyncio.to_thread(self.detect_enclosing_symbol, ref, file_path, trigger_line)
        # Clamp `git log -L` tightly around `trigger_line` so wide multi-function windows do not drag in top-of-file banner commits
        raw_start = func_start if func_start is not None else max(1, trigger_line - 25)
        raw_end = func_end if func_end is not None else (trigger_line + 25)
        start_ln = max(raw_start, max(1, trigger_line - 35))
        end_ln = min(raw_end, trigger_line + 35)
        if end_ln < start_ln:
            start_ln = max(1, trigger_line - 20)
            end_ln = trigger_line + 20
        history = await asyncio.to_thread(
            self.extract_semantic_history, ref, file_path, start_ln, end_ln, symbol_hint=resolved_sym
        )

        if not history:
            return BisectResult(
                introducing_commit=anchor,
                blame_anchor_commit=anchor,
                exposure_commit_hint=None,
                history_length=0,
                steps_evaluated=0,
                confidence=0.4 if anchor else 0.0,
                rationale="Empty git history slice; fell back to git blame -w -M anchor.",
            )

        if len(history) == 1:
            exposure = (
                await asyncio.to_thread(self.trace_exposure_commit, ref, resolved_sym, file_path)
                if include_exposure_hint
                else None
            )
            return BisectResult(
                introducing_commit=history[0].sha,
                blame_anchor_commit=anchor,
                exposure_commit_hint=exposure,
                history_length=1,
                steps_evaluated=0,
                confidence=0.85,
                rationale=f"Single semantic commit in history: {history[0].subject}",
            )

        lo, hi = 0, len(history) - 1
        steps = 0
        trace: list[dict[str, object]] = []

        while lo < hi:
            mid = (lo + hi) // 2
            commit = history[mid]
            snapshot, diff_text = await asyncio.to_thread(
                self.get_snapshot_and_diff,
                commit.sha,
                commit.file_path,
                trigger_line,
                symbol_hint=resolved_sym,
            )
            has_flaw, rationale = await evaluator(snapshot, diff_text, predicate)
            steps += 1
            trace.append(
                {
                    "index": mid,
                    "sha": commit.sha,
                    "file_path": commit.file_path,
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
        snap, diff_text = await asyncio.to_thread(
            self.get_snapshot_and_diff,
            chosen.sha,
            chosen.file_path,
            trigger_line,
            symbol_hint=resolved_sym,
        )
        confirmed, final_rationale = await evaluator(snap, diff_text, predicate)
        steps += 1
        trace.append(
            {
                "index": lo,
                "sha": chosen.sha,
                "file_path": chosen.file_path,
                "subject": chosen.subject,
                "has_flaw": confirmed,
                "rationale": final_rationale,
                "boundary_check": True,
            }
        )

        # If converged commit does not actually modify the target function's body (e.g. a neighbor-function or
        # banner/constant shift commit) and the deterministic `git blame -w -M` anchor lies earlier in `history`,
        # verify and promote the earlier blame anchor!
        if anchor and anchor != chosen.sha and lo > 0:
            anchor_idx = next((idx for idx, rec in enumerate(history[:lo]) if rec.sha == anchor), None)
            if anchor_idx is not None:
                modifies_body = await asyncio.to_thread(
                    self.commit_modifies_symbol_body, chosen.sha, chosen.file_path, resolved_sym
                )
                if not confirmed or not modifies_body or not self._diff_touches_symbol(diff_text, resolved_sym):
                    anc_rec = history[anchor_idx]
                    anc_snap, anc_diff = await asyncio.to_thread(
                        self.get_snapshot_and_diff,
                        anc_rec.sha,
                        anc_rec.file_path,
                        trigger_line,
                        symbol_hint=resolved_sym,
                    )
                    anc_flaw, anc_rat = await evaluator(anc_snap, anc_diff, predicate)
                    steps += 1
                    trace.append(
                        {
                            "index": anchor_idx,
                            "sha": anc_rec.sha,
                            "file_path": anc_rec.file_path,
                            "subject": anc_rec.subject,
                            "has_flaw": anc_flaw,
                            "rationale": anc_rat,
                            "anchor_rescue": True,
                            "chosen_modifies_body": modifies_body,
                        }
                    )
                    if anc_flaw or (not modifies_body and bool(anc_snap)):
                        chosen = anc_rec
                        lo = anchor_idx
                        confirmed = True
                        final_rationale = f"Promoted earlier git-blame anchor over non-modifying commit: {anc_rat}"

        exposure_hint = (
            await asyncio.to_thread(self.trace_exposure_commit, ref, resolved_sym, file_path)
            if (include_exposure_hint and lo == 0)
            else None
        )
        confidence = 0.9 if confirmed else 0.55
        if anchor and anchor == chosen.sha:
            confidence = min(0.96, confidence + 0.05)

        return BisectResult(
            introducing_commit=chosen.sha,
            blame_anchor_commit=anchor,
            exposure_commit_hint=exposure_hint,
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
        symbol_hint: str | None = None,
        advisory_mirror: AdvisoryMirror | None = None,
        repo_name: str = "",
        cwe_id: str | None = None,
        title: str = "",
    ) -> UpstreamCheckResult:
        """Forward-mode 0day dedup gate: checks local security advisories + post-release git commits & merge-base."""
        advisory_hits: list[dict[str, object]] = []
        if advisory_mirror is not None and repo_name:
            matches = advisory_mirror.search(
                repo=repo_name,
                file_path=file_path,
                symbol=symbol_hint,
                cwe_id=cwe_id,
                title=title,
                limit=5,
            )
            advisory_hits = [m.to_dict() for m in matches]
            # Strong advisory overlap (repo + file/symbol or repo + CWE + file/symbol) immediately blocks duplicate 0day
            if matches and matches[0].score >= 0.70:
                top = matches[0]
                return UpstreamCheckResult(
                    status="KNOWN_ADVISORY",
                    matched_advisories=advisory_hits,
                    rationale=(
                        f"Matched local OpenHarmony advisory {top.record.cve_id} "
                        f"(score={top.score:.2f}, cues={top.reasons}): {top.record.title}"
                    ),
                )

        if self.is_shallow_repo():
            logger.warning("Shallow git repository at %s; upstream/bisect dedup may be incomplete.", self.repo_path)

        # Verify whether upstream_ref actually advances beyond release_tag via `merge-base --is-ancestor`
        has_git_range = False
        if (self.repo_path / ".git").exists():
            proc_rev = self._run_git(["rev-parse", "--verify", upstream_ref], check=False, timeout_s=5.0)
            has_git_range = proc_rev.returncode == 0

        if not has_git_range:
            if advisory_hits:
                return UpstreamCheckResult(
                    status="MODIFIED_REVIEW_NEEDED",
                    matched_advisories=advisory_hits,
                    rationale=(
                        f"Upstream ref `{upstream_ref}` missing locally; {len(advisory_hits)} advisory candidate(s) "
                        f"matched ({advisory_hits[0]['cve_id']}); manual dedup review recommended."
                    ),
                )
            return UpstreamCheckResult(
                status="UNVERIFIED",
                rationale=f"Could not compare {release_tag}..{upstream_ref} (ref missing locally).",
            )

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
                matched_advisories=advisory_hits,
                rationale=f"Could not compare {release_tag}..{upstream_ref} (ref missing locally).",
            )

        post_commits: list[CommitRecord] = []
        for line in proc.stdout.splitlines():
            if "\x1f" not in line:
                continue
            sha, subject, date_str = line.split("\x1f", 2)
            if SHA40_RE.match(sha) and not self.is_ancestor(sha, release_tag):
                post_commits.append(CommitRecord(sha=sha, subject=subject, author_date=date_str, file_path=file_path))

        if not post_commits:
            if advisory_hits:
                return UpstreamCheckResult(
                    status="MODIFIED_REVIEW_NEEDED",
                    post_release_commits=[],
                    matched_advisories=advisory_hits,
                    rationale=(
                        f"No post-release commits touched {file_path}, but local advisory {advisory_hits[0]['cve_id']} "
                        f"partially matched repo/CWE ({advisory_hits[0]['reasons']})."
                    ),
                )
            return UpstreamCheckResult(
                status="CLEAN_0DAY",
                post_release_commits=[],
                matched_advisories=[],
                rationale="No upstream commits modified this file after the release baseline and no advisory matched.",
            )

        if evaluator is None:
            return UpstreamCheckResult(
                status="MODIFIED_REVIEW_NEEDED",
                post_release_commits=post_commits,
                matched_advisories=advisory_hits,
                rationale=f"{len(post_commits)} post-release upstream commit(s) modified this file; review required.",
            )

        latest = post_commits[0]
        resolved_sym = symbol_hint or self.detect_enclosing_symbol(release_tag, file_path, trigger_line)
        snap, diff_text = self.get_snapshot_and_diff(
            latest.sha,
            file_path,
            trigger_line,
            symbol_hint=resolved_sym,
        )
        still_has_flaw, rationale = await evaluator(snap, diff_text, predicate)
        if not still_has_flaw:
            return UpstreamCheckResult(
                status="PATCHED_UPSTREAM",
                post_release_commits=post_commits,
                matched_advisories=advisory_hits,
                rationale=f"Upstream appears to have remediated the flaw by {latest.sha[:12]}: {rationale}",
            )
        return UpstreamCheckResult(
            status="CLEAN_0DAY",
            post_release_commits=post_commits,
            matched_advisories=advisory_hits,
            rationale=f"File changed post-release, but flaw predicate still holds at {latest.sha[:12]}: {rationale}",
        )
