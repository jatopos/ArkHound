"""Iterative, round-based L2 (introducing commit) and L3 (CWE) candidate explorer.

Supports unlimited rounds per finding, producing up to `batch_size` (default 5)
brand-new, strictly deduplicated, grounded candidates on every round:
- L2 commits:
  * Round 1 seeds from existing `intro_commit`, `SemBisectEngine` (`semantic_bisect`
    / `get_blame_anchor`), plus PR merge <-> author (`^2`) pairing.
  * Subsequent rounds progressively expand across trigger-line neighborhood blame
    (`±6` lines), enclosing-function `git log -L`, full rename-aware file history
    (`git log --follow`), and commit-merge pairing — optionally LLM-reranked so
    the 5 most plausible unseen commits surface first on each round.
- L3 CWEs:
  * Round 1 seeds from `finding.cwe_id`, expanded `CWE_ADJACENT_FALLBACK` neighbors,
    and an LLM CWE classifier seeing the code + root cause.
  * Subsequent rounds feed ALL previously proposed / platform-rejected CWEs back
    to the LLM so every round yields 5 distinct, non-repeating plausible MITRE
    CWE IDs (with a broad taxonomy fallback so every round reliably produces 5).

Exploration state is persisted per workspace in `<ws_dir>/l2_l3_exploration.json`.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import extract_json_payload
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.infra.git_archaeology.git_hydrator import async_ensure_git_repo_ready
from arkhound.infra.git_archaeology.sem_bisect import SHA40_RE, SemBisectEngine

logger = logging.getLogger(__name__)

CWE_RE = re.compile(r"\bCWE-(\d{1,4})\b", re.IGNORECASE)

# Broad, general-purpose CWE adjacency map (no challenge-specific hardcoding)
EXPANDED_CWE_ADJACENT: dict[str, tuple[str, ...]] = {
    "CWE-119": ("CWE-787", "CWE-125", "CWE-120", "CWE-122", "CWE-121"),
    "CWE-120": ("CWE-787", "CWE-119", "CWE-121", "CWE-122", "CWE-131"),
    "CWE-121": ("CWE-787", "CWE-120", "CWE-119", "CWE-122", "CWE-125"),
    "CWE-122": ("CWE-787", "CWE-119", "CWE-120", "CWE-121", "CWE-131"),
    "CWE-125": ("CWE-119", "CWE-129", "CWE-787", "CWE-126", "CWE-190"),
    "CWE-126": ("CWE-125", "CWE-119", "CWE-129", "CWE-170", "CWE-787"),
    "CWE-129": ("CWE-125", "CWE-787", "CWE-119", "CWE-20", "CWE-190"),
    "CWE-131": ("CWE-190", "CWE-122", "CWE-787", "CWE-680", "CWE-119"),
    "CWE-190": ("CWE-191", "CWE-681", "CWE-131", "CWE-680", "CWE-787"),
    "CWE-191": ("CWE-190", "CWE-681", "CWE-125", "CWE-787", "CWE-129"),
    "CWE-20": ("CWE-129", "CWE-787", "CWE-125", "CWE-476", "CWE-754"),
    "CWE-22": ("CWE-23", "CWE-36", "CWE-73", "CWE-20", "CWE-284"),
    "CWE-252": ("CWE-476", "CWE-754", "CWE-755", "CWE-690", "CWE-253"),
    "CWE-269": ("CWE-284", "CWE-862", "CWE-863", "CWE-285", "CWE-250"),
    "CWE-284": ("CWE-862", "CWE-863", "CWE-285", "CWE-269", "CWE-639"),
    "CWE-285": ("CWE-863", "CWE-862", "CWE-284", "CWE-639", "CWE-269"),
    "CWE-362": ("CWE-667", "CWE-366", "CWE-367", "CWE-416", "CWE-820"),
    "CWE-366": ("CWE-362", "CWE-667", "CWE-820", "CWE-416", "CWE-367"),
    "CWE-367": ("CWE-362", "CWE-667", "CWE-284", "CWE-22", "CWE-416"),
    "CWE-369": ("CWE-20", "CWE-190", "CWE-682", "CWE-754", "CWE-129"),
    "CWE-400": ("CWE-770", "CWE-835", "CWE-674", "CWE-401", "CWE-789"),
    "CWE-401": ("CWE-400", "CWE-772", "CWE-775", "CWE-459", "CWE-770"),
    "CWE-415": ("CWE-416", "CWE-762", "CWE-763", "CWE-672", "CWE-825"),
    "CWE-416": ("CWE-415", "CWE-825", "CWE-672", "CWE-362", "CWE-908"),
    "CWE-457": ("CWE-908", "CWE-665", "CWE-476", "CWE-824", "CWE-200"),
    "CWE-459": ("CWE-401", "CWE-772", "CWE-775", "CWE-404", "CWE-416"),
    "CWE-476": ("CWE-252", "CWE-690", "CWE-754", "CWE-908", "CWE-20"),
    "CWE-617": ("CWE-20", "CWE-754", "CWE-755", "CWE-476", "CWE-129"),
    "CWE-639": ("CWE-863", "CWE-862", "CWE-284", "CWE-285", "CWE-269"),
    "CWE-667": ("CWE-362", "CWE-833", "CWE-832", "CWE-366", "CWE-820"),
    "CWE-674": ("CWE-835", "CWE-400", "CWE-770", "CWE-787", "CWE-20"),
    "CWE-681": ("CWE-190", "CWE-191", "CWE-195", "CWE-197", "CWE-682"),
    "CWE-690": ("CWE-476", "CWE-252", "CWE-754", "CWE-253", "CWE-391"),
    "CWE-704": ("CWE-843", "CWE-681", "CWE-195", "CWE-190", "CWE-20"),
    "CWE-754": ("CWE-755", "CWE-252", "CWE-476", "CWE-20", "CWE-690"),
    "CWE-755": ("CWE-754", "CWE-252", "CWE-476", "CWE-391", "CWE-617"),
    "CWE-78": ("CWE-77", "CWE-88", "CWE-20", "CWE-74", "CWE-94"),
    "CWE-787": ("CWE-119", "CWE-122", "CWE-121", "CWE-120", "CWE-129"),
    "CWE-832": ("CWE-667", "CWE-362", "CWE-833", "CWE-764", "CWE-459"),
    "CWE-833": ("CWE-667", "CWE-362", "CWE-832", "CWE-400", "CWE-835"),
    "CWE-835": ("CWE-674", "CWE-400", "CWE-770", "CWE-20", "CWE-190"),
    "CWE-843": ("CWE-704", "CWE-681", "CWE-119", "CWE-416", "CWE-125"),
    "CWE-862": ("CWE-863", "CWE-284", "CWE-285", "CWE-269", "CWE-306"),
    "CWE-863": ("CWE-862", "CWE-285", "CWE-284", "CWE-639", "CWE-269"),
    "CWE-908": ("CWE-457", "CWE-665", "CWE-476", "CWE-824", "CWE-200"),
}

# Ordered general C/C++ OS vulnerability taxonomy fallback (for deep rounds > 3)
GENERAL_CWE_CATALOG: list[tuple[str, str]] = [
    ("CWE-787", "Out-of-bounds Write"),
    ("CWE-125", "Out-of-bounds Read"),
    ("CWE-416", "Use After Free"),
    ("CWE-476", "NULL Pointer Dereference"),
    ("CWE-119", "Improper Restriction of Operations within the Bounds of a Memory Buffer"),
    ("CWE-190", "Integer Overflow or Wraparound"),
    ("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization"),
    ("CWE-415", "Double Free"),
    ("CWE-122", "Heap-based Buffer Overflow"),
    ("CWE-121", "Stack-based Buffer Overflow"),
    ("CWE-120", "Buffer Copy without Checking Size of Input"),
    ("CWE-129", "Improper Validation of Array Index"),
    ("CWE-20", "Improper Input Validation"),
    ("CWE-862", "Missing Authorization"),
    ("CWE-863", "Incorrect Authorization"),
    ("CWE-284", "Improper Access Control"),
    ("CWE-285", "Improper Authorization"),
    ("CWE-667", "Improper Locking"),
    ("CWE-843", "Access of Resource Using Incompatible Type"),
    ("CWE-704", "Incorrect Type Conversion or Cast"),
    ("CWE-681", "Incorrect Conversion between Numeric Types"),
    ("CWE-191", "Integer Underflow"),
    ("CWE-131", "Incorrect Calculation of Buffer Size"),
    ("CWE-680", "Integer Overflow to Buffer Overflow"),
    ("CWE-252", "Unchecked Return Value"),
    ("CWE-690", "Unchecked Return Value to NULL Pointer Dereference"),
    ("CWE-754", "Improper Check for Unusual or Exceptional Conditions"),
    ("CWE-755", "Improper Handling of Exceptional Conditions"),
    ("CWE-617", "Reachable Assertion"),
    ("CWE-369", "Divide By Zero"),
    ("CWE-674", "Uncontrolled Recursion"),
    ("CWE-835", "Loop with Unreachable Exit Condition"),
    ("CWE-400", "Uncontrolled Resource Consumption"),
    ("CWE-770", "Allocation of Resources Without Limits or Throttling"),
    ("CWE-789", "Memory Allocation with Excessive Size Value"),
    ("CWE-401", "Missing Release of Memory after Effective Lifetime"),
    ("CWE-459", "Incomplete Cleanup"),
    ("CWE-772", "Missing Release of Resource after Effective Lifetime"),
    ("CWE-775", "Missing Release of File Descriptor or Handle"),
    ("CWE-457", "Use of Uninitialized Variable"),
    ("CWE-908", "Use of Uninitialized Resource"),
    ("CWE-824", "Access of Uninitialized Pointer"),
    ("CWE-825", "Expired Pointer Dereference"),
    ("CWE-672", "Operation on a Resource after Expiration or Release"),
    ("CWE-762", "Mismatched Memory Management Routines"),
    ("CWE-763", "Release of Invalid Pointer or Reference"),
    ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory"),
    ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
    ("CWE-269", "Improper Privilege Management"),
    ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
    ("CWE-366", "Race Condition within a Thread"),
    ("CWE-367", "Time-of-check Time-of-use (TOCTOU) Race Condition"),
    ("CWE-820", "Missing Synchronization"),
    ("CWE-832", "Unlock of a Resource that is not Locked"),
    ("CWE-833", "Deadlock"),
    ("CWE-126", "Buffer Over-read"),
    ("CWE-127", "Buffer Under-read"),
    ("CWE-124", "Buffer Underwrite"),
    ("CWE-170", "Improper Null Termination"),
    ("CWE-195", "Signed to Unsigned Conversion Error"),
    ("CWE-197", "Numeric Truncation Error"),
    ("CWE-682", "Incorrect Calculation"),
    ("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
    ("CWE-665", "Improper Initialization"),
    ("CWE-253", "Incorrect Check of Function Return Value"),
    ("CWE-391", "Unchecked Error Condition"),
    ("CWE-306", "Missing Authentication for Critical Function"),
    ("CWE-73", "External Control of File Name or Path"),
    ("CWE-94", "Improper Control of Generation of Code"),
    ("CWE-664", "Improper Control of a Resource Through its Lifetime"),
    ("CWE-668", "Exposure of Resource to Wrong Sphere"),
]
CWE_NAME_MAP: dict[str, str] = dict(GENERAL_CWE_CATALOG)


def _exploration_file(ws_dir: Path) -> Path:
    return ws_dir / "l2_l3_exploration.json"


def load_exploration_state(ws_dir: Path) -> dict[str, dict[str, Any]]:
    path = _exploration_file(ws_dir)
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw
    except Exception:  # noqa: BLE001
        pass
    return {}


def save_exploration_state(ws_dir: Path, data: dict[str, dict[str, Any]]) -> None:
    path = _exploration_file(ws_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _ensure_entry(store: dict[str, dict[str, Any]], finding_id: str) -> dict[str, Any]:
    entry = store.get(finding_id)
    if not isinstance(entry, dict):
        entry = {}
    entry.setdefault("l1_solved", False)
    entry.setdefault("l2_solved", False)
    entry.setdefault("l3_solved", False)
    entry.setdefault("l2_rounds", 0)
    entry.setdefault("l2_exhausted", False)
    entry.setdefault("l2_candidates", [])
    entry.setdefault("l3_rounds", 0)
    entry.setdefault("l3_exhausted", False)
    entry.setdefault("l3_candidates", [])
    store[finding_id] = entry
    return entry


def record_track_levels(
    ws_dir: Path,
    *,
    finding_id: str,
    l1_solved: bool | None = None,
    l2_solved: bool | None = None,
    l3_solved: bool | None = None,
) -> None:
    """Persist per-level solved status for a finding's bound track."""
    store = load_exploration_state(ws_dir)
    entry = _ensure_entry(store, finding_id)
    if l1_solved is not None:
        entry["l1_solved"] = bool(l1_solved)
    if l2_solved is not None:
        entry["l2_solved"] = bool(l2_solved)
    if l3_solved is not None:
        entry["l3_solved"] = bool(l3_solved)
    save_exploration_state(ws_dir, store)


def record_level_submission_outcome(
    ws_dir: Path,
    *,
    finding_id: str,
    level: int,
    answer: str,
    status_label: str,
    message: str = "",
) -> None:
    """Persist platform submission outcome onto the matching explored L2/L3 candidate."""
    if level not in (2, 3):
        return
    store = load_exploration_state(ws_dir)
    entry = _ensure_entry(store, finding_id)
    key = "l2_candidates" if level == 2 else "l3_candidates"
    norm_ans = answer.strip().upper() if level == 3 else answer.strip().lower()
    st_low = status_label.strip().lower()
    if st_low in {"accepted", "flagsubmitted"}:
        cand_status = "accepted"
        if level == 2:
            entry["l2_solved"] = True
        elif level == 3:
            entry["l3_solved"] = True
    elif "block" in st_low or "cooldown" in st_low or "lock" in st_low:
        cand_status = "blocked"
        if "already has status=solved" in (message or "").lower():
            if level == 2:
                entry["l2_solved"] = True
            elif level == 3:
                entry["l3_solved"] = True
    else:
        cand_status = "wrong"

    matched = False
    for item in entry[key]:
        val = str(item.get("value") or "")
        cmp_val = val.strip().upper() if level == 3 else val.strip().lower()
        if cmp_val == norm_ans:
            item["status"] = cand_status
            item["last_message"] = message or status_label
            item["submitted_at"] = time.time()
            matched = True
            break

    if not matched and norm_ans:
        # User submitted a custom value manually; record it so future rounds skip it
        entry[key].append(
            {
                "value": answer.strip().upper() if level == 3 else answer.strip(),
                "short_sha": answer.strip()[:12] if level == 2 else None,
                "round": int(entry.get("l2_rounds" if level == 2 else "l3_rounds") or 0),
                "source": "manual",
                "subject": "" if level == 2 else None,
                "name": CWE_NAME_MAP.get(answer.strip().upper(), "") if level == 3 else None,
                "rationale": "手动提交记录",
                "confidence": 0.5,
                "status": cand_status,
                "last_message": message or status_label,
                "submitted_at": time.time(),
            }
        )
    save_exploration_state(ws_dir, store)


def _git_commit_meta(engine: SemBisectEngine, sha: str) -> tuple[str, str]:
    """Return (author_date_short, subject) for a commit SHA."""
    proc = engine._run_git(["show", "-s", "--format=%ad%x1f%s", "--date=short", sha], check=False, timeout_s=5.0)
    if proc.returncode != 0 or "\x1f" not in proc.stdout:
        return "", ""
    parts = proc.stdout.strip().split("\x1f", 1)
    return parts[0].strip(), parts[1].strip()[:140]


def _git_merge_pair_commits(engine: SemBisectEngine, sha: str, baseline_ref: str) -> list[tuple[str, str]]:
    """Find paired PR merge commit (if `sha` is an author commit) OR second parent `^2` (if `sha` is a merge commit)."""
    pairs: list[tuple[str, str]] = []
    # Check parents of sha
    p_proc = engine._run_git(["rev-list", "--parents", "-n", "1", sha], check=False, timeout_s=5.0)
    if p_proc.returncode == 0:
        toks = p_proc.stdout.strip().split()
        if len(toks) >= 3 and SHA40_RE.match(toks[2]):
            # `sha` is a merge commit; toks[2] is the merged PR branch tip (author commit)
            pairs.append((toks[2], f"Merge {sha[:8]} 对应的 PR 作者提交 (^2)"))
    # Also find the first merge commit along ancestry path that merged `sha` into baseline_ref
    m_proc = engine._run_git(
        ["log", "--ancestry-path", "--merges", "--reverse", "--format=%H", f"{sha}..{baseline_ref}"],
        check=False,
        timeout_s=6.0,
    )
    if m_proc.returncode == 0:
        for ln in m_proc.stdout.splitlines():
            msha = ln.strip()
            if SHA40_RE.match(msha) and msha != sha:
                pairs.append((msha, f"将 {sha[:8]} 合入主线的 PR Merge 提交"))
                break
    return pairs


def _collect_ordered_l2_pool(
    engine: SemBisectEngine,
    *,
    baseline_ref: str,
    file_path: str,
    trigger_line: int,
    func_start: int | None,
    func_end: int | None,
    seed_items: list[tuple[str, str, str, float]],
    exclude_shas: set[str],
    max_file_commits: int = 300,
) -> list[dict[str, Any]]:
    """Build a deep, ordered, deduplicated pool of valid ancestor commits for a finding."""
    seen: set[str] = {s.lower() for s in exclude_shas}
    pool: list[dict[str, Any]] = []

    def add_cand(sha: str, source: str, rationale: str, conf: float, subject: str = "", author_date: str = "") -> None:
        s = (sha or "").strip()
        if not SHA40_RE.match(s):
            return
        sl = s.lower()
        if sl in seen:
            return
        if not engine.is_valid_commit(s):
            return
        if not engine.is_ancestor(s, baseline_ref):
            return
        seen.add(sl)
        if not subject or not author_date:
            d, subj = _git_commit_meta(engine, s)
            author_date = author_date or d
            subject = subject or subj
        pool.append(
            {
                "value": s,
                "short_sha": s[:12],
                "source": source,
                "subject": subject,
                "author_date": author_date,
                "rationale": rationale,
                "confidence": round(conf, 2),
            }
        )

    # 1. High-priority seeds (SemBisect / blame anchor / exposure hint) + their merge/author pairs
    for sha, src, rat, conf in seed_items:
        add_cand(sha, src, rat, conf)
        if SHA40_RE.match(sha or ""):
            for pair_sha, pair_rat in _git_merge_pair_commits(engine, sha, baseline_ref):
                add_cand(pair_sha, "merge_pair", pair_rat, max(0.65, conf - 0.06))

    # 2. Trigger-line neighborhood blame (±6 lines) — catches nearby alloc/check/index lines
    lo = max(1, trigger_line - 6)
    hi = trigger_line + 6
    b_proc = engine._run_git(
        ["blame", "-w", "-M", "--porcelain", "-L", f"{lo},{hi}", baseline_ref, "--", file_path],
        check=False,
        timeout_s=10.0,
    )
    if b_proc.returncode == 0 and b_proc.stdout:
        blame_lines_by_sha: dict[str, list[int]] = {}
        cur_sha = ""
        cur_final_line = 0
        for ln in b_proc.stdout.splitlines():
            parts = ln.split()
            if len(parts) >= 3 and SHA40_RE.match(parts[0]):
                cur_sha = parts[0]
                try:
                    cur_final_line = int(parts[2])
                except ValueError:
                    cur_final_line = trigger_line
                blame_lines_by_sha.setdefault(cur_sha, []).append(cur_final_line)
        # Sort by closest line distance to trigger_line
        ranked_blame = sorted(
            blame_lines_by_sha.items(),
            key=lambda kv: min(abs(l - trigger_line) for l in kv[1]),
        )
        for bsha, blines in ranked_blame:
            dist = min(abs(l - trigger_line) for l in blines)
            lines_lbl = ",".join(str(x) for x in sorted(set(blines))[:4])
            add_cand(
                bsha,
                "git_blame",
                f"git blame 命中触发行邻域（第 {lines_lbl} 行，距触发行 {dist} 行）",
                max(0.55, 0.84 - 0.03 * dist),
            )
            for pair_sha, pair_rat in _git_merge_pair_commits(engine, bsha, baseline_ref):
                add_cand(pair_sha, "merge_pair", pair_rat, max(0.52, 0.78 - 0.03 * dist))

    # 3. Enclosing function history via `git log -L start,end:file_path`
    f_start = max(1, func_start or max(1, trigger_line - 20))
    f_end = max(f_start, func_end or (trigger_line + 20))
    l_proc = engine._run_git(
        [
            "log",
            "-s",
            f"--max-count=60",
            "--format=%H%x1f%ad%x1f%s",
            "--date=short",
            "-L",
            f"{f_start},{f_end}:{file_path}",
            baseline_ref,
        ],
        check=False,
        timeout_s=12.0,
    )
    if l_proc.returncode == 0 and l_proc.stdout:
        for idx, ln in enumerate(l_proc.stdout.splitlines()):
            if "\x1f" not in ln:
                continue
            parts = ln.split("\x1f", 2)
            if len(parts) < 3:
                continue
            sha, ad, subj = parts[0].strip(), parts[1].strip(), parts[2].strip()[:140]
            add_cand(
                sha,
                "func_history",
                f"git log -L 追踪函数区间 L{f_start}-{f_end} 历史变更 (#{idx + 1})",
                max(0.42, 0.72 - 0.015 * idx),
                subject=subj,
                author_date=ad,
            )
            if idx < 12:
                for pair_sha, pair_rat in _git_merge_pair_commits(engine, sha, baseline_ref):
                    add_cand(pair_sha, "merge_pair", pair_rat, max(0.40, 0.66 - 0.015 * idx))

    # 4. Deep rename-aware full file history (both non-merge commits and merge commits touching the file)
    for extra_flags, src_tag, base_conf in (
        (["--follow", "-M20%", "--no-merges"], "file_history", 0.50),
        (["--follow", "-M20%", "--merges"], "file_merge", 0.44),
    ):
        h_proc = engine._run_git(
            [
                "log",
                *extra_flags,
                f"--max-count={max_file_commits}",
                "--format=%H%x1f%ad%x1f%s",
                "--date=short",
                baseline_ref,
                "--",
                file_path,
            ],
            check=False,
            timeout_s=12.0,
        )
        if h_proc.returncode == 0 and h_proc.stdout:
            for idx, ln in enumerate(h_proc.stdout.splitlines()):
                if "\x1f" not in ln:
                    continue
                parts = ln.split("\x1f", 2)
                if len(parts) < 3:
                    continue
                sha, ad, subj = parts[0].strip(), parts[1].strip(), parts[2].strip()[:140]
                add_cand(
                    sha,
                    src_tag,
                    f"文件全量演进历史（--follow，时间倒序 #{idx + 1}）",
                    max(0.20, base_conf - 0.004 * idx),
                    subject=subj,
                    author_date=ad,
                )

    return pool


async def _llm_rerank_l2_batch(
    router: VOIModelRouter | None,
    *,
    finding: dict[str, Any],
    candidates_window: list[dict[str, Any]],
    rejected_shas: list[str],
    batch_size: int,
) -> tuple[list[dict[str, Any]], float]:
    """Use one fast zero-tool LLM turn to pick the best `batch_size` commits from an unseen window."""
    if router is None or len(candidates_window) <= batch_size:
        return candidates_window[:batch_size], 0.0

    lines = []
    for i, c in enumerate(candidates_window[:20], 1):
        lines.append(
            f"{i}. {c['value']} ({c.get('author_date','')}) [{c['source']}] {c.get('subject','')} — {c.get('rationale','')}"
        )
    rejected_note = ", ".join(s[:12] for s in rejected_shas[:20]) if rejected_shas else "none"
    prompt = (
        f"You are selecting the {batch_size} MOST LIKELY vulnerability-introducing git commits (L2) "
        f"for an OpenHarmony C/C++ vulnerability.\n"
        f"File: {finding.get('file_path')}:{finding.get('trigger_line')}\n"
        f"Title: {finding.get('title')}\n"
        f"Root cause: {str(finding.get('root_cause') or '')[:600]}\n"
        f"Already rejected / ruled out commits: {rejected_note}\n\n"
        f"Unseen candidate commits (ONLY choose from these exact 40-char SHAs):\n"
        + "\n".join(lines)
        + f"\n\nReturn ONLY JSON: {{\"picks\": [{{\"sha\": \"<40-char>\", \"reason\": \"<concise Chinese rationale <=60 chars>\"}}]}} "
        f"with exactly {batch_size} distinct SHAs ranked most likely first."
    )
    try:
        resp = await router.complete(
            tier=2,
            system_prompt="You are an expert git archaeology & vulnerability root-cause attribution analyst. Output strict JSON only.",
            cached_prefix="",
            messages=[{"role": "user", "content": prompt}],
            worker_session=f"explore-l2-{finding.get('finding_id')}",
            pattern="explore_l2",
            repo=str(finding.get("repo") or ""),
        )
        parsed = extract_json_payload(resp.text) or {}
        picks = parsed.get("picks") if isinstance(parsed, dict) else None
        if not isinstance(picks, list):
            return candidates_window[:batch_size], float(resp.cost_usd or 0.0)
        by_sha = {c["value"].lower(): c for c in candidates_window}
        selected: list[dict[str, Any]] = []
        used: set[str] = set()
        for p in picks:
            if not isinstance(p, dict):
                continue
            sha = str(p.get("sha") or "").strip().lower()
            if sha in by_sha and sha not in used:
                item = dict(by_sha[sha])
                if p.get("reason"):
                    item["rationale"] = str(p["reason"]).strip()[:120]
                used.add(sha)
                selected.append(item)
                if len(selected) >= batch_size:
                    break
        for c in candidates_window:
            if len(selected) >= batch_size:
                break
            if c["value"].lower() not in used:
                selected.append(c)
                used.add(c["value"].lower())
        return selected[:batch_size], float(resp.cost_usd or 0.0)
    except Exception as exc:  # noqa: BLE001
        logger.debug("L2 LLM rerank skipped: %s", exc)
        return candidates_window[:batch_size], 0.0


async def explore_l2_round(
    cfg: AppConfig,
    db: StateDB,
    router: VOIModelRouter | None,
    *,
    ws_dir: Path,
    finding: dict[str, Any],
    batch_size: int = 5,
    run_sem_bisect_on_first_round: bool = True,
) -> dict[str, Any]:
    """Run one iterative exploration round for L2, appending up to `batch_size` brand-new commits."""
    fid = str(finding["finding_id"])
    repo = str(finding["repo"])
    file_path = str(finding["file_path"]).replace("\\", "/").lstrip("/")
    trigger_line = int(finding["trigger_line"])

    store = load_exploration_state(ws_dir)
    entry = _ensure_entry(store, fid)
    existing_list: list[dict[str, Any]] = entry["l2_candidates"]
    existing_shas = {str(x.get("value") or "").strip().lower() for x in existing_list if x.get("value")}
    rejected_shas = [
        str(x.get("value") or "").strip()
        for x in existing_list
        if x.get("status") == "wrong" and x.get("value")
    ]
    next_round = int(entry.get("l2_rounds") or 0) + 1

    git_root = await async_ensure_git_repo_ready(cfg, repo)
    if git_root is None or not (git_root / ".git").exists():
        return {
            "finding_id": fid,
            "level": 2,
            "round": int(entry.get("l2_rounds") or 0),
            "added": [],
            "all_candidates": existing_list,
            "exhausted": True,
            "cost_usd": 0.0,
            "note": f"仓库 {repo} 本地未找到 .git 历史且自动拉取失败，请检查网络或在「代码仓资产」手动指定远端地址补齐。",
        }

    engine = SemBisectEngine(git_root)
    baseline_ref = cfg.resolve_baseline_ref(repo)
    node = db.get_surface_node(str(finding.get("node_id") or ""))
    func_start = node.start_line if node else None
    func_end = node.end_line if node else None
    symbol_hint = node.symbol if node else None

    seed_items: list[tuple[str, str, str, float]] = []
    if finding.get("intro_commit"):
        seed_items.append((str(finding["intro_commit"]), "sem_bisect", "已有 SemBisect 归因引入点", 0.92))

    # On Round 1, run fast SemBisect-Blame if not yet bisected
    bisect_cost = 0.0
    if next_round == 1 and run_sem_bisect_on_first_round and not finding.get("intro_commit"):
        try:
            from arkhound.controller.scheduler import CyberneticScheduler

            if router is not None:
                sched = CyberneticScheduler(cfg, db, router)
                f_obj = FindingRecord(
                    finding_id=fid,
                    node_id=str(finding.get("node_id") or ""),
                    repo=repo,
                    file_path=file_path,
                    trigger_line=trigger_line,
                    title=str(finding.get("title") or ""),
                    root_cause=str(finding.get("root_cause") or ""),
                    root_predicate=str(finding.get("root_predicate") or finding.get("root_cause") or ""),
                    cwe_id=finding.get("cwe_id"),
                    falsify_verdict=str(finding.get("falsify_verdict") or "SURVIVED"),
                    severity_est=str(finding.get("severity_est") or "MEDIUM"),
                    confidence=float(finding.get("confidence") or 0.5),
                    platform_track=finding.get("platform_track"),
                )
                spend_before = db.get_total_spend_usd()
                bres = await sched.bisect_finding_full(f_obj, symbol_hint=symbol_hint)
                bisect_cost = max(0.0, db.get_total_spend_usd() - spend_before)
                if bres is not None:
                    if bres.introducing_commit:
                        seed_items.append(
                            (bres.introducing_commit, "sem_bisect", f"SemBisect-Blame 主引入点（{bres.rationale[:60]}）", 0.94)
                        )
                    if bres.blame_anchor_commit:
                        seed_items.append(
                            (bres.blame_anchor_commit, "git_blame", "触发代码行直接 git blame 锚点", 0.88)
                        )
                    if bres.exposure_commit_hint:
                        seed_items.append(
                            (bres.exposure_commit_hint, "exposure_hint", "外部接口暴露点提交（Phase-2 Hint）", 0.80)
                        )
            else:
                bsha = engine.get_blame_anchor(baseline_ref, file_path, trigger_line)
                if bsha:
                    seed_items.append((bsha, "git_blame", "触发代码行直接 git blame 锚点", 0.88))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Round-1 SemBisect fallback to git archaeology for %s: %s", fid, exc)

    pool = _collect_ordered_l2_pool(
        engine,
        baseline_ref=baseline_ref,
        file_path=file_path,
        trigger_line=trigger_line,
        func_start=func_start,
        func_end=func_end,
        seed_items=seed_items,
        exclude_shas=existing_shas,
    )

    rerank_cost = 0.0
    if len(pool) > batch_size:
        # Keep top deterministic seed(s) on round 1, LLM-rerank the rest if router available
        if next_round == 1:
            pinned = [c for c in pool if c["source"] in {"sem_bisect", "git_blame"}][:2]
            pinned_set = {c["value"].lower() for c in pinned}
            rest = [c for c in pool if c["value"].lower() not in pinned_set]
            need = max(0, batch_size - len(pinned))
            picked_rest, rerank_cost = await _llm_rerank_l2_batch(
                router,
                finding=finding,
                candidates_window=rest[:18],
                rejected_shas=rejected_shas,
                batch_size=need,
            )
            chosen = pinned + picked_rest
        else:
            chosen, rerank_cost = await _llm_rerank_l2_batch(
                router,
                finding=finding,
                candidates_window=pool[:20],
                rejected_shas=rejected_shas,
                batch_size=batch_size,
            )
    else:
        chosen = pool[:batch_size]

    added: list[dict[str, Any]] = []
    for item in chosen:
        rec = {
            **item,
            "round": next_round,
            "status": "pending",
            "last_message": "",
        }
        existing_list.append(rec)
        added.append(rec)

    # Also backfill intro_commit on DB if previously blank and we found a candidate
    if not finding.get("intro_commit") and added:
        try:
            f_obj = FindingRecord(
                finding_id=fid,
                node_id=str(finding.get("node_id") or ""),
                repo=repo,
                file_path=file_path,
                trigger_line=trigger_line,
                title=str(finding.get("title") or ""),
                root_cause=str(finding.get("root_cause") or ""),
                root_predicate=str(finding.get("root_predicate") or finding.get("root_cause") or ""),
                intro_commit=added[0]["value"],
                cwe_id=finding.get("cwe_id"),
                upstream_status=str(finding.get("upstream_status") or "UNKNOWN"),
                falsify_verdict=str(finding.get("falsify_verdict") or "SURVIVED"),
                falsify_reason=str(finding.get("falsify_reason") or ""),
                capability_edge=str(finding.get("capability_edge") or ""),
                remediation=str(finding.get("remediation") or ""),
                severity_est=str(finding.get("severity_est") or "MEDIUM"),
                confidence=float(finding.get("confidence") or 0.5),
                platform_track=finding.get("platform_track"),
                submit_attempts=int(finding.get("submit_attempts") or 0),
            )
            db.upsert_finding(f_obj)
        except Exception:  # noqa: BLE001
            pass

    exhausted = len(pool) <= len(added)
    entry["l2_rounds"] = next_round if added else int(entry.get("l2_rounds") or 0)
    entry["l2_exhausted"] = exhausted
    save_exploration_state(ws_dir, store)

    return {
        "finding_id": fid,
        "level": 2,
        "round": entry["l2_rounds"],
        "added": added,
        "all_candidates": existing_list,
        "exhausted": exhausted,
        "cost_usd": round(bisect_cost + rerank_cost, 5),
        "note": "" if added else "该文件在当前基线下的全部历史提交均已探索完毕",
    }


def _read_code_context(cfg: AppConfig, repo: str, file_path: str, trigger_line: int, pad: int = 18) -> str:
    full = cfg.resolve_repo_path(repo) / file_path
    if not full.is_file():
        return ""
    try:
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:  # noqa: BLE001
        return ""
    lo = max(1, trigger_line - pad)
    hi = min(len(lines), trigger_line + pad)
    return "\n".join(f"{ln:5d}: {lines[ln - 1]}" for ln in range(lo, hi + 1))


async def explore_l3_round(
    cfg: AppConfig,
    router: VOIModelRouter | None,
    *,
    ws_dir: Path,
    finding: dict[str, Any],
    batch_size: int = 5,
) -> dict[str, Any]:
    """Run one iterative exploration round for L3 (CWE), appending `batch_size` brand-new CWEs."""
    fid = str(finding["finding_id"])
    repo = str(finding["repo"])
    file_path = str(finding["file_path"]).replace("\\", "/").lstrip("/")
    trigger_line = int(finding["trigger_line"])

    store = load_exploration_state(ws_dir)
    entry = _ensure_entry(store, fid)
    existing_list: list[dict[str, Any]] = entry["l3_candidates"]
    existing_cwes = {str(x.get("value") or "").strip().upper() for x in existing_list if x.get("value")}
    rejected_cwes = [
        str(x.get("value") or "").strip().upper()
        for x in existing_list
        if x.get("status") == "wrong" and x.get("value")
    ]
    next_round = int(entry.get("l3_rounds") or 0) + 1

    added: list[dict[str, Any]] = []

    def add_cwe(cwe_raw: str, source: str, name: str, rationale: str, conf: float) -> bool:
        m = CWE_RE.search(str(cwe_raw or ""))
        if not m:
            return False
        norm = f"CWE-{int(m.group(1))}"
        if norm in existing_cwes:
            return False
        existing_cwes.add(norm)
        rec = {
            "value": norm,
            "round": next_round,
            "source": source,
            "name": name or CWE_NAME_MAP.get(norm, norm),
            "rationale": rationale[:140],
            "confidence": round(conf, 2),
            "status": "pending",
            "last_message": "",
        }
        existing_list.append(rec)
        added.append(rec)
        return True

    primary = str(finding.get("cwe_id") or "").strip().upper()

    # Round 1: seed primary + top adjacent neighbors first, then fill rest with LLM
    if next_round == 1:
        if primary:
            add_cwe(primary, "primary", CWE_NAME_MAP.get(primary, primary), "审计主判 CWE 类型", 0.92)
        for idx, adj in enumerate(EXPANDED_CWE_ADJACENT.get(primary, ())[:2]):
            if len(added) >= batch_size:
                break
            add_cwe(adj, "adjacent", CWE_NAME_MAP.get(adj, adj), f"与主判 {primary} 高频近义的 CWE 分类", max(0.70, 0.84 - 0.05 * idx))

    # LLM iterative expansion (runs on every round while we still need candidates!)
    llm_cost = 0.0
    need = max(0, batch_size - len(added))
    if need > 0 and router is not None:
        snippet = _read_code_context(cfg, repo, file_path, trigger_line, pad=16)
        already_all = sorted(existing_cwes)
        prompt = (
            f"We need {need} BRAND-NEW, DISTINCT MITRE CWE IDs (format CWE-<digits>) for this OpenHarmony C/C++ vulnerability.\n"
            f"Location: {file_path}:{trigger_line}\n"
            f"Title: {finding.get('title')}\n"
            f"Root cause: {str(finding.get('root_cause') or '')[:700]}\n"
            f"Primary initial CWE: {primary or 'unknown'}\n"
            f"FORBIDDEN (already proposed — DO NOT REPEAT ANY OF THESE): {', '.join(already_all) if already_all else 'none'}\n"
            f"Confirmed WRONG on platform: {', '.join(rejected_cwes) if rejected_cwes else 'none'}\n\n"
            + (f"Source context:\n```cpp\n{snippet}\n```\n\n" if snippet else "")
            + f"Think across parent/child CWEs, alternative root-cause angles (input validation, bounds/index, "
            f"memory lifecycle, concurrency/locking, return-value/null handling, integer/type conversion, auth/access control, "
            f"error/resource handling). Return ONLY JSON:\n"
            f"{{\"candidates\": [{{\"cwe\": \"CWE-123\", \"name\": \"Short MITRE name\", \"reason\": \"<concise Chinese rationale <=55 chars>\"}}]}} "
            f"with exactly {need} distinct CWEs NOT in the forbidden list."
        )
        try:
            resp = await router.complete(
                tier=2,
                system_prompt="You are a MITRE CWE taxonomy & C/C++ vulnerability classification specialist. Output strict JSON only.",
                cached_prefix="",
                messages=[{"role": "user", "content": prompt}],
                worker_session=f"explore-l3-{fid}-r{next_round}",
                pattern="explore_l3",
                repo=repo,
            )
            llm_cost = float(resp.cost_usd or 0.0)
            parsed = extract_json_payload(resp.text) or {}
            cands = parsed.get("candidates") if isinstance(parsed, dict) else None
            if isinstance(cands, list):
                for idx, item in enumerate(cands):
                    if len(added) >= batch_size:
                        break
                    if not isinstance(item, dict):
                        continue
                    add_cwe(
                        str(item.get("cwe") or ""),
                        "llm_expand",
                        str(item.get("name") or "").strip(),
                        str(item.get("reason") or "基于源码语义与排除反馈扩展的候选 CWE").strip(),
                        max(0.45, 0.80 - 0.06 * next_round - 0.03 * idx),
                    )
        except Exception as exc:  # noqa: BLE001
            logger.debug("L3 LLM expansion fallback for %s: %s", fid, exc)

    # Deterministic adjacency + catalog top-up so every round reliably delivers `batch_size` fresh CWEs
    if len(added) < batch_size:
        # 2-hop adjacency expansion from all existing CWEs
        seeds_for_hop = [primary, *(str(x.get("value") or "") for x in existing_list)]
        for seed in seeds_for_hop:
            for adj in EXPANDED_CWE_ADJACENT.get(seed, ()):
                if len(added) >= batch_size:
                    break
                add_cwe(adj, "adjacent", CWE_NAME_MAP.get(adj, adj), f"与 {seed} 相关的近邻 CWE 分类", max(0.35, 0.68 - 0.05 * next_round))
            if len(added) >= batch_size:
                break

    if len(added) < batch_size:
        for cwe_code, cwe_name in GENERAL_CWE_CATALOG:
            if len(added) >= batch_size:
                break
            add_cwe(cwe_code, "taxonomy", cwe_name, "MITRE C/C++ 常见缺陷分类补全候选", max(0.20, 0.45 - 0.03 * next_round))

    entry["l3_rounds"] = next_round if added else int(entry.get("l3_rounds") or 0)
    entry["l3_exhausted"] = False  # LLM + taxonomy allows virtually unlimited exploration rounds
    save_exploration_state(ws_dir, store)

    return {
        "finding_id": fid,
        "level": 3,
        "round": entry["l3_rounds"],
        "added": added,
        "all_candidates": existing_list,
        "exhausted": False,
        "cost_usd": round(llm_cost, 5),
        "note": "",
    }
