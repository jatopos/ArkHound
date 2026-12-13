"""Zero-token Pre-Baseline Git Churn & Bugfix-Density Prior for OH-TrustSLAM.

Strictly inspects historical commits AT OR BEFORE `baseline_ref` (`git log -n N <baseline_ref>`)
so blind evaluations never observe any post-release commits or patches.
Files with high recent pre-release churn and bugfix density empirically exhibit substantially
higher latent defect density than dormant boilerplate files.
"""

from __future__ import annotations

import math
import os
import re
import subprocess
from pathlib import Path

BUGFIX_SUBJECT_RE = re.compile(
    r"\b(?:fix|bug|crash|null|nullptr|oob|overflow|underflow|race|lock|mutex|uaf|"
    r"leak|cve|sec|security|check|bound|assert|deref|double|free|vuln|corrupt|memory|heap|stack)\b",
    re.IGNORECASE,
)

_GIT_HEAT_CACHE: dict[tuple[str, str, int, float], dict[str, float]] = {}


def compute_pre_baseline_git_heat(
    git_repo_path: Path,
    baseline_ref: str | None,
    *,
    max_commits: int = 500,
    max_bonus: float = 24.0,
) -> dict[str, float]:
    """Return {repo_rel_file_path: heat_bonus (0..max_bonus)} using ONLY commits <= baseline_ref."""
    if not baseline_ref or not git_repo_path or not (git_repo_path / ".git").exists():
        return {}

    cache_key = (str(git_repo_path.resolve()), str(baseline_ref), max_commits, max_bonus)
    cached = _GIT_HEAT_CACHE.get(cache_key)
    if cached is not None:
        return cached

    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"

    # Strictly verify baseline_ref resolves to a valid commit in this repo (never fall back to HEAD!)
    try:
        chk = subprocess.run(
            ["git", "-C", str(git_repo_path), "rev-parse", "--verify", f"{baseline_ref}^{{commit}}"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        if chk.returncode != 0:
            return {}
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(git_repo_path),
                "log",
                f"-n{max_commits}",
                "--no-renames",
                "--name-only",
                "--pretty=format:@@@%s",
                baseline_ref,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return {}
    except (OSError, subprocess.SubprocessError):
        return {}

    file_weights: dict[str, float] = {}
    commit_idx = 0
    is_bugfix = False

    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("@@@"):
            commit_idx += 1
            subject = line[3:]
            is_bugfix = bool(BUGFIX_SUBJECT_RE.search(subject))
            continue
        # Recency decay across pre-baseline history
        if commit_idx <= 100:
            w = 2.0
        elif commit_idx <= 300:
            w = 1.0
        else:
            w = 0.5
        if is_bugfix:
            w += 1.5
        norm = line.replace("\\", "/").lstrip("./")
        file_weights[norm] = file_weights.get(norm, 0.0) + w

    if not file_weights:
        _GIT_HEAT_CACHE[cache_key] = {}
        return {}

    result = {
        fp: min(max_bonus, round(4.5 * math.log1p(weight), 2))
        for fp, weight in file_weights.items()
    }
    _GIT_HEAT_CACHE[cache_key] = result
    return result
