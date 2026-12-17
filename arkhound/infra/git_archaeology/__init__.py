"""SemBisect-Blame: O(log k) semantic git archaeology for L2 commit tracing and upstream/advisory dedup."""

from .advisory_mirror import AdvisoryMatch, AdvisoryMirror, AdvisoryRecord, calibrate_finding_with_advisories
from .git_hydrator import (
    HydrateResult,
    async_ensure_git_repo_ready,
    candidate_remote_urls,
    default_git_cache_root,
    ensure_git_repo_ready,
    hydrate_repo_git,
    resolve_existing_git_repo,
)
from .sem_bisect import BisectResult, CommitRecord, SemBisectEngine, UpstreamCheckResult

__all__ = [
    "AdvisoryMatch",
    "AdvisoryMirror",
    "AdvisoryRecord",
    "BisectResult",
    "CommitRecord",
    "HydrateResult",
    "SemBisectEngine",
    "UpstreamCheckResult",
    "async_ensure_git_repo_ready",
    "calibrate_finding_with_advisories",
    "candidate_remote_urls",
    "default_git_cache_root",
    "ensure_git_repo_ready",
    "hydrate_repo_git",
    "resolve_existing_git_repo",
]
