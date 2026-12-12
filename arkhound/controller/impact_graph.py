"""Cross-repo Trust-Boundary Capability Graph & Per-Repo Top-3 Portfolio Optimizer.

1. `TrustChainAnalyzer`: Models confirmed (`SURVIVED`) weaknesses as typed trust-boundary
   transitions (`requires_context -> grants_capability`) and searches for multi-hop
   impact amplification paths across repositories.
2. `PortfolioOptimizer`: Enforces the competition's strict 3-reports-per-repo non-withdrawable
   quota, filtering out upstream-patched Ndays and deduplicating overlapping root causes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from arkhound.controller.state_db import StateDB

SEVERITY_WEIGHT: dict[str, int] = {
    "CRITICAL": 100,
    "HIGH": 60,
    "MEDIUM": 30,
    "LOW": 10,
}

# Normalized capability hierarchy for deterministic chain matching
CAPABILITY_ALIASES: dict[str, set[str]] = {
    "untrusted": {"normal_hap", "shell", "sh", "remote_peer", "untrusted", "untrusted_app", "any_app"},
    "info_leak": {"info_leak", "address_leak", "token_leak", "uid_leak", "read_sensitive"},
    "auth_bypass": {"auth_bypass", "perm_bypass", "permission_bypass", "system_app_bypass", "token_bypass"},
    "cross_user": {"cross_user", "cross_user_access", "account_impersonation"},
    "privileged_ipc": {"privileged_ipc", "privileged_sa_call", "system_api", "system_basic_hap"},
    "arbitrary_file": {"arbitrary_file", "path_traversal", "arbitrary_write", "file_overwrite"},
    "memory_corruption": {"memory_corruption", "heap_overflow", "uaf", "oob_write", "rce", "sa_crash"},
    "system_privilege": {"system_privilege", "root", "foundation_compromise", "rce", "privilege_escalation"},
}


def _normalize_cap(raw: str) -> str:
    lowered = raw.strip().lower().replace(" ", "_").replace("-", "_")
    for canonical, aliases in CAPABILITY_ALIASES.items():
        if lowered == canonical or any(a in lowered for a in aliases):
            return canonical
    return lowered or "untrusted"


@dataclass(slots=True)
class TrustChain:
    chain_id: str
    finding_ids: list[str]
    repos: list[str]
    transitions: list[str]
    combined_severity: str
    combined_score: float
    summary: str


@dataclass(slots=True)
class RepoPortfolio:
    repo: str
    selected_findings: list[dict[str, Any]] = field(default_factory=list)
    excluded_upstream_patched: list[str] = field(default_factory=list)
    excluded_quota_overflow: list[str] = field(default_factory=list)


class TrustChainAnalyzer:
    """Discovers multi-hop trust-boundary amplification chains across confirmed findings."""

    def __init__(self, db: StateDB, target_repos: set[str] | None = None) -> None:
        self.db = db
        self.target_repos = target_repos or set()

    def find_chains(self, *, max_hops: int = 3) -> list[TrustChain]:
        findings = [
            f
            for f in self.db.list_findings(falsify_verdict="SURVIVED")
            if f.get("upstream_status") != "PATCHED_UPSTREAM"
        ]
        if len(findings) < 2:
            return []

        edges: list[tuple[dict[str, Any], str, str]] = []
        for f in findings:
            cap = f.get("capability_edge") or {}
            req = _normalize_cap(str(cap.get("requires", "untrusted")))
            grt = _normalize_cap(str(cap.get("grants", "memory_corruption")))
            if req != grt:
                edges.append((f, req, grt))

        chains: list[TrustChain] = []
        seen_signatures: set[tuple[str, ...]] = set()

        def _dfs(path: list[tuple[dict[str, Any], str, str]], used_ids: set[str]) -> None:
            if len(path) >= 2:
                sig = tuple(item[0]["finding_id"] for item in path)
                if sig not in seen_signatures:
                    repos = [item[0]["repo"] for item in path]
                    # Competition rule: chain must include at least one target-scope repo
                    if not self.target_repos or any(r in self.target_repos for r in repos):
                        seen_signatures.add(sig)
                        base_max = max(SEVERITY_WEIGHT.get(item[0]["severity_est"], 10) for item in path)
                        end_cap = path[-1][2]
                        if end_cap in {"system_privilege", "memory_corruption", "arbitrary_file"}:
                            combined_sev = "CRITICAL"
                            score = 100.0
                        elif base_max >= 60 or end_cap in {"privileged_ipc", "cross_user"}:
                            combined_sev = "HIGH"
                            score = 60.0
                        else:
                            combined_sev = "MEDIUM"
                            score = 30.0
                        avg_conf = sum(float(item[0]["confidence"]) for item in path) / len(path)
                        transitions = [f"{r} -> {g} ({f['repo']}:{f['file_path']}:{f['trigger_line']})" for f, r, g in path]
                        chains.append(
                            TrustChain(
                                chain_id=f"CHAIN-{'-'.join(fid[-4:] for fid in sig)}",
                                finding_ids=list(sig),
                                repos=sorted(set(repos)),
                                transitions=transitions,
                                combined_severity=combined_sev,
                                combined_score=round(score * avg_conf, 2),
                                summary=" => ".join(transitions),
                            )
                        )
            if len(path) >= max_hops:
                return
            current_grant = path[-1][2]
            for edge in edges:
                f, req, _ = edge
                if f["finding_id"] in used_ids:
                    continue
                if req == current_grant:
                    used_ids.add(f["finding_id"])
                    path.append(edge)
                    _dfs(path, used_ids)
                    path.pop()
                    used_ids.remove(f["finding_id"])

        for start_edge in edges:
            if start_edge[1] == "untrusted":
                _dfs([start_edge], {start_edge[0]["finding_id"]})

        chains.sort(key=lambda c: c.combined_score, reverse=True)
        return chains


class PortfolioOptimizer:
    """Ranks confirmed findings per repository to maximize value under the 3-report/repo hard cap."""

    def __init__(self, db: StateDB) -> None:
        self.db = db

    def build_portfolios(self, *, max_per_repo: int = 3) -> list[RepoPortfolio]:
        survived = self.db.list_findings(falsify_verdict="SURVIVED")
        by_repo: dict[str, list[dict[str, Any]]] = {}
        for f in survived:
            by_repo.setdefault(f["repo"], []).append(f)

        portfolios: list[RepoPortfolio] = []
        for repo, items in sorted(by_repo.items()):
            port = RepoPortfolio(repo=repo)
            eligible: list[dict[str, Any]] = []
            seen_loc: set[tuple[str, int]] = set()

            for item in items:
                if item.get("upstream_status") in {"PATCHED_UPSTREAM", "KNOWN_ADVISORY"}:
                    port.excluded_upstream_patched.append(item["finding_id"])
                    continue
                loc_key = (str(item["file_path"]), int(item["trigger_line"]))
                if loc_key in seen_loc:
                    continue
                seen_loc.add(loc_key)
                eligible.append(item)

            eligible.sort(
                key=lambda x: (
                    SEVERITY_WEIGHT.get(str(x.get("severity_est", "LOW")), 10) * float(x.get("confidence", 0.5)),
                    1 if x.get("upstream_status") == "CLEAN_0DAY" else 0,
                ),
                reverse=True,
            )
            port.selected_findings = eligible[:max_per_repo]
            port.excluded_quota_overflow = [x["finding_id"] for x in eligible[max_per_repo:]]
            portfolios.append(port)

        return portfolios
