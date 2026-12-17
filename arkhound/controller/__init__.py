"""Cybernetic control-loop modules: dual-ledger SQLite state, observer, scheduler, watchdog."""

from __future__ import annotations

from typing import Any

from .impact_graph import PortfolioOptimizer, RepoPortfolio, TrustChain, TrustChainAnalyzer
from .observer import Observer
from .state_db import EvidenceRecord, FindingRecord, StateDB, SurfaceNode
from .variant_hunter import find_variant_nodes
from .watchdog import ZeroStrategyWatchdog

__all__ = [
    "CompetitionOrchestrator",
    "CyberneticScheduler",
    "EvidenceRecord",
    "FindingRecord",
    "Observer",
    "OnsiteAutoLauncher",
    "PortfolioOptimizer",
    "RepoPortfolio",
    "StateDB",
    "SurfaceNode",
    "TrustChain",
    "TrustChainAnalyzer",
    "ZeroStrategyWatchdog",
    "find_variant_nodes",
    "run_onsite_selftest",
]


def __getattr__(name: str) -> Any:
    if name == "CyberneticScheduler":
        from .scheduler import CyberneticScheduler

        return CyberneticScheduler
    if name == "CompetitionOrchestrator":
        from .competition_mode import CompetitionOrchestrator

        return CompetitionOrchestrator
    if name == "OnsiteAutoLauncher":
        from .onsite_launcher import OnsiteAutoLauncher

        return OnsiteAutoLauncher
    if name == "run_onsite_selftest":
        from .onsite_launcher import run_onsite_selftest

        return run_onsite_selftest
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
