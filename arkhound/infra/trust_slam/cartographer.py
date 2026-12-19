"""OH-TrustSLAM Cartographer: fuses 4-layer trust boundaries into the Active SLAM Frontier.

Includes:
- SELinux Layer-1 attribute-expanded reachability (`SelinuxPolicyIndex`)
- Stub Layer-2/3 Pre-Auth Parcel Read detection & 1-hop Stub->Service auth resolution (`ServiceImplIndex`)
- DSoftBus & Multimedia parser entry extraction
- `map_pr_delta()` incremental PR-level trust-boundary diffing for CI governance
"""

from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.state_db import StateDB, SurfaceNode
from arkhound.infra.fs_walk import RepoFileIndex
from arkhound.infra.info_theory import (
    compute_guard_inconsistency_surprisal,
    compute_node_surprisal_bonuses,
)

from .engine_parser import analyze_engine_subdir
from .git_heat import compute_pre_baseline_git_heat
from .idl_parser import analyze_idl_server_rpcs
from .ipc_stub_parser import (
    analyze_c_dispatch_table_handlers,
    analyze_stub_file,
    parse_sa_profiles,
    recompute_privilege_deltas,
)
from .native_sink_parser import analyze_multilang_sinks, analyze_native_sinks
from .net_media_parser import analyze_dsoftbus_repo, analyze_media_repo
from .repo_sharding import SubModuleShard, assign_file_to_shard, partition_repo_into_shards
from .selinux_parser import SelinuxPolicyIndex
from .service_resolver import ServiceImplIndex

logger = logging.getLogger(__name__)

DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _module_group_for_path(rel_path: str) -> str:
    parts = Path(rel_path).parts
    if len(parts) >= 3:
        return "/".join(parts[:3])
    if len(parts) >= 2:
        return "/".join(parts[:2])
    return parts[0] if parts else "root"


class TrustSlamCartographer:
    """Zero-token deterministic cartographer for OpenHarmony C/C++ repositories."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self.selinux = SelinuxPolicyIndex.from_sepolicy_dir(cfg.sepolicy_root)

    def _apply_git_heat(self, target: RepoTarget, nodes: list[SurfaceNode]) -> dict[str, float]:
        """Fold zero-token Pre-Baseline Git Churn & Bugfix-Density Prior (<= baseline_ref ONLY) into priorities."""
        git_root = self.cfg.resolve_git_repo_path(target.name)
        baseline_ref = self.cfg.resolve_baseline_ref(target.name)
        heat_map = compute_pre_baseline_git_heat(git_root, baseline_ref) if baseline_ref else {}
        if not nodes or not heat_map:
            return heat_map

    @staticmethod
    def _apply_virtual_shards(
        target_name: str,
        repo_root: Path,
        file_index: RepoFileIndex,
        nodes: list[SurfaceNode],
    ) -> dict[str, SubModuleShard]:
        """Assign zero-copy logical mini-repo shard IDs and shard-aligned module groups for large repositories."""
        all_files = [
            *file_index.all_c_cpp_files,
            *file_index.header_files,
            *file_index.rust_files,
            *file_index.js_ts_files,
        ]
        shards = partition_repo_into_shards(repo_root, files=all_files)
        if not nodes:
            return shards
        multi = len(shards) > 1
        for n in nodes:
            sid = assign_file_to_shard(n.file_path, shards)
            if isinstance(n.auth_summary, dict):
                n.auth_summary["shard_id"] = sid
            if multi and sid != ".":
                if n.archetype == "SA_IPC" and "::" in n.module_group:
                    cls_suffix = n.module_group.rsplit("::", 1)[-1]
                    n.module_group = f"{sid}::{cls_suffix}"
                elif n.archetype != "ENGINE_SUBDIR":
                    n.module_group = sid
        if multi:
            logger.info("[SHARD] %s partitioned into %d zero-copy virtual mini-repos", target_name, len(shards))
        return shards

    @staticmethod
    def _apply_info_theoretic_priors(nodes: list[SurfaceNode]) -> None:
        """Apply zero-token Shannon Surprisal & Cross-Sibling Guard-Inconsistency priors."""
        if len(nodes) < 6:
            return
        # 1. Repo-adaptive Shannon Surprisal over risk signals (lifts rare OS/memory/TOCTOU primitives)
        sig_map: dict[str, list[str]] = {}
        for n in nodes:
            if isinstance(n.auth_summary, dict):
                sigs = list(n.auth_summary.get("risk_signals") or [])
                if n.pre_auth_reads > 0:
                    sigs.append("pre_auth_parcel_read")
                if n.privilege_delta:
                    sigs.append("privilege_delta")
                sig_map[n.node_id] = sigs
        surprisal_bonuses = compute_node_surprisal_bonuses(sig_map, max_bonus=12.0)
        for n in nodes:
            sb = surprisal_bonuses.get(n.node_id)
            if sb is not None:
                pts, bits = sb
                n.priority_score = round(n.priority_score + pts, 2)
                if isinstance(n.auth_summary, dict):
                    n.auth_summary["surprisal_bits"] = bits

        # 2. Deviant-Belief Auth-Guard Inconsistency Surprisal across sibling SA_IPC methods in the same file
        by_ipc_file: dict[str, list[SurfaceNode]] = {}
        for n in nodes:
            if n.archetype == "SA_IPC":
                by_ipc_file.setdefault(n.file_path, []).append(n)
        for fp, grp in by_ipc_file.items():
            if len(grp) < 3:
                continue
            guarded = [
                n
                for n in grp
                if isinstance(n.auth_summary, dict)
                and (n.auth_summary.get("stub_auth_checks") or n.auth_summary.get("delegated_service_auth"))
            ]
            bonus, bits = compute_guard_inconsistency_surprisal(
                guarded_siblings=len(guarded),
                total_siblings=len(grp),
                max_bonus=16.0,
            )
            if bonus <= 0.0:
                continue
            guarded_ids = {n.node_id for n in guarded}
            for n in grp:
                if n.node_id not in guarded_ids and n.symbol.split("::")[-1] not in {
                    "OnRemoteRequest",
                    "OnRemoteMessageRequest",
                }:
                    n.priority_score = round(n.priority_score + bonus, 2)
                    if isinstance(n.auth_summary, dict):
                        n.auth_summary["auth_guard_inconsistency_surprisal"] = {
                            "guarded_siblings": len(guarded),
                            "total_siblings": len(grp),
                            "surprisal_bits": bits,
                        }
        for n in nodes:
            h = heat_map.get(n.file_path, 0.0)
            if h > 0.0:
                n.priority_score = round(n.priority_score + h, 2)
                if isinstance(n.auth_summary, dict):
                    n.auth_summary["pre_baseline_git_heat"] = h
        return heat_map

    @staticmethod
    def _apply_virtual_shards(
        target_name: str,
        repo_root: Path,
        file_index: RepoFileIndex,
        nodes: list[SurfaceNode],
    ) -> dict[str, SubModuleShard]:
        """Assign zero-copy logical mini-repo shard IDs and shard-aligned module groups for large repositories."""
        all_files = [
            *file_index.all_c_cpp_files,
            *file_index.header_files,
            *file_index.rust_files,
            *file_index.js_ts_files,
        ]
        shards = partition_repo_into_shards(repo_root, files=all_files)
        if not nodes:
            return shards
        multi = len(shards) > 1
        for n in nodes:
            sid = assign_file_to_shard(n.file_path, shards)
            if isinstance(n.auth_summary, dict):
                n.auth_summary["shard_id"] = sid
            if multi and sid != ".":
                if n.archetype == "SA_IPC" and "::" in n.module_group:
                    cls_suffix = n.module_group.rsplit("::", 1)[-1]
                    n.module_group = f"{sid}::{cls_suffix}"
                elif n.archetype != "ENGINE_SUBDIR":
                    n.module_group = sid
        if multi:
            logger.info("[SHARD] %s partitioned into %d zero-copy virtual mini-repos", target_name, len(shards))
        return shards

    @staticmethod
    def _apply_info_theoretic_priors(nodes: list[SurfaceNode]) -> None:
        """Apply zero-token Shannon Surprisal & Cross-Sibling Guard-Inconsistency priors."""
        if len(nodes) < 6:
            return
        # 1. Repo-adaptive Shannon Surprisal over risk signals (lifts rare OS/memory/TOCTOU primitives)
        sig_map: dict[str, list[str]] = {}
        for n in nodes:
            if isinstance(n.auth_summary, dict):
                sigs = list(n.auth_summary.get("risk_signals") or [])
                if n.pre_auth_reads > 0:
                    sigs.append("pre_auth_parcel_read")
                if n.privilege_delta:
                    sigs.append("privilege_delta")
                sig_map[n.node_id] = sigs
        surprisal_bonuses = compute_node_surprisal_bonuses(sig_map, max_bonus=12.0)
        for n in nodes:
            sb = surprisal_bonuses.get(n.node_id)
            if sb is not None:
                pts, bits = sb
                n.priority_score = round(n.priority_score + pts, 2)
                if isinstance(n.auth_summary, dict):
                    n.auth_summary["surprisal_bits"] = bits

        # 2. Deviant-Belief Auth-Guard Inconsistency Surprisal across sibling SA_IPC methods in the same file
        by_ipc_file: dict[str, list[SurfaceNode]] = {}
        for n in nodes:
            if n.archetype == "SA_IPC":
                by_ipc_file.setdefault(n.file_path, []).append(n)
        for fp, grp in by_ipc_file.items():
            if len(grp) < 3:
                continue
            guarded = [
                n
                for n in grp
                if isinstance(n.auth_summary, dict)
                and (n.auth_summary.get("stub_auth_checks") or n.auth_summary.get("delegated_service_auth"))
            ]
            bonus, bits = compute_guard_inconsistency_surprisal(
                guarded_siblings=len(guarded),
                total_siblings=len(grp),
                max_bonus=16.0,
            )
            if bonus <= 0.0:
                continue
            guarded_ids = {n.node_id for n in guarded}
            for n in grp:
                if n.node_id not in guarded_ids and n.symbol.split("::")[-1] not in {
                    "OnRemoteRequest",
                    "OnRemoteMessageRequest",
                }:
                    n.priority_score = round(n.priority_score + bonus, 2)
                    if isinstance(n.auth_summary, dict):
                        n.auth_summary["auth_guard_inconsistency_surprisal"] = {
                            "guarded_siblings": len(guarded),
                            "total_siblings": len(grp),
                            "surprisal_bits": bits,
                        }

    def map_repository(self, target: RepoTarget) -> list[SurfaceNode]:
        repo_root = self.cfg.resolve_repo_path(target.name)
        if not repo_root.exists():
            raise FileNotFoundError(f"Repository path does not exist: {repo_root}")

        nodes: list[SurfaceNode] = []

        # Fast-path for VM / Runtime / Browser Engine subdir challenges (skip SA/SELinux/IDL scanning completely!)
        if target.archetype == "ENGINE_SUBDIR":
            seen_eng: set[tuple[str, str]] = set()
            for entry in analyze_engine_subdir(repo_root, subdir=target.subdir):
                seen_eng.add((entry.file_path, entry.symbol))
                node_id = f"{target.name}::ENGINE::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=entry.file_path,  # File-level clustering maximizes KV cache reuse across functions!
                        archetype="ENGINE_SUBDIR",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )
            for entry in analyze_native_sinks(
                repo_root,
                subdir=target.subdir,
                archetype="ENGINE_SUBDIR",
                exclude_symbols=seen_eng,
            ):
                # Merge into containing ENGINE_SUBDIR window instead of creating a duplicate overlapping node
                containing = next(
                    (
                        w
                        for w in nodes
                        if w.file_path == entry.file_path
                        and w.start_line <= entry.start_line
                        and w.end_line >= entry.end_line
                    ),
                    None,
                )
                if containing is not None:
                    existing_sigs = list(containing.auth_summary.get("risk_signals") or [])
                    for sig in entry.risk_signals:
                        if sig not in existing_sigs:
                            existing_sigs.append(sig)
                    containing.auth_summary["risk_signals"] = existing_sigs
                    containing.priority_score = max(containing.priority_score, round(entry.score_bonus, 2))
                    continue
                node_id = f"{target.name}::ENGINE_SINK::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=entry.file_path,
                        archetype="ENGINE_SUBDIR",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )
            if nodes:
                self._apply_git_heat(target, nodes)
                self._apply_info_theoretic_priors(nodes)
                self.db.upsert_surface_nodes(nodes)
            return nodes

        # Fast-path for generic non-SA native C/C++/Rust/JS libraries, kernels, and drivers (`NATIVE_LIB`)
        if target.archetype == "NATIVE_LIB":
            file_index = RepoFileIndex.build(repo_root, subdir=target.subdir)
            c_cpp_and_hdrs = [*file_index.all_c_cpp_files, *file_index.header_files]
            for entry in analyze_native_sinks(
                repo_root,
                subdir=target.subdir,
                archetype="NATIVE_SINK",
                src_files=c_cpp_and_hdrs,
            ):
                node_id = f"{target.name}::NATIVE_SINK::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype="NATIVE_SINK",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )
            for entry in analyze_multilang_sinks(
                repo_root,
                rust_files=file_index.rust_files,
                js_ts_files=file_index.js_ts_files,
                archetype="NATIVE_SINK",
            ):
                node_id = f"{target.name}::ML_SINK::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype="NATIVE_SINK",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )
            if nodes:
                self._apply_git_heat(target, nodes)
            # If primary sinks are sparse, fall back to cohesive windows over top non-test files so no repo is blind
            if len(nodes) < 12:
                mapped_files = {n.file_path for n in nodes}
                fallback_files = [
                    p
                    for p in file_index.all_c_cpp_files
                    if p.relative_to(repo_root).as_posix() not in mapped_files
                ]
                fallback_files.sort(key=lambda p: p.stat().st_size if p.is_file() else 0, reverse=True)
                for entry in analyze_engine_subdir(
                    repo_root,
                    explicit_files=fallback_files[:10],
                    archetype="NATIVE_SINK",
                ):
                    node_id = f"{target.name}::LIB_WIN::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                    nodes.append(
                        SurfaceNode(
                            node_id=node_id,
                            repo=target.name,
                            module_group=_module_group_for_path(entry.file_path),
                            archetype="NATIVE_SINK",
                            file_path=entry.file_path,
                            start_line=entry.start_line,
                            end_line=entry.end_line,
                            symbol=entry.symbol,
                            auth_summary={"risk_signals": [*entry.risk_signals, "generic_native_lib_window"]},
                            priority_score=round(min(55.0, entry.score_bonus * 0.65), 2),
                        )
                    )
            if nodes:
                self._apply_virtual_shards(target.name, repo_root, file_index, nodes)
                self._apply_info_theoretic_priors(nodes)
                self.db.upsert_surface_nodes(nodes)
            return nodes

        # Single-pass directory walk reused across SA/IPC, ServiceImpl, IDL, and Native Sink parsers!
        file_index = RepoFileIndex.build(repo_root, subdir=target.subdir)

        # Layer 1-3: SA/IPC Stubs + 1-hop delegated ServiceImpl auth check resolution
        sa_profiles = parse_sa_profiles(repo_root, sa_profile_files=file_index.sa_profile_files)
        repo_callers: set[str] = set()
        for prof in sa_profiles:
            repo_callers.update(self.selinux.get_callers_for_sa(prof["sa_id"], prof["process"]))
        if not repo_callers:
            repo_callers.update(self.selinux.get_callers_for_sa(None, target.name))
        sorted_callers = sorted(repo_callers)
        untrusted_reachable = self.selinux.has_untrusted_caller(sorted_callers)

        service_index = ServiceImplIndex(repo_root, cpp_files=file_index.cpp_files)
        all_handlers = []

        for cpp_file in file_index.cpp_files:
            handlers = analyze_stub_file(cpp_file, repo_root)
            for h in handlers:
                delegates = service_index.resolve_delegates(h.method_name, h.body)
                for rec in delegates:
                    h.delegated_targets.append(
                        {
                            "file": rec.file_path,
                            "symbol": f"{rec.class_name}::{rec.method_name}",
                            "lines": f"{rec.start_line}-{rec.end_line}",
                        }
                    )
                    for ln, fn in rec.auth_checks:
                        h.delegated_auth_checks.append(
                            {"file": rec.file_path, "line": ln, "fn": fn, "symbol": f"{rec.class_name}::{rec.method_name}"}
                        )
                    h.sensitive_sinks.extend(rec.sensitive_sinks[:5])
            all_handlers.extend(handlers)

        # Layer 2c: C/C++ struct IPC dispatch tables (e.g., g_cmIpcHandler[] / g_hksIpcMessageHandler[])
        existing_handler_keys = {(h.file_path, h.method_name) for h in all_handlers}
        for ch in analyze_c_dispatch_table_handlers(repo_root, src_files=file_index.all_c_cpp_files):
            if (ch.file_path, ch.method_name) not in existing_handler_keys:
                existing_handler_keys.add((ch.file_path, ch.method_name))
                all_handlers.append(ch)

        recompute_privilege_deltas(all_handlers)

        # Track files that already have specific IPC handler methods so thin `OnRemoteRequest` switch wrappers are downweighted
        specific_handler_files = {
            h.file_path
            for h in all_handlers
            if h.method_name not in {"OnRemoteRequest", "OnRemoteMessageRequest"}
        }

        for h in all_handlers:
            has_any_auth = bool(h.auth_checks or h.delegated_auth_checks)
            score = 20.0
            if untrusted_reachable or not sorted_callers:
                score += 25.0 if untrusted_reachable else 10.0
            # Even when auth lives 1-hop down in ServiceImpl, Parcel reads in Stub happen BEFORE ServiceImpl runs!
            if h.pre_auth_reads > 0:
                score += min(35.0, 15.0 + 5.0 * h.pre_auth_reads)
            if h.privilege_delta:
                score += 35.0
            if not has_any_auth and h.parcel_reads:
                score += 25.0
            elif h.delegated_auth_checks and not h.auth_checks:
                # Auth exists 1-hop down: keep Pre-Auth Parcel deserialization score, avoid missing-auth false alarm
                score -= 5.0
            if h.sensitive_sinks:
                score += 15.0
            if h.weak_auth_gate:
                # SystemApp-only or legacy API-version compat gates can be bypassed by native callers or crafted targetAPIVersion
                score += 14.0
            if (
                h.method_name in {"OnRemoteRequest", "OnRemoteMessageRequest"}
                and h.file_path in specific_handler_files
                and not h.parcel_reads
                and not h.sensitive_sinks
            ):
                score -= 25.0
            # Downweight client-side CallbackStub / ClientStub / sdk / frameworks stubs so privileged server stubs rank first
            cls_low = h.class_name.lower()
            path_low = h.file_path.lower()
            if (
                "callback" in cls_low
                or "clientstub" in cls_low
                or "callback_stub" in path_low
                or "listener_stub" in path_low
                or "client_stub" in path_low
            ):
                score -= 35.0
            elif path_low.startswith(("frameworks/", "sdk/")) and not path_low.startswith(("services/", "core/")):
                score -= 22.0

            node_id = f"{target.name}::{h.class_name}::{h.method_name}::{h.ipc_code or h.start_line}"
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    repo=target.name,
                    module_group=f"{_module_group_for_path(h.file_path)}::{h.class_name}",
                    archetype="SA_IPC",
                    file_path=h.file_path,
                    start_line=h.start_line,
                    end_line=h.end_line,
                    symbol=f"{h.class_name}::{h.method_name}",
                    ipc_code=h.ipc_code,
                    selinux_callers=sorted_callers,
                    auth_summary={
                        "stub_auth_checks": [{"line": ln, "fn": fn} for ln, fn in h.auth_checks],
                        "delegated_service_auth": h.delegated_auth_checks,
                        "delegated_targets": h.delegated_targets,
                        "parcel_reads": [{"line": ln, "fn": fn} for ln, fn in h.parcel_reads[:20]],
                        "sensitive_sinks": [{"line": ln, "fn": fn} for ln, fn in h.sensitive_sinks[:15]],
                        "untrusted_selinux_reachable": untrusted_reachable,
                        "weak_or_compat_auth_gate": h.weak_auth_gate,
                    },
                    pre_auth_reads=h.pre_auth_reads,
                    privilege_delta=h.privilege_delta,
                    priority_score=round(max(0.0, score), 2),
                )
            )

        # Layer 2b: OpenHarmony 6.0 / 7.0 IDL-generated SA RPC server implementations
        seen_sa_pairs = {(n.file_path, n.symbol) for n in nodes}
        for rpc in analyze_idl_server_rpcs(
            repo_root,
            untrusted_selinux=untrusted_reachable,
            idl_files=file_index.idl_files,
            header_files=file_index.header_files,
            cpp_files=file_index.cpp_files,
        ):
            sym = f"{rpc.class_name}::{rpc.method_name}"
            if (rpc.file_path, sym) in seen_sa_pairs:
                continue
            seen_sa_pairs.add((rpc.file_path, sym))
            node_id = f"{target.name}::IDL::{rpc.interface_name}::{sym}:{rpc.start_line}"
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    repo=target.name,
                    module_group=f"{_module_group_for_path(rpc.file_path)}::{rpc.class_name}",
                    archetype="SA_IPC",
                    file_path=rpc.file_path,
                    start_line=rpc.start_line,
                    end_line=rpc.end_line,
                    symbol=sym,
                    ipc_code=f"{rpc.interface_name}::{rpc.method_name}",
                    selinux_callers=sorted_callers,
                    auth_summary={
                        "idl_interface": rpc.interface_name,
                        "idl_file": rpc.idl_file,
                        "in_param_count": rpc.in_param_count,
                        "has_complex_in_param": rpc.has_complex_in_param,
                        "is_mutating": rpc.is_mutating,
                        "stub_auth_checks": [{"line": ln, "fn": fn} for ln, fn in rpc.auth_checks],
                        "sensitive_sinks": [{"line": ln, "fn": fn} for ln, fn in rpc.sensitive_sinks[:15]],
                        "untrusted_selinux_reachable": untrusted_reachable,
                    },
                    pre_auth_reads=rpc.in_param_count if not rpc.auth_checks else 0,
                    privilege_delta=rpc.privilege_delta,
                    priority_score=rpc.priority_score,
                )
            )

        if target.archetype == "DSOFTBUS_NET":
            for entry in analyze_dsoftbus_repo(repo_root, src_files=file_index.all_c_cpp_files):
                node_id = f"{target.name}::NET::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype="DSOFTBUS_NET",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )
        elif target.archetype == "MEDIA_PARSER":
            for entry in analyze_media_repo(repo_root, src_files=file_index.all_c_cpp_files):
                node_id = f"{target.name}::MEDIA::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype="MEDIA_PARSER",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )

        # Layer 4: Zero-token Native API / Utility / Engine / Multi-language static sink coverage
        existing_pairs = {(n.file_path, n.symbol) for n in nodes}
        sink_archetype = "ENGINE_SUBDIR" if target.archetype == "ENGINE_SUBDIR" else "NATIVE_SINK"
        for entry in analyze_native_sinks(
            repo_root,
            subdir=target.subdir,
            archetype=sink_archetype,
            exclude_symbols=existing_pairs,
            src_files=[*file_index.all_c_cpp_files, *file_index.header_files],
        ):
            node_id = f"{target.name}::{sink_archetype}::{entry.file_path}::{entry.symbol}:{entry.start_line}"
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    repo=target.name,
                    module_group=_module_group_for_path(entry.file_path),
                    archetype=sink_archetype,
                    file_path=entry.file_path,
                    start_line=entry.start_line,
                    end_line=entry.end_line,
                    symbol=entry.symbol,
                    selinux_callers=sorted_callers,
                    auth_summary={"risk_signals": entry.risk_signals},
                    priority_score=round(entry.score_bonus, 2),
                )
            )

        if file_index.rust_files or file_index.js_ts_files:
            for entry in analyze_multilang_sinks(
                repo_root,
                rust_files=file_index.rust_files,
                js_ts_files=file_index.js_ts_files,
                archetype=sink_archetype,
            ):
                node_id = f"{target.name}::ML_SINK::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype=sink_archetype,
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        selinux_callers=sorted_callers,
                        auth_summary={"risk_signals": entry.risk_signals},
                        priority_score=round(entry.score_bonus, 2),
                    )
                )

        # Apply pre-baseline Git-Heat strictly to primary Layers 1-4 nodes before Layer 4b fallback
        # so generic fallback windows are never double-counted above primary SA_IPC / NATIVE_SINK entries.
        heat_map = self._apply_git_heat(target, nodes)

        # Layer 4b: Disciplined Hot-Service Window Fallback for top unmapped pre-baseline Git-Heat OS files
        primary_count = len(nodes)
        max_hot_files = 12 if primary_count < 12 else (6 if primary_count < 30 else 12)
        if heat_map and max_hot_files > 0:
            mapped_files = {n.file_path for n in nodes}
            skip_toks = ("test/", "unittest/", "fuzztest/", "mock/", "benchmark/", "liteos/", "liteos_m/", "mini/")
            unmapped_hot: list[tuple[float, Path]] = []
            for fp, hscore in heat_map.items():
                fp_low = fp.lower()
                if fp in mapped_files or not fp_low.endswith((".c", ".cc", ".cpp", ".cxx")):
                    continue
                if any(tok in fp_low for tok in skip_toks):
                    continue
                full_p = repo_root / fp
                if full_p.is_file():
                    bonus = 5.0 if ("/services/" in fp_low or fp_low.startswith("services/") or "/server/" in fp_low) else 0.0
                    unmapped_hot.append((hscore + bonus, full_p))
            unmapped_hot.sort(key=lambda t: (-t[0], str(t[1])))
            top_unmapped_paths = [p for _, p in unmapped_hot[:max_hot_files]]
            if top_unmapped_paths:
                for entry in analyze_engine_subdir(
                    repo_root,
                    explicit_files=top_unmapped_paths,
                    archetype="NATIVE_SINK",
                ):
                    node_id = f"{target.name}::HOT_SVC::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                    nodes.append(
                        SurfaceNode(
                            node_id=node_id,
                            repo=target.name,
                            module_group=_module_group_for_path(entry.file_path),
                            archetype="NATIVE_SINK",
                            file_path=entry.file_path,
                            start_line=entry.start_line,
                            end_line=entry.end_line,
                            symbol=entry.symbol,
                            selinux_callers=sorted_callers,
                            auth_summary={"risk_signals": [*entry.risk_signals, "hot_unmapped_service_fallback"]},
                            priority_score=round(min(52.0, entry.score_bonus * 0.55), 2),
                        )
                    )

        # Zero-node safety net: never leave a challenge repo completely unmapped even on unusual layouts
        if not nodes and file_index.all_c_cpp_files:
            fallback_files = sorted(
                file_index.all_c_cpp_files,
                key=lambda p: p.stat().st_size if p.is_file() else 0,
                reverse=True,
            )[:8]
            for entry in analyze_engine_subdir(repo_root, explicit_files=fallback_files, archetype="NATIVE_SINK"):
                node_id = f"{target.name}::FALLBACK::{entry.file_path}::{entry.symbol}:{entry.start_line}"
                nodes.append(
                    SurfaceNode(
                        node_id=node_id,
                        repo=target.name,
                        module_group=_module_group_for_path(entry.file_path),
                        archetype="NATIVE_SINK",
                        file_path=entry.file_path,
                        start_line=entry.start_line,
                        end_line=entry.end_line,
                        symbol=entry.symbol,
                        selinux_callers=sorted_callers,
                        auth_summary={"risk_signals": [*entry.risk_signals, "zero_node_safety_window"]},
                        priority_score=round(min(50.0, entry.score_bonus * 0.6), 2),
                    )
                )

        if nodes:
            self._apply_virtual_shards(target.name, repo_root, file_index, nodes)
            self._apply_info_theoretic_priors(nodes)
            self.db.upsert_surface_nodes(nodes)
        return nodes

    def map_pr_delta(
        self,
        target: RepoTarget,
        base_ref: str,
        head_ref: str = "HEAD",
    ) -> list[SurfaceNode]:
        """Incremental PR-Delta CI mode: isolate only trust-boundary nodes touched by a git diff."""
        from arkhound.infra.git_archaeology.git_hydrator import ensure_git_repo_ready

        git_root = ensure_git_repo_ready(self.cfg, target.name, rel_path=target.rel_path) or self.cfg.resolve_repo_path(
            target.name
        )
        proc = subprocess.run(
            ["git", "-C", str(git_root), "diff", "--unified=0", f"{base_ref}..{head_ref}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )

        changed_ranges: dict[str, list[tuple[int, int]]] = {}
        current_file: str | None = None
        for line in proc.stdout.splitlines():
            fm = DIFF_FILE_RE.match(line)
            if fm:
                current_file = fm.group(1).strip()
                changed_ranges.setdefault(current_file, [])
                continue
            hm = DIFF_HUNK_RE.match(line)
            if hm and current_file:
                start = int(hm.group(1))
                count = int(hm.group(2)) if hm.group(2) is not None else 1
                changed_ranges[current_file].append((start, start + max(count, 1) - 1))

        all_nodes = self.map_repository(target)
        impacted: list[SurfaceNode] = []
        for node in all_nodes:
            # Also match if a 1-hop delegated ServiceImpl file was modified by the PR!
            touched = False
            if ranges := changed_ranges.get(node.file_path):
                if any(not (end < node.start_line or start > node.end_line) for start, end in ranges):
                    touched = True
            if not touched:
                for tgt in node.auth_summary.get("delegated_targets", []):
                    tgt_ranges = changed_ranges.get(str(tgt.get("file", "")))
                    if not tgt_ranges:
                        continue
                    lo_s, hi_s = str(tgt.get("lines", "0-0")).split("-", 1)
                    t_lo, t_hi = int(lo_s), int(hi_s)
                    if any(not (end < t_lo or start > t_hi) for start, end in tgt_ranges):
                        touched = True
                        break
            if touched:
                node.priority_score = round(node.priority_score + 40.0, 2)
                impacted.append(node)

        if impacted:
            self.db.upsert_surface_nodes(impacted)
        return impacted
