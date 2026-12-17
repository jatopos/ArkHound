"""OH-TrustSLAM Cartographer: fuses 4-layer trust boundaries into the Active SLAM Frontier.

Includes:
- SELinux Layer-1 attribute-expanded reachability (`SelinuxPolicyIndex`)
- Stub Layer-2/3 Pre-Auth Parcel Read detection & 1-hop Stub->Service auth resolution (`ServiceImplIndex`)
- DSoftBus & Multimedia parser entry extraction
- `map_pr_delta()` incremental PR-level trust-boundary diffing for CI governance
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.state_db import StateDB, SurfaceNode
from arkhound.infra.fs_walk import RepoFileIndex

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
from .selinux_parser import SelinuxPolicyIndex
from .service_resolver import ServiceImplIndex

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

    def _apply_git_heat(self, target: RepoTarget, nodes: list[SurfaceNode]) -> None:
        """Fold zero-token Pre-Baseline Git Churn & Bugfix-Density Prior (<= baseline_ref ONLY) into priorities."""
        if not nodes:
            return
        git_root = self.cfg.resolve_git_repo_path(target.name)
        baseline_ref = self.cfg.resolve_baseline_ref(target.name)
        heat_map = compute_pre_baseline_git_heat(git_root, baseline_ref)
        if not heat_map:
            return
        for n in nodes:
            h = heat_map.get(n.file_path, 0.0)
            if h > 0.0:
                n.priority_score = round(n.priority_score + h, 2)
                if isinstance(n.auth_summary, dict):
                    n.auth_summary["pre_baseline_git_heat"] = h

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
        promoted_service_impls: dict[tuple[str, int], tuple[Any, bool, bool]] = {}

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
                    # Promote high-signal 1-hop ServiceImpl methods (concrete sensitive sinks or privilege-delta outliers)
                    if (rec.end_line - rec.start_line) >= 8 and (
                        rec.sensitive_sinks or (h.privilege_delta and not rec.auth_checks)
                    ):
                        key = (rec.file_path, rec.start_line)
                        prev = promoted_service_impls.get(key)
                        has_pre_auth = h.pre_auth_reads > 0 or bool(prev and prev[1])
                        has_priv_delta = h.privilege_delta or bool(prev and prev[2])
                        promoted_service_impls[key] = (rec, has_pre_auth, has_priv_delta)
            all_handlers.extend(handlers)

        # Layer 2c: C/C++ struct IPC dispatch tables (e.g., g_cmIpcHandler[] / g_hksIpcMessageHandler[])
        existing_handler_keys = {(h.file_path, h.method_name) for h in all_handlers}
        for ch in analyze_c_dispatch_table_handlers(repo_root, src_files=file_index.all_c_cpp_files):
            if (ch.file_path, ch.method_name) not in existing_handler_keys:
                existing_handler_keys.add((ch.file_path, ch.method_name))
                all_handlers.append(ch)

        recompute_privilege_deltas(all_handlers)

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
            # Downweight client-side CallbackStub / frameworks stubs so privileged SA server stubs under services/ rank first
            cls_low = h.class_name.lower()
            path_low = h.file_path.lower()
            if "callback" in cls_low or "callback_stub" in path_low or "listener_stub" in path_low:
                score -= 35.0
            elif path_low.startswith("frameworks/") and not path_low.startswith("services/"):
                score -= 20.0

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

        # Layer 2a+: Promote high-signal 1-hop delegated ServiceImpl methods into first-class SA_IPC nodes
        seen_sa_pairs = {(n.file_path, n.symbol) for n in nodes}
        for (_, _), (rec, has_pre_auth, has_priv_delta) in promoted_service_impls.items():
            sym = f"{rec.class_name}::{rec.method_name}"
            if (rec.file_path, sym) in seen_sa_pairs:
                continue
            seen_sa_pairs.add((rec.file_path, sym))
            svc_score = 32.0
            if untrusted_reachable:
                svc_score += 14.0
            if rec.sensitive_sinks:
                svc_score += 18.0
            if not rec.auth_checks:
                svc_score += 10.0
            if has_pre_auth:
                svc_score += 6.0
            if has_priv_delta:
                svc_score += 10.0
            fp_low = rec.file_path.lower()
            if fp_low.startswith("services/") or "/services/" in fp_low or "/server/" in fp_low:
                svc_score += 8.0
            elif fp_low.startswith("frameworks/"):
                svc_score -= 10.0
            node_id = f"{target.name}::SVC_IMPL::{rec.file_path}::{sym}:{rec.start_line}"
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    repo=target.name,
                    module_group=f"{_module_group_for_path(rec.file_path)}::{rec.class_name}",
                    archetype="SA_IPC",
                    file_path=rec.file_path,
                    start_line=rec.start_line,
                    end_line=rec.end_line,
                    symbol=sym,
                    selinux_callers=sorted_callers,
                    auth_summary={
                        "promoted_from_stub_delegate": True,
                        "service_auth_checks": [{"line": ln, "fn": fn} for ln, fn in rec.auth_checks],
                        "sensitive_sinks": [{"line": ln, "fn": fn} for ln, fn in rec.sensitive_sinks[:15]],
                        "untrusted_selinux_reachable": untrusted_reachable,
                    },
                    pre_auth_reads=1 if has_pre_auth else 0,
                    privilege_delta=has_priv_delta,
                    priority_score=round(max(0.0, svc_score), 2),
                )
            )

        # Layer 2b: OpenHarmony 6.0 / 7.0 IDL-generated SA RPC server implementations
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
            for entry in analyze_dsoftbus_repo(repo_root):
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
            for entry in analyze_media_repo(repo_root):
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
        if nodes:
            self._apply_git_heat(target, nodes)

        # Layer 4b: Disciplined Hot-Service Window Fallback for top unmapped pre-baseline Git-Heat OS files
        # Strictly prioritize 0-node unmapped hot files first, plus a small separate quota for 1-node sparsely-mapped hot files.
        primary_count = len(nodes)
        max_unmapped_hot = 10 if primary_count < 12 else (6 if primary_count < 40 else 10)
        max_sparse_hot = 4
        git_root = self.cfg.resolve_git_repo_path(target.name)
        baseline_ref = self.cfg.resolve_baseline_ref(target.name)
        heat_map = compute_pre_baseline_git_heat(git_root, baseline_ref) if baseline_ref else {}
        if heat_map and max_unmapped_hot > 0:
            file_node_ranges: dict[str, list[tuple[int, int]]] = {}
            for n in nodes:
                file_node_ranges.setdefault(n.file_path, []).append((n.start_line, n.end_line))
            skip_toks = ("test/", "unittest/", "fuzztest/", "mock/", "benchmark/")
            lite_toks = ("liteos/", "liteos_m/", "liteos_a/", "mini/")
            unmapped_hot: list[tuple[float, Path]] = []
            sparse_hot: list[tuple[float, Path]] = []
            for fp, hscore in heat_map.items():
                fp_low = fp.lower()
                existing_cnt = len(file_node_ranges.get(fp, ()))
                if existing_cnt >= 2 or not fp_low.endswith((".c", ".cc", ".cpp", ".cxx")):
                    continue
                if any(tok in fp_low for tok in skip_toks):
                    continue
                full_p = repo_root / fp
                if full_p.is_file():
                    bonus = 5.0 if ("/services/" in fp_low or fp_low.startswith("services/") or "/server/" in fp_low) else 0.0
                    if any(tok in fp_low for tok in lite_toks):
                        bonus -= 4.0
                    if existing_cnt == 0:
                        unmapped_hot.append((hscore + bonus, full_p))
                    else:
                        sparse_hot.append((hscore + bonus, full_p))
            unmapped_hot.sort(key=lambda t: (-t[0], str(t[1])))
            sparse_hot.sort(key=lambda t: (-t[0], str(t[1])))
            top_unmapped_paths = [p for _, p in unmapped_hot[:max_unmapped_hot]] + [
                p for _, p in sparse_hot[:max_sparse_hot]
            ]
            if top_unmapped_paths:
                for entry in analyze_engine_subdir(
                    repo_root,
                    explicit_files=top_unmapped_paths,
                    archetype="NATIVE_SINK",
                ):
                    existing_ranges = file_node_ranges.get(entry.file_path, ())
                    if any(not (entry.end_line < s or entry.start_line > e) for s, e in existing_ranges):
                        continue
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
