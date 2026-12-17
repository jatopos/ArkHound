"""Lightweight opt-in Variant-Hunt sibling expansion (`--variant-hunt`, OFF by default).

Strictly bounded, zero-token candidate localization triggered ONLY after a finding
survives independent Tier-3 falsification (`SURVIVED`). Searches twin files
(e.g. `foo_optimized.cpp` <-> `foo.cpp`) and same-directory sibling functions sharing
the seed finding's exact root-cause primitive anchors, capping candidates tightly
(`max_per_seed=3`, `max_total=12`) so every synthesized node still passes full
`deep_audit` -> cold-start Tier-3 `falsify` verification without token bloat.
"""

from __future__ import annotations

import re
from pathlib import Path

from arkhound.controller.state_db import FindingRecord, SurfaceNode
from arkhound.infra.fs_walk import walk_repo_files
from arkhound.infra.trust_slam.ipc_stub_parser import _find_matching_brace, _offset_to_line
from arkhound.infra.trust_slam.native_sink_parser import CPP_KEYWORDS, FUNC_DEF_RE

CODE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
TWIN_SUFFIX_RE = re.compile(
    r"(?:_optimized|_fast|_slow|_impl|_helper|_stub|_proxy|_client|_server|_v\d+|-inl)$",
    re.IGNORECASE,
)
CALL_OR_SCOPE_RE = re.compile(r"\b([A-Za-z_]\w*::[A-Za-z_]\w*|[A-Za-z_][A-Za-z0-9_]{5,})\s*\(")
GENERIC_CALLS: frozenset[str] = frozenset(
    {
        "return",
        "sizeof",
        "static_cast",
        "reinterpret_cast",
        "const_cast",
        "dynamic_cast",
        "printf",
        "snprintf",
        "ASSERT",
        "LIKELY",
        "UNLIKELY",
        "JSHandle",
        "JSMutableHandle",
        "JSTaggedValue",
        "RETURN_EXCEPTION_IF_ABRUPT_COMPLETION",
        "RETURN_VALUE_IF_ABRUPT_COMPLETION",
        "RETURN_IF_ABRUPT_COMPLETION",
        "RETURN_HANDLE_IF_ABRUPT_COMPLETION",
        "THROW_TYPE_ERROR_AND_RETURN",
        "THROW_RANGE_ERROR_AND_RETURN",
        "THROW_SYNTAX_ERROR_AND_RETURN",
        "LOG_ECMA",
        "HILOG_ERROR",
        "HILOG_WARN",
        "HILOG_INFO",
        "HILOG_DEBUG",
        "AUDIO_ERR_LOG",
        "AUDIO_INFO_LOG",
        "CHECK_AND_RETURN_RET_LOG",
        "CHECK_AND_RETURN_LOG",
        "make_shared",
        "make_unique",
        "push_back",
        "emplace_back",
        "length",
        "empty",
        "size",
        "begin",
        "end",
        "IsHole",
        "IsNull",
        "IsUndefined",
        "IsString",
        "IsNumber",
        "IsHeapObject",
        "IsECMAObject",
        "IsException",
    }
)


def _normalize_stem(path: Path) -> str:
    stem = path.stem
    prev = None
    while stem != prev:
        prev = stem
        stem = TWIN_SUFFIX_RE.sub("", stem)
    return stem.lower()


def _extract_primitive_anchors(repo_root: Path, finding: FindingRecord) -> list[str]:
    """Extract up to 4 specific callee/primitive tokens near the confirmed trigger line."""
    full_path = repo_root / finding.file_path
    snippet = ""
    if full_path.is_file():
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        lo = max(0, finding.trigger_line - 6)
        hi = min(len(lines), finding.trigger_line + 4)
        snippet = "\n".join(lines[lo:hi])

    combined = f"{snippet}\n{finding.root_predicate}\n{finding.root_cause}"
    scored: dict[str, int] = {}
    for m in CALL_OR_SCOPE_RE.finditer(combined):
        tok = m.group(1)
        short = tok.split("::")[-1]
        if short in CPP_KEYWORDS or short in GENERIC_CALLS or tok in GENERIC_CALLS:
            continue
        if len(short) < 6:
            continue
        # Strongly prefer qualified calls (`ElementAccessor::Get`, `LayoutInfo::GetAttr`) or snippet hits
        weight = 3 if "::" in tok else 1
        if tok in snippet:
            weight += 3
        scored[tok] = max(scored.get(tok, 0), weight)

    ranked = sorted(scored.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))
    return [tok for tok, _ in ranked[:4]]


def _enclosing_func_range(text: str, target_line: int) -> tuple[int, int, str]:
    """Locate the enclosing C/C++ function (start_line, end_line, symbol) around `target_line`."""
    best: tuple[int, int, str] | None = None
    for m in FUNC_DEF_RE.finditer(text):
        sym = m.group(1)
        if sym.split("::")[-1] in CPP_KEYWORDS:
            continue
        sl = _offset_to_line(text, m.start())
        if sl > target_line:
            break
        el = _offset_to_line(text, _find_matching_brace(text, m.end() - 1))
        if sl <= target_line <= el:
            best = (sl, el, sym)
    if best is not None:
        return best
    total = len(text.splitlines())
    return max(1, target_line - 35), min(total, target_line + 35), f"line_{target_line}"


def find_variant_nodes(
    *,
    repo_root: Path,
    seeds: list[FindingRecord],
    archetype: str,
    required_subdir: str | None = None,
    existing_locs: set[tuple[str, int]] | None = None,
    max_per_seed: int = 3,
    max_total: int = 12,
) -> list[SurfaceNode]:
    """Deterministically locate bounded sibling/twin variant nodes from confirmed SURVIVED findings."""
    if not seeds or max_total <= 0:
        return []

    seen_locs = set(existing_locs or set())
    for s in seeds:
        seen_locs.add((s.file_path, s.trigger_line))

    emitted: list[SurfaceNode] = []
    seen_node_ranges: set[tuple[str, int, int]] = set()
    scan_root = (repo_root / required_subdir) if required_subdir else repo_root

    for seed in seeds:
        if len(emitted) >= max_total:
            break
        anchors = _extract_primitive_anchors(repo_root, seed)
        if not anchors:
            continue

        seed_path = repo_root / seed.file_path
        seed_stem = _normalize_stem(seed_path)
        seed_dir = seed_path.parent if seed_path.parent.exists() else scan_root

        # Candidate search scope: twin-stem files first, then same-directory files inside `scan_root`
        cand_files: list[tuple[int, Path]] = []
        search_base = scan_root if (required_subdir and scan_root.exists()) else seed_dir
        if not search_base.exists():
            continue

        iter_paths = (
            walk_repo_files(search_base, exts=CODE_EXTS, include_tests=False)
            if required_subdir
            else sorted(
                p for p in search_base.iterdir() if p.is_file() and p.suffix.lower() in CODE_EXTS
            )
        )
        for p in iter_paths:
            rel = p.relative_to(repo_root).as_posix()
            p_stem = _normalize_stem(p)
            if rel != seed.file_path and p_stem == seed_stem:
                priority_tier = 0  # Exact twin file (e.g. json_stringifier.cpp <-> json_stringifier_optimized.cpp)
            elif rel == seed.file_path:
                priority_tier = 1  # Same-file sibling function
            elif p.parent == seed_path.parent:
                priority_tier = 2  # Sibling file in same directory
            else:
                priority_tier = 3
            cand_files.append((priority_tier, p))

        cand_files.sort(key=lambda x: (x[0], x[1].as_posix()))

        per_seed_hits: list[tuple[int, int, str, int, int, str, str]] = []
        for p_tier, cand_path in cand_files:
            rel = cand_path.relative_to(repo_root).as_posix()
            text = cand_path.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            for anchor in anchors:
                pat = re.compile(rf"\b{re.escape(anchor)}\s*\(")
                for m in pat.finditer(text):
                    hit_line = _offset_to_line(text, m.start())
                    # Skip the seed's own immediate neighborhood and already-reported locations
                    if rel == seed.file_path and abs(hit_line - seed.trigger_line) <= 25:
                        continue
                    if any(fp == rel and abs(ln - hit_line) <= 8 for fp, ln in seen_locs):
                        continue
                    sl, el, sym = _enclosing_func_range(text, hit_line)
                    if (rel, sl, el) in seen_node_ranges:
                        continue
                    # Bonus when twin file has the exact same function name or multiple anchors match
                    func_body = "\n".join(lines[sl - 1 : el])
                    anchor_count = sum(1 for a in anchors if a in func_body)
                    per_seed_hits.append((p_tier, -anchor_count, rel, sl, el, sym, anchor))
                    seen_node_ranges.add((rel, sl, el))
                    break  # At most 1 match per anchor per file before sorting

        per_seed_hits.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
        added_for_seed = 0
        for p_tier, neg_cnt, rel, sl, el, sym, anchor in per_seed_hits:
            if added_for_seed >= max_per_seed or len(emitted) >= max_total:
                break
            node_id = f"{seed.repo}::VARIANT::{rel}::{sym}:{sl}"
            emitted.append(
                SurfaceNode(
                    node_id=node_id,
                    repo=seed.repo,
                    module_group=Path(rel).parent.as_posix() or seed.repo,
                    archetype=archetype,
                    file_path=rel,
                    start_line=sl,
                    end_line=el,
                    symbol=sym,
                    auth_summary={
                        "variant_seed": {
                            "seed_finding_id": seed.finding_id,
                            "seed_location": f"{seed.file_path}:{seed.trigger_line}",
                            "seed_cwe": seed.cwe_id or "CWE-0",
                            "seed_title": seed.title,
                            "seed_root_cause": seed.root_cause[:260],
                            "matched_anchor": anchor,
                            "anchor_overlap": -neg_cnt,
                            "twin_file": p_tier == 0,
                        }
                    },
                    priority_score=round(120.0 - p_tier * 10.0 + (-neg_cnt) * 8.0, 2),
                    status="UNVISITED",
                )
            )
            seen_locs.add((rel, sl))
            added_for_seed += 1

    return emitted
