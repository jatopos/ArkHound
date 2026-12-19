"""Zero-copy virtual sub-module sharding for large repositories.

Partitions large C/C++/Rust/ArkTS repositories (>35 source files) into cohesive
logical mini-repos (typically 5-28 source files each) using build-unit boundaries
(`BUILD.gn`, `CMakeLists.txt`, `Cargo.toml`, `package.json`, `Makefile`) and
directory hierarchy — with ZERO file copying and ZERO `.git` disruption.

Benefits for large OpenHarmony repositories:
1. Prevents a single noisy subsystem from consuming the entire frontier quota.
2. Gives audit workers a compact "mini-repo file map" in their KV-cached prefix,
   encouraging fast `subdir`-scoped interprocedural & contract (`requires`/`ensures`)
   reasoning while keeping full-repo escape hatches for cross-module callers and L2 bisect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arkhound.infra.fs_walk import ALL_CODE_EXTS, HEADER_EXTS, walk_repo_files
from arkhound.infra.info_theory import compute_structural_entropy_couplings

BUILD_MARKERS: frozenset[str] = frozenset(
    {
        "BUILD.gn",
        "CMakeLists.txt",
        "Cargo.toml",
        "package.json",
        "Makefile",
        "Android.bp",
        "meson.build",
    }
)
GENERIC_CONTAINER_DIRS: frozenset[str] = frozenset(
    {
        "src",
        "source",
        "sources",
        "include",
        "inc",
        "hdr",
        "header",
        "headers",
        "impl",
        "internal",
        "private",
        "public",
        "common",
    }
)


@dataclass(slots=True)
class SubModuleShard:
    """Logical zero-copy mini-repo slice inside a larger repository."""

    shard_id: str  # Repo-relative POSIX dir path (`.` when repo is already small)
    files: list[str] = field(default_factory=list)
    src_count: int = 0
    header_count: int = 0
    has_build_file: bool = False
    coupled_shards: list[str] = field(default_factory=list)
    coupled_files: list[str] = field(default_factory=list)


def _has_build_marker(dir_path: Path, cache: dict[Path, bool]) -> bool:
    cached = cache.get(dir_path)
    if cached is not None:
        return cached
    found = any((dir_path / m).is_file() for m in BUILD_MARKERS)
    cache[dir_path] = found
    return found


def _normalize_shard_dir(rel_dir: str) -> str:
    """Strip trailing generic `src`/`include` wrappers so header+source live in the same mini-repo shard."""
    parts = [p for p in rel_dir.replace("\\", "/").split("/") if p and p != "."]
    while len(parts) > 1 and parts[-1].lower() in GENERIC_CONTAINER_DIRS:
        parts.pop()
    return "/".join(parts) if parts else "."


def _find_initial_shard(repo_root: Path, rel_path: str, build_cache: dict[Path, bool]) -> tuple[str, bool]:
    """Assign `rel_path` to its nearest non-root build-unit directory, else a depth-2 directory anchor."""
    parts = Path(rel_path).parts
    dir_parts = parts[:-1]
    if not dir_parts:
        return ".", False

    # Walk upward from file's directory to find nearest build marker below repo_root
    for depth in range(len(dir_parts), 0, -1):
        cand_rel = "/".join(dir_parts[:depth])
        cand_abs = repo_root / cand_rel
        if _has_build_marker(cand_abs, build_cache):
            return _normalize_shard_dir(cand_rel), True

    # Fallback when no nested build marker exists: anchor at depth <= 2 (skipping `src`/`include` wrappers)
    anchor_parts = list(dir_parts[: min(3, len(dir_parts))])
    while len(anchor_parts) > 1 and anchor_parts[-1].lower() in GENERIC_CONTAINER_DIRS:
        anchor_parts.pop()
    return ("/".join(anchor_parts[:2]) if len(anchor_parts) >= 2 else anchor_parts[0]), False


def _split_oversized_shard(
    shard_id: str,
    rel_files: list[str],
    *,
    max_src_files: int,
) -> dict[str, list[str]]:
    """Subdivide an oversized shard (> max_src_files) one meaningful directory level deeper."""
    prefix_parts = [] if shard_id == "." else shard_id.split("/")
    prefix_len = len(prefix_parts)
    sub_buckets: dict[str, list[str]] = {}

    for rel in rel_files:
        parts = rel.split("/")
        dir_parts = parts[:-1]
        # Skip over generic container dirs (`src`/`include`) right after shard_id to find meaningful sub-dir
        idx = prefix_len
        while idx < len(dir_parts) and dir_parts[idx].lower() in GENERIC_CONTAINER_DIRS:
            idx += 1
        if idx < len(dir_parts):
            sub_id = "/".join(dir_parts[: idx + 1])
        else:
            sub_id = shard_id
        sub_buckets.setdefault(sub_id, []).append(rel)

    # Only accept split if it actually created >= 2 non-trivial buckets
    if len(sub_buckets) <= 1:
        return {shard_id: rel_files}

    # Recursively split any sub-bucket that is STILL oversized (bounded by path depth)
    final: dict[str, list[str]] = {}
    for sub_id, sub_files in sub_buckets.items():
        sub_src = sum(1 for f in sub_files if Path(f).suffix.lower() not in HEADER_EXTS)
        if sub_src > max_src_files and sub_id != shard_id:
            final.update(_split_oversized_shard(sub_id, sub_files, max_src_files=max_src_files))
        else:
            final[sub_id] = sub_files
    return final


def partition_repo_into_shards(
    repo_root: Path,
    *,
    files: list[Path] | None = None,
    small_repo_threshold: int = 35,
    min_src_files: int = 3,
    max_src_files: int = 28,
) -> dict[str, SubModuleShard]:
    """Partition `repo_root` into zero-copy logical sub-module shards.

    Small repositories (<= `small_repo_threshold` non-test source files) stay as a single `.` shard.
    """
    resolved_root = repo_root.resolve()
    all_files = (
        files
        if files is not None
        else walk_repo_files(resolved_root, exts=ALL_CODE_EXTS, include_tests=False)
    )
    rel_files: list[str] = []
    for p in all_files:
        try:
            rel_files.append(p.resolve().relative_to(resolved_root).as_posix())
        except ValueError:
            try:
                rel_files.append(p.relative_to(repo_root).as_posix())
            except ValueError:
                continue
    rel_files = sorted(set(rel_files))

    total_src = sum(1 for f in rel_files if Path(f).suffix.lower() not in HEADER_EXTS)
    total_hdr = len(rel_files) - total_src
    if total_src <= small_repo_threshold:
        return {
            ".": SubModuleShard(
                shard_id=".",
                files=rel_files,
                src_count=total_src,
                header_count=total_hdr,
                has_build_file=True,
            )
        }

    build_cache: dict[Path, bool] = {}
    raw_buckets: dict[str, list[str]] = {}
    has_build: dict[str, bool] = {}

    for rel in rel_files:
        sid, is_bld = _find_initial_shard(resolved_root, rel, build_cache)
        raw_buckets.setdefault(sid, []).append(rel)
        has_build[sid] = has_build.get(sid, False) or is_bld

    # Pass 2: Split oversized shards (> max_src_files) one level deeper
    split_buckets: dict[str, list[str]] = {}
    split_build: dict[str, bool] = {}
    for sid, bfiles in raw_buckets.items():
        b_src = sum(1 for f in bfiles if Path(f).suffix.lower() not in HEADER_EXTS)
        if b_src > max_src_files:
            sub_map = _split_oversized_shard(sid, bfiles, max_src_files=max_src_files)
            for sub_id, sub_files in sub_map.items():
                split_buckets.setdefault(sub_id, []).extend(sub_files)
                split_build[sub_id] = split_build.get(sub_id, False) or _has_build_marker(
                    resolved_root / sub_id, build_cache
                )
        else:
            split_buckets.setdefault(sid, []).extend(bfiles)
            split_build[sid] = split_build.get(sid, False) or has_build.get(sid, False)

    # Pass 3: Merge tiny non-build-unit shards (< min_src_files) into parent when parent stays bounded
    merged_buckets: dict[str, list[str]] = dict(split_buckets)
    for sid in sorted(list(merged_buckets.keys()), key=lambda s: s.count("/"), reverse=True):
        if sid == "." or sid not in merged_buckets:
            continue
        bfiles = merged_buckets[sid]
        b_src = sum(1 for f in bfiles if Path(f).suffix.lower() not in HEADER_EXTS)
        if b_src >= min_src_files or split_build.get(sid, False):
            continue
        parent = sid.rsplit("/", 1)[0] if "/" in sid else "."
        if parent in merged_buckets:
            parent_src = sum(1 for f in merged_buckets[parent] if Path(f).suffix.lower() not in HEADER_EXTS)
            if parent_src + b_src <= max_src_files + 8:
                merged_buckets[parent].extend(bfiles)
                del merged_buckets[sid]

    # Pass 3b: Pair header-only `.../include/<sub>` shards with matching `.../src/<sub>` shards
    for sid in list(merged_buckets.keys()):
        if sid not in merged_buckets or sid == ".":
            continue
        bfiles = merged_buckets[sid]
        if any(Path(f).suffix.lower() not in HEADER_EXTS for f in bfiles):
            continue
        parts = sid.split("/")
        for idx, seg in enumerate(parts):
            if seg.lower() in {"include", "inc", "hdr", "header", "headers"}:
                paired = False
                for src_seg in ("src", "source", "sources"):
                    cand = "/".join([*parts[:idx], src_seg, *parts[idx + 1 :]])
                    if cand in merged_buckets and cand != sid:
                        merged_buckets[cand].extend(bfiles)
                        del merged_buckets[sid]
                        paired = True
                        break
                if paired:
                    break

    shards: dict[str, SubModuleShard] = {}
    for sid, bfiles in sorted(merged_buckets.items()):
        uniq = sorted(set(bfiles))
        src_c = sum(1 for f in uniq if Path(f).suffix.lower() not in HEADER_EXTS)
        hdr_c = len(uniq) - src_c
        shards[sid] = SubModuleShard(
            shard_id=sid,
            files=uniq,
            src_count=src_c,
            header_count=hdr_c,
            has_build_file=split_build.get(sid, False),
        )

    # Pass 4: 2D Structural Entropy (ΔH^2D < 0) cross-directory coupling discovery
    if len(shards) > 1:
        couplings = compute_structural_entropy_couplings(
            resolved_root, {sid: sh.files for sid, sh in shards.items()}
        )
        for sid, edges in couplings.items():
            sh = shards.get(sid)
            if sh is None:
                continue
            sh.coupled_shards = [e.partner_shard for e in edges]
            cfiles: list[str] = []
            for e in edges:
                for cf in e.coupled_files:
                    if cf not in cfiles:
                        cfiles.append(cf)
            sh.coupled_files = cfiles[:10]
    return shards


def assign_file_to_shard(rel_path: str, shards: dict[str, SubModuleShard]) -> str:
    """Resolve `rel_path` to its owning shard_id via longest directory prefix match."""
    if not shards or (len(shards) == 1 and "." in shards):
        return "."
    norm = rel_path.replace("\\", "/").lstrip("/")
    parts = norm.split("/")[:-1]
    for depth in range(len(parts), 0, -1):
        cand = "/".join(parts[:depth])
        if cand in shards:
            return cand
    return "." if "." in shards else next(iter(shards))


def build_shard_context_summary(shard: SubModuleShard, *, max_files: int = 24) -> dict[str, Any]:
    """Build a compact mini-repo file overview for KV-cached worker prefixes."""
    src_files = [f for f in shard.files if Path(f).suffix.lower() not in HEADER_EXTS]
    hdr_files = [f for f in shard.files if Path(f).suffix.lower() in HEADER_EXTS]
    # Show source files first (up to 16), then headers to fill `max_files`
    shown_src = src_files[: min(16, max_files)]
    shown_hdr = hdr_files[: max(0, max_files - len(shown_src))]
    shown = shown_src + shown_hdr
    return {
        "shard_root": shard.shard_id,
        "src_count": shard.src_count,
        "header_count": shard.header_count,
        "files_shown": shown,
        "total_files": len(shard.files),
        "coupled_shards": list(shard.coupled_shards),
        "coupled_files": list(shard.coupled_files),
    }
