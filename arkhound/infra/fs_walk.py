"""Fast, directory-pruned repository file walker and single-pass file index.

Uses `os.walk` with in-place `dirnames[:]` pruning so traversal NEVER descends into
`.git/`, build outputs (`out/`, `build/`), or test/mock/benchmark directories.
Avoids repeated full-tree `Path.rglob("*")` scans across large (58 GB+) offline repos.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ALWAYS_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".repo",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "out",
        "build",
        "cmake-build-debug",
        "cmake-build-release",
        ".idea",
        ".vscode",
    }
)

TEST_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "unittest",
        "unittests",
        "fuzztest",
        "fuzztests",
        "moduletest",
        "systemtest",
        "mock",
        "mocks",
        "benchmark",
        "benchmarks",
        "testdata",
        "example",
        "examples",
    }
)

CPP_SRC_EXTS: frozenset[str] = frozenset({".c", ".cc", ".cpp", ".cxx"})
HEADER_EXTS: frozenset[str] = frozenset({".h", ".hpp", ".hh"})
RUST_EXTS: frozenset[str] = frozenset({".rs"})
JS_TS_EXTS: frozenset[str] = frozenset({".ets", ".ts", ".js", ".mjs", ".cjs"})
PY_EXTS: frozenset[str] = frozenset({".py"})
IDL_EXTS: frozenset[str] = frozenset({".idl"})
ALL_CODE_EXTS: frozenset[str] = CPP_SRC_EXTS | HEADER_EXTS | IDL_EXTS | RUST_EXTS | JS_TS_EXTS | PY_EXTS


def walk_repo_files(
    root: Path,
    *,
    exts: set[str] | frozenset[str] | None = None,
    include_tests: bool = False,
    max_files: int | None = None,
    extra_skip_dirs: set[str] | frozenset[str] | None = None,
) -> list[Path]:
    """Walk `root` with in-place directory pruning (never enters `.git/` or test dirs)."""
    if not root.exists():
        return []
    skip = set(ALWAYS_SKIP_DIRS)
    if not include_tests:
        skip.update(TEST_SKIP_DIRS)
    if extra_skip_dirs:
        skip.update(d.lower() for d in extra_skip_dirs)

    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in-place so os.walk never stats files inside skipped directories
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in skip)
        base = Path(dirpath)
        for fname in sorted(filenames):
            if exts is not None:
                dot = fname.rfind(".")
                ext = fname[dot:].lower() if dot != -1 else ""
                if ext not in exts:
                    continue
            out.append(base / fname)
            if max_files is not None and len(out) >= max_files:
                return out
    return out


@dataclass(slots=True)
class RepoFileIndex:
    """Single-pass categorized file inventory for a target repository."""

    repo_root: Path
    cpp_files: list[Path] = field(default_factory=list)
    c_files: list[Path] = field(default_factory=list)
    header_files: list[Path] = field(default_factory=list)
    idl_files: list[Path] = field(default_factory=list)
    rust_files: list[Path] = field(default_factory=list)
    js_ts_files: list[Path] = field(default_factory=list)
    sa_profile_files: list[Path] = field(default_factory=list)

    @property
    def all_c_cpp_files(self) -> list[Path]:
        return [*self.cpp_files, *self.c_files]

    @property
    def total_code_files(self) -> int:
        return (
            len(self.cpp_files)
            + len(self.c_files)
            + len(self.header_files)
            + len(self.idl_files)
            + len(self.rust_files)
            + len(self.js_ts_files)
        )

    @classmethod
    def build(cls, repo_root: Path, *, subdir: str | None = None) -> "RepoFileIndex":
        scan_root = (repo_root / subdir) if subdir else repo_root
        idx = cls(repo_root=repo_root)
        if not scan_root.exists():
            return idx

        skip = ALWAYS_SKIP_DIRS | TEST_SKIP_DIRS
        for dirpath, dirnames, filenames in os.walk(scan_root):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in skip)
            base = Path(dirpath)
            in_sa_profile = base.name.lower() == "sa_profile"
            for fname in sorted(filenames):
                dot = fname.rfind(".")
                ext = fname[dot:].lower() if dot != -1 else ""
                p = base / fname
                if in_sa_profile and ext in {".json", ".xml"}:
                    idx.sa_profile_files.append(p)
                elif ext in {".cpp", ".cc", ".cxx"}:
                    idx.cpp_files.append(p)
                elif ext == ".c":
                    idx.c_files.append(p)
                elif ext in HEADER_EXTS:
                    idx.header_files.append(p)
                elif ext == ".idl":
                    idx.idl_files.append(p)
                elif ext == ".rs":
                    idx.rust_files.append(p)
                elif ext in JS_TS_EXTS:
                    idx.js_ts_files.append(p)
        return idx
