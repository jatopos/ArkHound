"""Sandboxed read-only source-code inspection & C++ symbol navigation tools for audit workers."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from arkhound.infra.fs_walk import ALL_CODE_EXTS, TEST_SKIP_DIRS, walk_repo_files

SKILLS_DIR = Path(__file__).resolve().parent.parent / "infra" / "skills"
CPP_EXTS = ALL_CODE_EXTS
_HAS_RG_GLOBAL: bool | None = None
_VALID_GIT_REF_CACHE: dict[tuple[Path, str], str] = {}
SHA40_OR_SHORT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

# Exact directory exclusions for ripgrep (NEVER use `!*test*` which silently hides `attest`, `latest`, `contest`!)
_RG_TEST_EXCLUDE_GLOBS: tuple[str, ...] = (
    "!**/test/**",
    "!**/tests/**",
    "!**/unittest/**",
    "!**/unittests/**",
    "!**/fuzztest/**",
    "!**/fuzztests/**",
    "!**/moduletest/**",
    "!**/systemtest/**",
    "!**/mock/**",
    "!**/mocks/**",
    "!**/benchmark/**",
    "!**/benchmarks/**",
    "!**/testdata/**",
    "!**/*_test.*",
    "!**/*_unittest.*",
    "!**/*_fuzztest.*",
)


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env

OPENAI_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_lines",
            "description": "Read a line range from a source or header file relative to the repository root.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Repository-relative file path"},
                    "start_line": {"type": "integer", "description": "1-based start line"},
                    "end_line": {"type": "integer", "description": "1-based inclusive end line (max 300 lines)"},
                },
                "required": ["file_path", "start_line", "end_line"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "Search regex/text pattern across non-test repository files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Regex or literal pattern"},
                    "subdir": {"type": "string", "description": "Optional subdirectory to restrict search"},
                    "max_hits": {"type": "integer", "description": "Max matches (default 25)"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_definition",
            "description": "Find C/C++ function, method, class, or struct definition sites for a symbol.",
            "parameters": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "Symbol name or Class::Method"},
                    "subdir": {"type": "string", "description": "Optional subdirectory to restrict search"},
                    "max_hits": {"type": "integer", "description": "Max matches (default 15)"},
                },
                "required": ["symbol"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_callers",
            "description": "Find non-test call sites invoking a C/C++ function or method.",
            "parameters": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "Method or function name"},
                    "subdir": {"type": "string", "description": "Optional subdirectory to restrict search"},
                    "max_hits": {"type": "integer", "description": "Max matches (default 25)"},
                },
                "required": ["symbol"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_files",
            "description": "Find repository files matching a glob pattern (e.g. '*stub*.cpp' or '*.h').",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Filename or path glob pattern"},
                    "max_results": {"type": "integer", "description": "Max files returned (default 40)"},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "git_blame_line",
            "description": "Run git blame on a specific baseline line to inspect authorship/origin commit.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Repository-relative file path"},
                    "line_no": {"type": "integer", "description": "1-based line number"},
                },
                "required": ["file_path", "line_no"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "git_log_file",
            "description": "Inspect pre-baseline git commit subjects touching a file (strictly <= baseline ref).",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Repository-relative file path"},
                    "max_commits": {"type": "integer", "description": "Max commits (default 12, cap 25)"},
                },
                "required": ["file_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_file_outline",
            "description": "List classes, structs, functions, and methods with line numbers in a source file (avoids blind paging on large files).",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Repository-relative file path"},
                    "max_symbols": {"type": "integer", "description": "Max symbols returned (default 80)"},
                },
                "required": ["file_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "git_show_commit",
            "description": "Show commit summary and diff for a pre-baseline ancestor commit (strictly <= baseline ref).",
            "parameters": {
                "type": "object",
                "properties": {
                    "commit_sha": {"type": "string", "description": "Commit SHA (7-40 hex chars)"},
                    "file_path": {"type": "string", "description": "Optional repository-relative file path to scope diff"},
                },
                "required": ["commit_sha"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill_card",
            "description": "Read a distilled OpenHarmony audit skill card (pass 'list' to see available cards).",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_name": {"type": "string", "description": "Skill card filename or 'list'"},
                },
                "required": ["card_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "prune_context",
            "description": "Compact conversation history while retaining key grounded facts and file:line refs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keep_summary": {"type": "string", "description": "Concise factual summary with exact file:line refs"},
                },
                "required": ["keep_summary"],
            },
        },
    },
]

_CODE_FILES_CACHE: dict[Path, list[Path]] = {}
_MAX_CODE_FILES_CACHE_ENTRIES = 8


def clear_code_files_cache() -> None:
    """Release cached file lists and git ref caches to keep RSS bounded on 16 GB onsite machines."""
    _CODE_FILES_CACHE.clear()
    _VALID_GIT_REF_CACHE.clear()
    from arkhound.config import clear_baseline_ref_cache

    clear_baseline_ref_cache()


class RepoReadOnlyTools:
    """Strictly read-only tools scoped to `repo_root` so workers can trace multi-language call graphs efficiently."""

    def __init__(self, repo_root: Path, release_tag: str = "HEAD") -> None:
        global _HAS_RG_GLOBAL
        self.repo_root = repo_root.resolve()
        self.release_tag = release_tag
        if _HAS_RG_GLOBAL is None:
            _HAS_RG_GLOBAL = shutil.which("rg") is not None
        self._has_rg = _HAS_RG_GLOBAL

    def _safe_resolve(self, rel_path: str) -> Path:
        cleaned = rel_path.replace("\\", "/").lstrip("/")
        candidate = (self.repo_root / cleaned).resolve()
        if candidate != self.repo_root and self.repo_root not in candidate.parents:
            raise ValueError(f"Access denied outside repository root: {rel_path}")
        return candidate

    def dispatch(self, name: str, args: dict[str, Any]) -> str:
        if name == "read_lines":
            return self.read_lines(
                str(args.get("file_path", "")),
                int(args.get("start_line", 1)),
                int(args.get("end_line", 80)),
            )
        if name == "search_code":
            return self.search_code(
                str(args.get("query", "")),
                subdir=str(args.get("subdir", "")),
                max_hits=int(args.get("max_hits", 30)),
            )
        if name == "find_definition":
            return self.find_definition(
                str(args.get("symbol", "")),
                subdir=str(args.get("subdir", "")),
                max_hits=int(args.get("max_hits", 15)),
            )
        if name == "find_callers":
            return self.find_callers(
                str(args.get("symbol", "")),
                subdir=str(args.get("subdir", "")),
                max_hits=int(args.get("max_hits", 25)),
            )
        if name == "find_files":
            return self.find_files(str(args.get("pattern", "*")), max_results=int(args.get("max_results", 40)))
        if name == "git_blame_line":
            return self.git_blame_line(str(args.get("file_path", "")), int(args.get("line_no", 1)))
        if name == "git_log_file":
            return self.git_log_file(str(args.get("file_path", "")), max_commits=int(args.get("max_commits", 12)))
        if name == "get_file_outline":
            return self.get_file_outline(
                str(args.get("file_path", "")),
                max_symbols=int(args.get("max_symbols", 80)),
            )
        if name == "git_show_commit":
            return self.git_show_commit(
                str(args.get("commit_sha", "")),
                file_path=str(args.get("file_path", "")),
            )
        if name == "read_skill_card":
            return self.read_skill_card(str(args.get("card_name", "")))
        return f"[ERROR] Unknown tool: {name}"

    def _iter_code_files(self, search_root: Path) -> list[Path]:
        resolved = search_root.resolve()
        cached = _CODE_FILES_CACHE.get(resolved)
        if cached is not None:
            return cached
        out = walk_repo_files(resolved, exts=CPP_EXTS, include_tests=False)
        if len(_CODE_FILES_CACHE) >= _MAX_CODE_FILES_CACHE_ENTRIES:
            _CODE_FILES_CACHE.clear()
        _CODE_FILES_CACHE[resolved] = out
        return out

    def read_lines(self, file_path: str, start_line: int, end_line: int) -> str:
        try:
            target = self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not target.is_file():
            return f"[ERROR] File not found: {file_path}"
        start = max(1, start_line)
        end = min(start + 300, max(start, end_line))
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        if start > len(lines):
            return f"[ERROR] start_line {start} exceeds file length ({len(lines)})"
        end = min(end, len(lines))
        body = [f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1)]
        return f"--- {file_path} (lines {start}-{end} / {len(lines)}) ---\n" + "\n".join(body)

    def search_code(self, query: str, *, subdir: str = "", max_hits: int = 30) -> str:
        if not query.strip():
            return "[ERROR] Empty search query."
        try:
            search_root = self._safe_resolve(subdir) if subdir else self.repo_root
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not search_root.exists():
            return f"[ERROR] Directory not found: {subdir}"

        max_hits = max(1, min(max_hits, 60))
        if self._has_rg:
            rg_cmd = [
                "rg",
                "--threads",
                "2",
                "--line-number",
                "--no-heading",
                "--color",
                "never",
                "--max-count",
                "5",
            ]
            for g in _RG_TEST_EXCLUDE_GLOBS:
                rg_cmd.extend(["-g", g])
            rg_cmd.extend(["--", query, str(search_root)])
            try:
                proc = subprocess.run(
                    rg_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
                if proc.returncode in (0, 1):
                    lines = proc.stdout.splitlines()[:max_hits]
                    normalized: list[str] = []
                    root_str = str(self.repo_root).replace("\\", "/")
                    for ln in lines:
                        cleaned = ln.replace("\\", "/")
                        if cleaned.startswith(root_str + "/"):
                            cleaned = cleaned[len(root_str) + 1 :]
                        normalized.append(cleaned[:240])
                    return "\n".join(normalized) if normalized else f"[NO MATCHES] query={query}"
            except (OSError, subprocess.SubprocessError):
                pass

        try:
            pattern = re.compile(query)
        except re.error:
            pattern = re.compile(re.escape(query))
        hits: list[str] = []
        for path in self._iter_code_files(search_root):
            rel = path.relative_to(self.repo_root).as_posix()
            for idx, text_line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if pattern.search(text_line):
                    hits.append(f"{rel}:{idx}:{text_line.strip()[:180]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else f"[NO MATCHES] query={query}"

    @staticmethod
    def _peek_snippet(lines: list[str], start_idx_0: int, max_lines: int = 16) -> str:
        """Return a numbered concise IDE-style definition preview stopping early when the function body closes."""
        end_0 = min(len(lines), start_idx_0 + max_lines)
        out: list[str] = []
        depth = 0
        seen_open = False
        for i in range(start_idx_0, end_0):
            line = lines[i]
            out.append(f"  {i + 1}: {line[:200]}")
            for ch in line:
                if ch == "{":
                    depth += 1
                    seen_open = True
                elif ch == "}":
                    depth -= 1
            if seen_open and depth <= 0:
                break
        return "\n".join(out)

    @staticmethod
    def _looks_like_func_def_at(lines: list[str], idx_0: int) -> bool:
        """Check whether a function header starting at `idx_0` opens a body `{` within 3 lines (not a `;` declaration)."""
        window = "\n".join(lines[idx_0 : min(len(lines), idx_0 + 4)])
        brace_pos = window.find("{")
        semi_pos = window.find(";")
        if brace_pos == -1:
            return False
        return semi_pos == -1 or brace_pos < semi_pos

    def _rg_candidate_files(self, literal_or_regex: str, search_root: Path, *, fixed: bool = True) -> list[Path] | None:
        """Use ripgrep (`--threads 2`) to pre-filter candidate code files without falsely excluding `attest`/`latest`."""
        if not self._has_rg:
            return None
        cmd = [
            "rg",
            "--threads",
            "2",
            "--files-with-matches",
            "--color",
            "never",
        ]
        for g in _RG_TEST_EXCLUDE_GLOBS:
            cmd.extend(["-g", g])
        for ext_glob in ("*.c", "*.cc", "*.cpp", "*.cxx", "*.h", "*.hpp", "*.hh", "*.idl", "*.rs", "*.ets", "*.ts", "*.js", "*.py"):
            cmd.extend(["-g", ext_glob])
        if fixed:
            cmd.append("--fixed-strings")
        cmd.extend(["--", literal_or_regex, str(search_root)])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode not in (0, 1):
            return None
        out: list[Path] = []
        for ln in proc.stdout.splitlines():
            p = Path(ln.strip())
            if not p.is_file():
                continue
            try:
                rel_parts = {part.lower() for part in p.relative_to(self.repo_root).parts[:-1]}
            except ValueError:
                rel_parts = set()
            if rel_parts & TEST_SKIP_DIRS:
                continue
            out.append(p)
        return out

    def find_definition(self, symbol: str, *, subdir: str = "", max_hits: int = 15) -> str:
        """Locate C/C++ function, inline class method, class, struct, or enum definitions with concise peek bodies."""
        sym = symbol.strip()
        if not sym:
            return "[ERROR] Empty symbol."
        try:
            search_root = self._safe_resolve(subdir) if subdir else self.repo_root
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not search_root.exists():
            return f"[ERROR] Directory not found: {subdir}"
        esc = re.escape(sym)
        has_scope = "::" in sym
        if has_scope:
            cls_part, meth_part = sym.rsplit("::", 1)
            cls_short = cls_part.split("::")[-1].split("<", 1)[0].strip()
            qual_pat = rf"{re.escape(cls_part)}(?:<[^<>;{{}}\r\n]{{1,80}}>)?::{re.escape(meth_part)}"
        else:
            cls_short = ""
            meth_part = sym
            qual_pat = rf"(?:(?:<[^<>;{{}}\r\n]{{1,80}}>)?::|\s){esc}"

        def_re = re.compile(
            rf"(?:{qual_pat}\s*\([^;]*\)\s*(?:const\s*)?(?:\{{|$)|\b(?:class|struct|enum(?:\s+class)?)\s+{esc}\b)"
        )
        rg_files = self._rg_candidate_files(meth_part, search_root, fixed=True)
        code_files = rg_files if rg_files is not None else self._iter_code_files(search_root)
        matches: list[tuple[str, int, list[str]]] = []

        # Pass 1: exact out-of-line method / top-level function / class / struct / enum definitions
        for path in code_files:
            rel = path.relative_to(self.repo_root).as_posix()
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for idx_0, line in enumerate(lines):
                if def_re.search(line) and (
                    re.search(rf"\b(?:class|struct|enum(?:\s+class)?)\s+{esc}\b", line)
                    or self._looks_like_func_def_at(lines, idx_0)
                ):
                    matches.append((rel, idx_0, lines))
                    if len(matches) >= max_hits:
                        break
            if len(matches) >= max_hits:
                break

        # Pass 2: For `Class::Method`, fall back to inline method definitions inside `class/struct Class` headers
        if not matches and has_scope and cls_short and meth_part:
            cls_def_re = re.compile(rf"\b(?:class|struct)\s+(?:[A-Z0-9_]+\s+)*{re.escape(cls_short)}\b[^;\n]*(?:\{{|:|$)")
            inline_meth_re = re.compile(
                rf"^\s*(?:(?:static|inline|virtual|constexpr|explicit|friend|PUBLIC_API)\s+)*"
                rf"(?:[\w:<>&*,~]+\s+)*{re.escape(meth_part)}\s*\("
            )
            cls_snake = re.sub(r"(?<!^)(?=[A-Z])", "_", cls_short).lower()
            candidate_files: list[Path] = []
            for path in code_files:
                txt = path.read_text(encoding="utf-8", errors="replace")
                if cls_def_re.search(txt) or (cls_snake and cls_snake in path.stem.lower()):
                    candidate_files.append(path)
            for path in candidate_files:
                rel = path.relative_to(self.repo_root).as_posix()
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                for idx_0, line in enumerate(lines):
                    if inline_meth_re.search(line) and self._looks_like_func_def_at(lines, idx_0):
                        matches.append((rel, idx_0, lines))
                        if len(matches) >= max_hits:
                            break
                if len(matches) >= max_hits:
                    break

        if not matches:
            return f"[NO DEFINITIONS] symbol={sym}"

        # Format top matches with concise IDE Peek-Definition previews to avoid redundant follow-up read_lines turns
        chunks: list[str] = []
        peek_limit = min(len(matches), 3)
        for i, (rel, idx_0, lines) in enumerate(matches):
            if i < peek_limit:
                snippet = self._peek_snippet(lines, idx_0, max_lines=16)
                chunks.append(f"--- {rel}:{idx_0 + 1} ---\n{snippet}")
            else:
                chunks.append(f"{rel}:{idx_0 + 1}: {lines[idx_0].strip()[:200]}")
        return "\n".join(chunks)[:5000]

    def find_callers(self, symbol: str, *, subdir: str = "", max_hits: int = 25) -> str:
        """Locate non-test call sites invoking `symbol(...)` (excluding obvious function definitions)."""
        sym = symbol.strip().split("::")[-1]
        if not sym:
            return "[ERROR] Empty symbol."
        try:
            search_root = self._safe_resolve(subdir) if subdir else self.repo_root
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not search_root.exists():
            return f"[ERROR] Directory not found: {subdir}"
        call_re = re.compile(rf"\b{re.escape(sym)}\s*\(")
        def_filter_re = re.compile(rf"::{re.escape(sym)}\s*\([^;]*\)\s*(?:const\s*)?\{{")
        hits: list[str] = []
        rg_files = self._rg_candidate_files(sym, search_root, fixed=True)
        code_files = rg_files if rg_files is not None else self._iter_code_files(search_root)
        for path in code_files:
            rel = path.relative_to(self.repo_root).as_posix()
            for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue
                if call_re.search(stripped) and not def_filter_re.search(stripped):
                    hits.append(f"{rel}:{idx}: {stripped[:200]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else f"[NO CALLERS] symbol={sym}"

    def find_files(self, pattern: str, *, max_results: int = 40) -> str:
        cap = max(1, min(max_results, 100))
        if self._has_rg:
            glob_pat = pattern if ("/" in pattern or "*" in pattern or "?" in pattern) else f"*{pattern}*"
            try:
                proc = subprocess.run(
                    [
                        "rg",
                        "--files",
                        "--threads",
                        "2",
                        "--color",
                        "never",
                        "-g",
                        "!.git/**",
                        "-g",
                        glob_pat,
                        str(self.repo_root),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    check=False,
                )
                if proc.returncode in (0, 1):
                    root_str = str(self.repo_root).replace("\\", "/")
                    matches: list[str] = []
                    for ln in proc.stdout.splitlines():
                        cleaned = ln.replace("\\", "/")
                        if cleaned.startswith(root_str + "/"):
                            cleaned = cleaned[len(root_str) + 1 :]
                        matches.append(cleaned)
                        if len(matches) >= cap:
                            break
                    return "\n".join(matches) if matches else f"[NO FILES] pattern={pattern}"
            except (OSError, subprocess.SubprocessError):
                pass

        matches = []
        for p in walk_repo_files(self.repo_root, include_tests=True):
            rel = p.relative_to(self.repo_root).as_posix()
            if fnmatch.fnmatch(p.name, pattern) or fnmatch.fnmatch(rel, pattern):
                matches.append(rel)
                if len(matches) >= cap:
                    break
        return "\n".join(matches) if matches else f"[NO FILES] pattern={pattern}"

    def get_file_outline(self, file_path: str, *, max_symbols: int = 80) -> str:
        """Return a concise symbol outline (line number + signature) for C/C++, Rust, TS/JS/ETS, or Python files."""
        try:
            target = self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not target.is_file():
            return f"[ERROR] File not found: {file_path}"

        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        ext = target.suffix.lower()
        cap = max(1, min(max_symbols, 200))
        entries: list[str] = []

        if ext == ".rs":
            sym_re = re.compile(
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?"
                r"(?:fn|struct|enum|trait|impl|mod)\s+[A-Za-z_][A-Za-z0-9_<>:]*"
            )
            for idx, ln in enumerate(lines, start=1):
                if sym_re.match(ln):
                    entries.append(f"L{idx}: {ln.strip()[:160]}")
                    if len(entries) >= cap:
                        break
        elif ext in {".ts", ".ets", ".js", ".mjs", ".cjs"}:
            sym_re = re.compile(
                r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
                r"(?:(?:class|interface|enum|function)\s+[A-Za-z_$][\w$]*|"
                r"(?:public|private|protected|static)?\s*[A-Za-z_$][\w$]*\s*\([^)]*\)\s*(?::[^{;]+)?\{)"
            )
            for idx, ln in enumerate(lines, start=1):
                if sym_re.match(ln) and not re.match(r"^\s*(?:if|for|while|switch|catch)\s*\(", ln):
                    entries.append(f"L{idx}: {ln.strip()[:160]}")
                    if len(entries) >= cap:
                        break
        elif ext == ".py":
            sym_re = re.compile(r"^\s*(?:async\s+def|def|class)\s+[A-Za-z_]\w*")
            for idx, ln in enumerate(lines, start=1):
                if sym_re.match(ln):
                    entries.append(f"L{idx}: {ln.strip()[:160]}")
                    if len(entries) >= cap:
                        break
        else:
            # C/C++/IDL outline: classes, structs, enums, namespaces, and function definitions
            type_re = re.compile(r"^\s*(?:template\s*<[^>]+>\s*)?(?:class|struct|enum(?:\s+class)?|interface|namespace)\s+[A-Za-z_]\w*")
            func_re = re.compile(
                r"^[ \t]*(?:[\w:<>&*,~]+[ \t]+)+?(?:[A-Za-z_]\w*(?:<[^<>;{}\r\n]{1,60}>)?::)*~?[A-Za-z_]\w*\s*\("
            )
            skip_kw = {"if", "for", "while", "switch", "catch", "return", "else", "sizeof"}
            for idx_0, ln in enumerate(lines):
                stripped = ln.strip()
                if not stripped or stripped.startswith(("//", "/*", "*", "#")):
                    continue
                if type_re.match(ln):
                    entries.append(f"L{idx_0 + 1}: {stripped[:160]}")
                elif func_re.match(ln) and self._looks_like_func_def_at(lines, idx_0):
                    first_tok = re.split(r"[\s(]+", stripped)[0]
                    if first_tok not in skip_kw:
                        entries.append(f"L{idx_0 + 1}: {stripped[:160]}")
                if len(entries) >= cap:
                    break

        if not entries:
            return f"[NO OUTLINE SYMBOLS] {file_path} ({len(lines)} lines)"
        return f"--- Outline: {file_path} ({len(lines)} lines, {len(entries)} symbols) ---\n" + "\n".join(entries)

    def _resolve_valid_git_ref(self) -> str:
        """Return `self.release_tag` if valid in `repo_root`, otherwise fall back cleanly to `HEAD` (cached)."""
        key = (self.repo_root, self.release_tag)
        cached = _VALID_GIT_REF_CACHE.get(key)
        if cached is not None:
            return cached
        chk = subprocess.run(
            ["git", "-C", str(self.repo_root), "rev-parse", "--verify", f"{self.release_tag}^{{commit}}"],
            capture_output=True,
            text=True,
            env=_git_env(),
            timeout=5,
            check=False,
        )
        resolved = self.release_tag if chk.returncode == 0 else "HEAD"
        if len(_VALID_GIT_REF_CACHE) >= 32:
            _VALID_GIT_REF_CACHE.clear()
        _VALID_GIT_REF_CACHE[key] = resolved
        return resolved

    def git_show_commit(self, commit_sha: str, *, file_path: str = "") -> str:
        """Inspect a historical commit diff strictly verified as an ancestor of the baseline ref."""
        sha = commit_sha.strip()
        if not SHA40_OR_SHORT_RE.match(sha):
            return f"[ERROR] Invalid commit SHA: {commit_sha!r}"
        if file_path:
            try:
                self._safe_resolve(file_path)
            except ValueError as exc:
                return f"[ERROR] {exc}"
        ref = self._resolve_valid_git_ref()
        anc = subprocess.run(
            ["git", "-C", str(self.repo_root), "merge-base", "--is-ancestor", sha, ref],
            capture_output=True,
            text=True,
            env=_git_env(),
            timeout=5,
            check=False,
        )
        if anc.returncode != 0:
            return f"[ERROR] Commit {sha} is not an ancestor of baseline ref {ref}."
        cmd = ["git", "-C", str(self.repo_root), "show", "--stat", "-p", "-U3", sha]
        if file_path:
            cmd.extend(["--", file_path])
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_git_env(),
            timeout=10,
            check=False,
        )
        out = proc.stdout.strip() or proc.stderr.strip() or "[NO COMMIT DATA]"
        return out[:8000]

    def git_blame_line(self, file_path: str, line_no: int) -> str:
        try:
            self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        ref = self._resolve_valid_git_ref()
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(self.repo_root),
                "blame",
                "-w",
                "-M",
                "-L",
                f"{line_no},{line_no}",
                ref,
                "--",
                file_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_git_env(),
            timeout=10,
            check=False,
        )
        return proc.stdout.strip() or proc.stderr.strip() or "[NO BLAME DATA]"

    def git_log_file(self, file_path: str, *, max_commits: int = 12) -> str:
        try:
            self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        ref = self._resolve_valid_git_ref()
        cap = max(1, min(max_commits, 25))
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(self.repo_root),
                "log",
                "--no-merges",
                f"--max-count={cap}",
                "--format=%H %ad %s",
                "--date=short",
                ref,
                "--",
                file_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_git_env(),
            timeout=10,
            check=False,
        )
        return proc.stdout.strip() or proc.stderr.strip() or "[NO GIT LOG]"

    @staticmethod
    def read_skill_card(card_name: str) -> str:
        available = sorted(p.name for p in SKILLS_DIR.glob("*.md")) if SKILLS_DIR.exists() else []
        if not card_name or card_name == "list":
            return "Available skill cards: " + ", ".join(available)
        safe_name = Path(card_name).name
        if not safe_name.endswith(".md"):
            safe_name += ".md"
        card_path = SKILLS_DIR / safe_name
        if not card_path.is_file():
            return f"[ERROR] Skill card not found: {safe_name}. Available: {', '.join(available)}"
        return card_path.read_text(encoding="utf-8", errors="replace")
