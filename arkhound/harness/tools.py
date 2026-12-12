"""Sandboxed read-only source-code inspection & C++ symbol navigation tools for audit workers."""

from __future__ import annotations

import fnmatch
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

SKILLS_DIR = Path(__file__).resolve().parent.parent / "infra" / "skills"
CPP_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".idl"}


class RepoReadOnlyTools:
    """Strictly read-only tools scoped to `repo_root` so workers can trace C/C++ call graphs efficiently."""

    def __init__(self, repo_root: Path, release_tag: str = "HEAD") -> None:
        self.repo_root = repo_root.resolve()
        self.release_tag = release_tag
        self._has_rg = shutil.which("rg") is not None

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
            return self.find_definition(str(args.get("symbol", "")), max_hits=int(args.get("max_hits", 15)))
        if name == "find_callers":
            return self.find_callers(str(args.get("symbol", "")), max_hits=int(args.get("max_hits", 25)))
        if name == "find_files":
            return self.find_files(str(args.get("pattern", "*")), max_results=int(args.get("max_results", 40)))
        if name == "git_blame_line":
            return self.git_blame_line(str(args.get("file_path", "")), int(args.get("line_no", 1)))
        if name == "read_skill_card":
            return self.read_skill_card(str(args.get("card_name", "")))
        return f"[ERROR] Unknown tool: {name}"

    def _iter_code_files(self, search_root: Path) -> list[Path]:
        out: list[Path] = []
        for path in search_root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in CPP_EXTS:
                continue
            parts_lower = {p.lower() for p in path.parts}
            if parts_lower & {"test", "tests", "unittest", "fuzztest", "mock", "mocks"}:
                continue
            out.append(path)
        return out

    def read_lines(self, file_path: str, start_line: int, end_line: int) -> str:
        try:
            target = self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        if not target.is_file():
            return f"[ERROR] File not found: {file_path}"
        start = max(1, start_line)
        end = min(start + 220, max(start, end_line))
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
            proc = subprocess.run(
                [
                    "rg",
                    "--line-number",
                    "--no-heading",
                    "--color",
                    "never",
                    "--max-count",
                    "5",
                    "-g",
                    "!*test*",
                    "--",
                    query,
                    str(search_root),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            lines = proc.stdout.splitlines()[:max_hits]
            normalized: list[str] = []
            root_str = str(self.repo_root).replace("\\", "/")
            for ln in lines:
                cleaned = ln.replace("\\", "/")
                if cleaned.startswith(root_str + "/"):
                    cleaned = cleaned[len(root_str) + 1 :]
                normalized.append(cleaned[:240])
            return "\n".join(normalized) if normalized else f"[NO MATCHES] query={query}"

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

    def find_definition(self, symbol: str, *, max_hits: int = 15) -> str:
        """Locate C/C++ function, method, class, struct, or enum definitions for `symbol`."""
        sym = symbol.strip()
        if not sym:
            return "[ERROR] Empty symbol."
        esc = re.escape(sym)
        def_re = re.compile(
            rf"(?:(?:::|\s){esc}\s*\([^;]*\)\s*(?:const\s*)?(?:\{{|$)|\b(?:class|struct|enum(?:\s+class)?)\s+{esc}\b)"
        )
        hits: list[str] = []
        for path in self._iter_code_files(self.repo_root):
            rel = path.relative_to(self.repo_root).as_posix()
            for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if def_re.search(line):
                    hits.append(f"{rel}:{idx}: {line.strip()[:200]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else f"[NO DEFINITIONS] symbol={sym}"

    def find_callers(self, symbol: str, *, max_hits: int = 25) -> str:
        """Locate non-test call sites invoking `symbol(...)` (excluding obvious function definitions)."""
        sym = symbol.strip().split("::")[-1]
        if not sym:
            return "[ERROR] Empty symbol."
        call_re = re.compile(rf"\b{re.escape(sym)}\s*\(")
        def_filter_re = re.compile(rf"::{re.escape(sym)}\s*\([^;]*\)\s*(?:const\s*)?\{{")
        hits: list[str] = []
        for path in self._iter_code_files(self.repo_root):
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
        matches: list[str] = []
        for p in self.repo_root.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(self.repo_root).as_posix()
            if fnmatch.fnmatch(p.name, pattern) or fnmatch.fnmatch(rel, pattern):
                matches.append(rel)
                if len(matches) >= max_results:
                    break
        return "\n".join(matches) if matches else f"[NO FILES] pattern={pattern}"

    def git_blame_line(self, file_path: str, line_no: int) -> str:
        try:
            self._safe_resolve(file_path)
        except ValueError as exc:
            return f"[ERROR] {exc}"
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(self.repo_root),
                "blame",
                "-w",
                "-M",
                "-C",
                "-C",
                "-L",
                f"{line_no},{line_no}",
                self.release_tag,
                "--",
                file_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return proc.stdout.strip() or proc.stderr.strip() or "[NO BLAME DATA]"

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
