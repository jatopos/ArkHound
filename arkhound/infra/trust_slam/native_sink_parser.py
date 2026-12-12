"""Zero-token C/C++ native API & engine static sink cartographer for OH-TrustSLAM.

Complements SA/IPC stub and DSoftBus/Media extractors by mapping general C/C++
functions across `interfaces/`, `frameworks/`, `services/`, `utils/`, and
runtime/engine subdirectories (`ecmascript/*`, `web_webview`, `drivers_peripheral`)
whenever concrete memory, pointer, lifecycle, or arithmetic risk signals appear.
"""

from __future__ import annotations

import re
from pathlib import Path

from .ipc_stub_parser import _find_matching_brace, _offset_to_line
from .net_media_parser import GenericEntryInfo, _iter_source_files

CPP_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "else",
        "return",
        "sizeof",
        "decltype",
        "alignof",
        "namespace",
        "class",
        "struct",
        "union",
        "enum",
        "extern",
    }
)

# Matches both K&R and OpenHarmony Allman multi-line C/C++ function definitions.
FUNC_DEF_RE = re.compile(
    r"^[ \t]*(?:(?:static|inline|virtual|extern|constexpr|explicit|__attribute__\s*\([^)]*\))\s+)*"
    r"(?:[\w:<>&*\s]+?)\s+"
    r"((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)\s*"
    r"\(([^;{}]*)\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?(?:noexcept(?:\([^)]*\))?\s*)?\{",
    re.MULTILINE,
)

# Concrete zero-token static risk patterns
NOTHROW_OR_ALLOC_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?"
    r"(?:new\s*\(\s*(?:std::)?nothrow\s*\)|(?:malloc|calloc|realloc|SoftBusMalloc|SoftBusCalloc)\b)"
)
SMART_PTR_DECL_RE = re.compile(
    r"\b(?:OHOS::)?(?:sptr|wptr)|(?:std::)?(?:shared_ptr|unique_ptr)\s*<[^>]+>\s+([A-Za-z_]\w*)\b"
)
SMART_PTR_VAR_RE = re.compile(
    r"\b(?:(?:OHOS::)?(?:sptr|wptr)|(?:std::)?(?:shared_ptr|unique_ptr))\s*<[^;{}]+>\s+([A-Za-z_]\w*)\b"
)
TEMP_CSTR_RE = re.compile(
    r"\bconst\s+char\s*\*\s*[A-Za-z_]\w*\s*=\s*[^;\n]*(?:to_string\s*\([^)]*\)|Get[A-Za-z_]\w*\s*\([^)]*\))\.c_str\s*\(\s*\)"
)
UNSAFE_COPY_RE = re.compile(r"\b(memcpy|memmove|strcpy|strcat|sprintf|vsprintf|gets)\s*\(")
SAFE_COPY_RE = re.compile(r"\b(memcpy_s|memmove_s|strcpy_s|strncpy_s|sprintf_s)\s*\(")
ALLOC_ARITH_RE = re.compile(
    r"\b(?:malloc|calloc|realloc|memcpy|memcpy_s|new\s+[\w:]+\[)\s*\([^;\n]*[*+][^;\n]*\)"
)
MAP_BRACKET_DEREF_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\[[^\]\n]+\]\s*->")
FD_OPEN_RE = re.compile(r"\b(socketpair|socket|open|openat|dup|dup2|CreateFd)\s*\(")
DIV_VAR_RE = re.compile(r"(?<!/)/\s*([A-Za-z_]\w*)\b(?!/)")


def _has_null_guard_between(segment: str, var: str) -> bool:
    esc = re.escape(var)
    guard_re = re.compile(
        rf"(?:\b{esc}\s*(?:==|!=)\s*(?:nullptr|NULL|0)\b"
        rf"|\b(?:nullptr|NULL|0)\s*(?:==|!=)\s*{esc}\b"
        rf"|!\s*\(?\s*{esc}\b"
        rf"|\bif\s*\(\s*{esc}\s*\)"
        rf"|\b(?:CHECK_AND_RETURN|CHKPP|CHKPV|CHKPR|CHKPB|CHECK_NULL_RETURN|ASSERT)\w*\s*\(\s*{esc}\b)"
    )
    return bool(guard_re.search(segment))


def _find_unchecked_alloc_deref(body: str) -> list[str]:
    hits: list[str] = []
    for m in NOTHROW_OR_ALLOC_ASSIGN_RE.finditer(body):
        var = m.group(1)
        after = body[m.end() :]
        deref_re = re.compile(rf"(?:\b{re.escape(var)}\s*->|\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*\[)")
        dm = deref_re.search(after)
        if not dm:
            continue
        between = after[: dm.start()]
        if not _has_null_guard_between(between, var):
            hits.append(var)
    return sorted(set(hits))


def analyze_native_sinks(
    repo_root: Path,
    *,
    subdir: str | None = None,
    archetype: str = "NATIVE_SINK",
    exclude_symbols: set[tuple[str, str]] | None = None,
) -> list[GenericEntryInfo]:
    """Scan C/C++ functions for concrete memory/pointer/lifecycle risk signals at zero LLM cost."""
    scan_root = (repo_root / subdir) if subdir else repo_root
    if not scan_root.exists():
        return []

    excluded = exclude_symbols or set()
    entries: list[GenericEntryInfo] = []

    for src_file in _iter_source_files(scan_root):
        text = src_file.read_text(encoding="utf-8", errors="replace")
        rel_path = src_file.relative_to(repo_root).as_posix()
        smart_ptr_vars = set(SMART_PTR_VAR_RE.findall(text))

        for m in FUNC_DEF_RE.finditer(text):
            symbol = m.group(1)
            short_name = symbol.split("::")[-1]
            if short_name in CPP_KEYWORDS:
                continue
            if (rel_path, symbol) in excluded:
                continue

            open_brace = m.end() - 1
            close_brace = _find_matching_brace(text, open_brace)
            start_line = _offset_to_line(text, m.start())
            end_line = _offset_to_line(text, close_brace)
            if end_line - start_line < 3:
                continue
            body = text[open_brace : close_brace + 1]

            signals: list[str] = []
            bonus = 20.0

            unchecked_vars = _find_unchecked_alloc_deref(body)
            if unchecked_vars:
                signals.append(f"unchecked_alloc_deref:{','.join(unchecked_vars[:3])}")
                bonus += 45.0

            for sp in smart_ptr_vars:
                if re.search(rf"\bdelete(?:\s*\[\s*\])?\s+{re.escape(sp)}\b", body):
                    signals.append(f"smart_ptr_manual_delete:{sp}")
                    bonus += 45.0
                    break

            if TEMP_CSTR_RE.search(body):
                signals.append("dangling_temp_c_str")
                bonus += 40.0

            unsafe_copies = sorted(set(UNSAFE_COPY_RE.findall(body)))
            if unsafe_copies:
                signals.append(f"unsafe_copy:{','.join(unsafe_copies[:3])}")
                bonus += 30.0

            if ALLOC_ARITH_RE.search(body):
                signals.append("alloc_or_copy_arithmetic")
                bonus += 25.0

            map_m = MAP_BRACKET_DEREF_RE.search(body)
            if map_m:
                map_var = map_m.group(1)
                before_deref = body[: map_m.start()]
                if f"{map_var}.find(" not in before_deref and f"{map_var}.count(" not in before_deref:
                    signals.append(f"unchecked_map_deref:{map_var}")
                    bonus += 25.0

            if FD_OPEN_RE.search(body) and body.count("return ") >= 2 and "close(" not in body:
                signals.append("potential_fd_leak_on_early_return")
                bonus += 20.0

            if not signals:
                # For ENGINE_SUBDIR, keep non-trivial parser/builtin/runtime functions with safe-copy ops
                if archetype == "ENGINE_SUBDIR" and SAFE_COPY_RE.search(body) and (end_line - start_line) >= 12:
                    signals.append("engine_buffer_operation")
                    bonus += 15.0
                else:
                    continue

            # Slightly boost public native SDK / interfaces / frameworks entry files
            if rel_path.startswith(("interfaces/", "frameworks/")):
                bonus += 5.0

            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=symbol,
                    start_line=start_line,
                    end_line=end_line,
                    archetype=archetype,
                    risk_signals=signals,
                    score_bonus=bonus,
                )
            )

    return entries
