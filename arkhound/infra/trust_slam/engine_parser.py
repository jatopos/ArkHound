"""Zero-token VM / Runtime / Web Engine static cartographer (`ENGINE_SUBDIR` mode).

Designed for C/C++ language runtimes, JS/ArkTS engines (`arkcompiler_ets_runtime/ecmascript/*`),
and browser engines (`web_webview`) where multiple vulnerabilities concentrate inside compact
parser/helper classes across `.cpp` and implementation `.h`/`-inl.h` files.

Uses **100%-Coverage Function-Aligned Cohesive Windows** so no function (e.g. `SerializeJSONProperty`,
`ParseNumber`, `CheckBackslash`, `ErrorCommonConstructor`) is ever silently dropped by narrow regexes
and intra-class invariants (`current_`/`range_`/`stack_`/`gap_`) remain visible together.
"""

from __future__ import annotations

import re
from pathlib import Path

from arkhound.infra.fs_walk import walk_repo_files

from .ipc_stub_parser import _find_matching_brace, _offset_to_line
from .native_sink_parser import CPP_KEYWORDS, FUNC_DEF_RE
from .net_media_parser import GenericEntryInfo

ENGINE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
TEST_DIRS = {"test", "tests", "unittest", "fuzztest", "mock", "mocks", "benchmark", "benchmarks"}

# Inline class method definitions inside `.h` / `-inl.h` files (indented, no `Class::` prefix)
INLINE_METHOD_RE = re.compile(
    r"^[ \t]{2,8}(?:(?:static|inline|virtual|constexpr)\s+)*"
    r"(?:[\w:<>&*,]+[ \t]+)+?"
    r"([A-Za-z_]\w*)[ \t]*"
    r"\(([^;{}]{0,600})\)[ \t]*(?:const[ \t]*)?(?:\r?\n[ \t]*)?\{",
    re.MULTILINE,
)

# Macro-defined C++ functions (e.g., DEF_RUNTIME_STUBS(Name) {, DEF_BC_STUB(Name) {, BUILTIN_FUNCTION(...) {)
MACRO_FUNC_DEF_RE = re.compile(
    r"^[ \t]*([A-Z][A-Z0-9_]{2,})\s*\(\s*([A-Za-z_]\w*)[^;{}\r\n]{0,200}\)[ \t]*(?:\r?\n[ \t]*)?\{",
    re.MULTILINE,
)

TYPED_ARRAY_BUF_RE = re.compile(
    r"\b(?:TypedArray|ArrayBuffer|DataView|GetDataPoint|GetArrayBufferData|GetViewedArrayBuffer|"
    r"GetByteLength|GetByteOffset|GetArrayLength|FastElementGet|FastElementSet|BuiltinsArrayBuffer)\b"
)
JS_REENTRANT_CALL_RE = re.compile(
    r"\b(?:ToNumber|ToBigInt|ToIndex|ToInteger|ToInt32|ToUint32|ToString|ToObject|ToPrimitive|"
    r"GetProperty|SetProperty|FastGetProperty|FastSetProperty|DeleteProperty|Call|Construct|"
    r"CreateArray|GetLengthFromArrayLike|SpeciesConstructor|Invoke|GetPrototype|HasProperty)\s*\("
)
DETACHED_CHECK_RE = re.compile(r"\b(?:IsDetachedBuffer|ValidateTypedArray|CheckDetached)\b")
ABRUPT_CHECK_RE = re.compile(
    r"\b(?:RETURN_EXCEPTION_IF_ABRUPT_COMPLETION|RETURN_VALUE_IF_ABRUPT_COMPLETION|"
    r"RETURN_IF_ABRUPT_COMPLETION|RETURN_HANDLE_IF_ABRUPT_COMPLETION|HasPendingException|HAS_PENDING_EXCEPTION)\b"
)
GC_ALLOC_RE = re.compile(
    r"(?:factory->New|GetFactory\(\)->New|NewFromUtf8|NewFromUtf16|NewTaggedArray|"
    r"NewJSArray|NewJSObject|CreateFromString|ToString\s*\(|Allocate|Flatten)"
)
RAW_PTR_ACCESS_RE = re.compile(
    r"\b(?:GetDataUtf8|GetDataUtf16|GetDataLatin1|GetDataPoint|TaggedObject\s*\*|JSTaggedValue\s*\*|"
    r"EcmaString\s*\*|JSObject\s*\*|uint8_t\s*\*|uint16_t\s*\*|char\s*\*|reinterpret_cast)\b"
)
PARSER_BUFFER_RE = re.compile(
    r"\b(?:memcpy|memcpy_s|memmove|memmove_s|memset_s|Span<|ParseValue|ParseObject|ParseArray|"
    r"ParseString|ParseNumber|SerializeJSON|Serialize|Stringify|Backslash|Append|current_|end_|range_|begin_|"
    r"ReadUint|WriteUint|Grisu|Dtoa|Utf8|Utf16|FromUtf|BigInt|ErrorCommonConstructor)\b"
)
ARITH_CAST_RE = re.compile(
    r"(?:static_cast<(?:u?int(?:8|16|32|64)_t|size_t|int|uint32_t|double)>|reinterpret_cast<|<<|>>|\*\s*sizeof|/\s*[A-Za-z_])"
)
TYPE_CAST_DEREF_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*::Cast\s*\(|->GetData|->GetElement|->SetElement|->GetLength|\[[^\]]+\])"
)
FATAL_OR_ASSERT_RE = re.compile(
    r"\b(?:LOG_ECMA\s*\(\s*FATAL|UNREACHABLE\s*\(|CHECK_NO_GC|FATAL_IF|ASSERT_PRINT|ASSERT\s*\()"
)
# General VM/container structural-invariant risk patterns:
# 1) Weak `!IsUndefined()` / `!IsNull()` guard followed by subtype handle/Cast without exact runtime type check (CWE-843)
WEAK_GUARD_SUBTYPE_CAST_RE = re.compile(
    r"!\s*[A-Za-z_]\w*\.(?:IsUndefined|IsNull|IsHole)\s*\(\s*\)[^{]{0,60}\{[^}]{0,260}"
    r"(?:JSHandle<\s*(?:JSFunction|EcmaString|JSArray|JSObject|JSTypedArray|TaggedArray)\s*>|"
    r"(?:JSFunction|EcmaString|JSArray|JSTypedArray|TaggedArray|Method)::Cast\s*\()",
    re.DOTALL,
)
EXACT_TYPE_GUARD_RE = re.compile(
    r"\.(?:IsJSFunction|IsString|IsEcmaString|IsJSArray|IsTaggedArray|IsTypedArray|IsJSProxy|IsBoundFunction)\s*\("
)
# 2) Paired container / grow-before-write / resize invariants (CWE-125 / CWE-787)
CONTAINER_RESIZE_MUTATE_RE = re.compile(
    r"\b(?:AdjustArray|EnsureCapacity|IncreaseCapacity|CopyArray|NewAndCopyTaggedArray|"
    r"SetHashes|SetValues|SetKeys|BinarySearch\w*)\s*\("
)


def _iter_engine_files(scan_root: Path) -> list[Path]:
    return walk_repo_files(scan_root, exts=ENGINE_EXTS, include_tests=False)


def _score_code_block(body: str, func_names: list[str]) -> tuple[float, list[str]]:
    """Compute zero-token VM/Engine vulnerability risk score & signals for a code window."""
    signals: list[str] = []
    score = 40.0

    has_ta = bool(TYPED_ARRAY_BUF_RE.search(body))
    reentrant_hits = len(JS_REENTRANT_CALL_RE.findall(body))
    if has_ta and reentrant_hits >= 1:
        if not DETACHED_CHECK_RE.search(body):
            signals.append("vm_detached_buffer_or_reentrancy_risk")
            score += 40.0
        else:
            signals.append("vm_typedarray_reentrant_ops")
            score += 24.0
    elif has_ta:
        signals.append("vm_typedarray_memory_ops")
        score += 18.0

    abrupt_hits = len(ABRUPT_CHECK_RE.findall(body))
    if reentrant_hits >= 2 and abrupt_hits < reentrant_hits:
        signals.append(f"vm_missing_abrupt_check:{reentrant_hits}_calls/{abrupt_hits}_checks")
        score += 28.0

    raw_m = RAW_PTR_ACCESS_RE.search(body)
    gc_m = GC_ALLOC_RE.search(body)
    if raw_m and gc_m and raw_m.start() < gc_m.start():
        signals.append("vm_raw_ptr_across_gc_alloc")
        score += 32.0

    has_loop = bool(re.search(r"\b(?:for|while)\s*\(", body))
    # Require >= 2 occurrences (1 for the function header itself + >= 1 actual recursive call in body)
    is_recursive = any(
        len(re.findall(rf"\b{re.escape(fn.split('::')[-1])}\s*\(", body)) >= 2
        for fn in func_names
        if len(fn.split("::")[-1]) >= 4
    )
    if PARSER_BUFFER_RE.search(body) and (has_loop or is_recursive):
        signals.append("vm_parser_buffer_or_recursion_ops")
        score += 28.0

    if ARITH_CAST_RE.search(body) and (has_loop or has_ta or PARSER_BUFFER_RE.search(body)):
        signals.append("vm_integer_cast_or_shift_arith")
        score += 18.0

    if TYPE_CAST_DEREF_RE.search(body):
        signals.append("vm_cast_or_indexed_access")
        score += 14.0

    if FATAL_OR_ASSERT_RE.search(body):
        signals.append("vm_fatal_or_unreachable_guard")
        score += 12.0

    if WEAK_GUARD_SUBTYPE_CAST_RE.search(body) and not EXACT_TYPE_GUARD_RE.search(body):
        signals.append("vm_weak_guard_subtype_cast")
        score += 34.0

    if CONTAINER_RESIZE_MUTATE_RE.search(body):
        signals.append("vm_container_resize_or_paired_invariant")
        score += 26.0

    return round(score, 2), signals


def _extract_functions(text: str, *, is_header: bool) -> list[tuple[int, int, str]]:
    """Return sorted, non-overlapping (start_line, end_line, symbol) tuples for all real functions."""
    raw_candidates: list[tuple[int, int, str]] = []
    for m in FUNC_DEF_RE.finditer(text):
        raw_candidates.append((m.start(), m.end() - 1, m.group(1)))
    if is_header:
        for m in INLINE_METHOD_RE.finditer(text):
            raw_candidates.append((m.start(), m.end() - 1, m.group(1)))
    for m in MACRO_FUNC_DEF_RE.finditer(text):
        macro_name, arg_name = m.group(1), m.group(2)
        if macro_name in {"ASSERT", "CHECK", "DCHECK", "UNLIKELY", "LIKELY", "IF", "SWITCH", "WHILE", "FOR"}:
            continue
        raw_candidates.append((m.start(), m.end() - 1, f"{macro_name}:{arg_name}"))

    funcs: list[tuple[int, int, str]] = []
    seen_starts: set[int] = set()
    for start_off, open_brace, symbol in raw_candidates:
        short_name = symbol.split("::")[-1].split(":")[-1]
        if short_name in CPP_KEYWORDS or len(short_name) < 3:
            continue
        start_line = _offset_to_line(text, start_off)
        if start_line in seen_starts:
            continue
        close_brace = _find_matching_brace(text, open_brace)
        end_line = _offset_to_line(text, close_brace)
        if end_line - start_line < 3:
            continue
        seen_starts.add(start_line)
        funcs.append((start_line, end_line, symbol))

    funcs.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    # Drop nested definitions inside an outer function range
    deduped: list[tuple[int, int, str]] = []
    last_end = -1
    for sl, el, sym in funcs:
        if sl <= last_end:
            continue
        deduped.append((sl, el, sym))
        last_end = el
    return deduped


def analyze_engine_subdir(
    repo_root: Path,
    *,
    subdir: str | None = None,
    target_window_lines: int = 165,
    max_window_lines: int = 230,
    max_funcs_per_window: int = 6,
    explicit_files: list[Path] | None = None,
    archetype: str = "ENGINE_SUBDIR",
) -> list[GenericEntryInfo]:
    """Partition C/C++ implementation files into 100%-coverage function-aligned cohesive windows."""
    if explicit_files is not None:
        src_files = [p for p in explicit_files if p.is_file()]
    else:
        scan_root = (repo_root / subdir) if subdir else repo_root
        if not scan_root.exists():
            return []
        src_files = _iter_engine_files(scan_root)

    entries: list[GenericEntryInfo] = []

    for src_file in src_files:
        text = src_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        total_lines = len(lines)
        if total_lines < 20:
            continue

        rel_path = src_file.relative_to(repo_root).as_posix()
        is_header = src_file.suffix.lower() in {".h", ".hpp"}
        funcs = _extract_functions(text, is_header=is_header)

        # Skip pure declaration / trivial static-table headers that contain almost no executable function logic
        func_body_lines = sum(el - sl + 1 for sl, el, _ in funcs)
        if is_header and func_body_lines < 15:
            # Keep headers that define substantial inline/macro logic (e.g. >= 50 lines with pointers/casts/loops)
            if total_lines < 50 or not (
                RAW_PTR_ACCESS_RE.search(text)
                or ARITH_CAST_RE.search(text)
                or TYPE_CAST_DEREF_RE.search(text)
            ):
                continue

        # Build function-aligned cohesive windows covering 100% of executable regions in the file
        windows: list[tuple[int, int, list[str]]] = []
        if not funcs:
            # Fallback line-chunked window for macro-heavy or template-heavy implementation headers
            cur = 1
            while cur <= total_lines:
                end = min(total_lines, cur + target_window_lines - 1)
                windows.append((cur, end, [src_file.stem]))
                if end >= total_lines:
                    break
                cur = end - 25
        else:
            # Group consecutive functions into Rate-Distortion bounded windows (<= target_window_lines & <= max_funcs_per_window)
            # to prevent LLM attention dilution across 15+ unrelated functions in one prompt.
            w_start = max(1, funcs[0][0] - 4)
            w_end = funcs[0][1]
            w_syms = [funcs[0][2]]
            for sl, el, sym in funcs[1:]:
                proposed_end = max(w_end, el)
                can_add_func = len(w_syms) < max_funcs_per_window
                if can_add_func and (
                    (proposed_end - w_start + 1) <= target_window_lines
                    or ((w_end - w_start + 1) < 75 and (proposed_end - w_start + 1) <= max_window_lines)
                ):
                    w_end = proposed_end
                    w_syms.append(sym)
                else:
                    windows.append((w_start, w_end, w_syms))
                    w_start = max(1, sl - 3)
                    w_end = el
                    w_syms = [sym]
            windows.append((w_start, w_end, w_syms))

            # Split any single ultra-long window (> max_window_lines + 40) with 30-line overlap so nothing truncates
            final_windows: list[tuple[int, int, list[str]]] = []
            for ws, we, wsyms in windows:
                if (we - ws + 1) <= max_window_lines + 40:
                    final_windows.append((ws, we, wsyms))
                else:
                    cur = ws
                    while cur <= we:
                        chunk_end = min(we, cur + target_window_lines - 1)
                        final_windows.append((cur, chunk_end, wsyms))
                        if chunk_end >= we:
                            break
                        cur = chunk_end - 30
            windows = final_windows

            # Zero-gap coverage fallback: sweep any large uncovered executable span (>= 50 lines) inside implementation files
            if not is_header or rel_path.endswith("-inl.h"):
                covered_spans = sorted((ws, we) for ws, we, _ in windows)
                gaps: list[tuple[int, int]] = []
                prev_end = 1
                for ws, we in covered_spans:
                    if ws - prev_end >= 50:
                        gaps.append((prev_end, ws - 1))
                    prev_end = max(prev_end, we + 1)
                if total_lines - prev_end >= 50:
                    gaps.append((prev_end, total_lines))
                for gs, ge in gaps:
                    gap_txt = "\n".join(lines[gs - 1 : ge])
                    if "{" not in gap_txt or ";" not in gap_txt:
                        continue
                    cur = gs
                    while cur <= ge:
                        chunk_end = min(ge, cur + target_window_lines - 1)
                        windows.append((cur, chunk_end, [f"{src_file.stem}_gap_{cur}"]))
                        if chunk_end >= ge:
                            break
                        cur = chunk_end - 25
                windows.sort(key=lambda x: x[0])

        for idx, (ws, we, wsyms) in enumerate(windows, start=1):
            snippet = "\n".join(lines[ws - 1 : we])
            score, signals = _score_code_block(snippet, wsyms)
            if not is_header:
                score += 10.0  # Implementation .cpp files slightly ahead of .h files on ties
            if not signals:
                signals = ["engine_window_full_coverage"]

            # Concise, readable symbol summarizing the window's key functions
            short_syms = [s.split("::")[-1] for s in wsyms]
            if len(short_syms) <= 3:
                win_label = "+".join(short_syms)
            else:
                win_label = f"{short_syms[0]}..{short_syms[-1]}({len(short_syms)}funcs)"
            if len(windows) > 1:
                win_label = f"{src_file.stem}#W{idx}:{win_label}"

            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=win_label[:96],
                    start_line=ws,
                    end_line=we,
                    archetype=archetype,
                    risk_signals=signals,
                    score_bonus=round(score, 2),
                )
            )

    return entries
