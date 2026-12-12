"""Zero-token VM / Runtime / Web Engine static cartographer (`ENGINE_SUBDIR` mode).

Designed for C/C++ language runtimes, JS/ArkTS engines (`arkcompiler_ets_runtime/ecmascript/*`),
and browser engines (`web_webview`) where vulnerabilities live in both `.cpp` and `.h`/`-inl.h`
files across TypedArray/ArrayBuffer operations, JSON/Number/UTF/RegExp parsers, GC handle
lifetimes, exception propagation, integer casts, and recursive descent stacks.
"""

from __future__ import annotations

import re
from pathlib import Path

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

TYPED_ARRAY_BUF_RE = re.compile(
    r"\b(?:TypedArray|ArrayBuffer|DataView|GetDataPoint|GetArrayBufferData|GetViewedArrayBuffer|"
    r"GetByteLength|GetByteOffset|GetArrayLength|FastElementGet|FastElementSet|BuiltinsArrayBuffer)\b"
)
JS_REENTRANT_CALL_RE = re.compile(
    r"\b(?:ToNumber|ToBigInt|ToIndex|ToInteger|ToInt32|ToUint32|ToString|ToObject|ToPrimitive|"
    r"GetProperty|SetProperty|FastGetProperty|FastSetProperty|DeleteProperty|Call|Construct|"
    r"CreateArray|GetLengthFromArrayLike|SpeciesConstructor|Invoke)\s*\("
)
DETACHED_CHECK_RE = re.compile(r"\b(?:IsDetachedBuffer|ValidateTypedArray|CheckDetached)\b")
ABRUPT_CHECK_RE = re.compile(
    r"\b(?:RETURN_EXCEPTION_IF_ABRUPT_COMPLETION|RETURN_VALUE_IF_ABRUPT_COMPLETION|"
    r"RETURN_IF_ABRUPT_COMPLETION|HasPendingException|HAS_PENDING_EXCEPTION)\b"
)
GC_ALLOC_RE = re.compile(
    r"(?:factory->New|GetFactory\(\)->New|NewFromUtf8|NewFromUtf16|NewTaggedArray|"
    r"NewJSArray|NewJSObject|CreateFromString|ToString\s*\(|Allocate)"
)
RAW_PTR_ACCESS_RE = re.compile(
    r"\b(?:GetDataUtf8|GetDataUtf16|GetDataLatin1|GetDataPoint|TaggedObject\s*\*|JSTaggedValue\s*\*|"
    r"EcmaString\s*\*|JSObject\s*\*|uint8_t\s*\*|uint16_t\s*\*|char\s*\*|reinterpret_cast)\b"
)
PARSER_BUFFER_RE = re.compile(
    r"\b(?:memcpy|memcpy_s|memmove|memmove_s|memset_s|Span<|ParseValue|ParseObject|ParseArray|"
    r"ParseString|ParseNumber|SerializeJSON|Append|current_|end_|range_|begin_|ReadUint|WriteUint)\b"
)
ARITH_CAST_RE = re.compile(
    r"(?:static_cast<(?:u?int(?:8|16|32|64)_t|size_t|int|uint32_t|double)>|reinterpret_cast<|<<|>>|\*\s*sizeof|/\s*[A-Za-z_])"
)
TYPE_CAST_DEREF_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*::Cast\s*\(|->GetData|->GetElement|->SetElement|->GetLength|\[[^\]]+\])"
)
NULL_OR_TYPE_GUARD_RE = re.compile(
    r"\b(?:nullptr|NULL|IsUndefined|IsNull|IsHole|IsHeapObject|IsException|IsECMAObject|IsJSArray)\b"
)


def _iter_engine_files(scan_root: Path) -> list[Path]:
    out: list[Path] = []
    for p in scan_root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in ENGINE_EXTS:
            continue
        if {part.lower() for part in p.parts} & TEST_DIRS:
            continue
        out.append(p)
    return sorted(out)


def analyze_engine_subdir(
    repo_root: Path,
    *,
    subdir: str | None = None,
) -> list[GenericEntryInfo]:
    """Extract and prioritize VM/Runtime/Parser functions across `.cpp` and `.h`/`-inl.h` files."""
    scan_root = (repo_root / subdir) if subdir else repo_root
    if not scan_root.exists():
        return []

    entries: list[GenericEntryInfo] = []
    seen: set[tuple[str, int]] = set()

    for src_file in _iter_engine_files(scan_root):
        text = src_file.read_text(encoding="utf-8", errors="replace")
        rel_path = src_file.relative_to(repo_root).as_posix()
        is_header = src_file.suffix.lower() in {".h", ".hpp"}

        matches = list(FUNC_DEF_RE.finditer(text))
        if is_header:
            matches.extend(INLINE_METHOD_RE.finditer(text))

        for m in matches:
            symbol = m.group(1)
            short_name = symbol.split("::")[-1]
            if short_name in CPP_KEYWORDS or len(short_name) < 3:
                continue
            open_brace = m.end() - 1
            start_line = _offset_to_line(text, m.start())
            if (rel_path, start_line) in seen:
                continue
            close_brace = _find_matching_brace(text, open_brace)
            end_line = _offset_to_line(text, close_brace)
            body_lines = end_line - start_line
            if body_lines < 6:
                continue
            seen.add((rel_path, start_line))
            body = text[open_brace : close_brace + 1]

            signals: list[str] = []
            score = 25.0

            # 1. TypedArray / ArrayBuffer detached-buffer & re-entrancy hazard
            has_ta = bool(TYPED_ARRAY_BUF_RE.search(body))
            reentrant_hits = len(JS_REENTRANT_CALL_RE.findall(body))
            if has_ta and reentrant_hits >= 1:
                if not DETACHED_CHECK_RE.search(body):
                    signals.append("vm_detached_buffer_or_reentrancy_risk")
                    score += 45.0
                else:
                    signals.append("vm_typedarray_reentrant_ops")
                    score += 25.0
            elif has_ta:
                signals.append("vm_typedarray_memory_ops")
                score += 20.0

            # 2. Missing abrupt-completion (JS exception) propagation check
            abrupt_hits = len(ABRUPT_CHECK_RE.findall(body))
            if reentrant_hits >= 2 and abrupt_hits < reentrant_hits:
                signals.append(f"vm_missing_abrupt_check:{reentrant_hits}_calls/{abrupt_hits}_checks")
                score += 30.0

            # 3. Raw pointer held across GC allocation
            raw_m = RAW_PTR_ACCESS_RE.search(body)
            gc_m = GC_ALLOC_RE.search(body)
            if raw_m and gc_m and raw_m.start() < gc_m.start():
                signals.append("vm_raw_ptr_across_gc_alloc")
                score += 35.0

            # 4. Parser / buffer / recursion loop hazards (OOB / stack overflow)
            has_loop = bool(re.search(r"\b(?:for|while)\s*\(", body))
            is_recursive = bool(re.search(rf"\b{re.escape(short_name)}\s*\(", body[1:]))
            if PARSER_BUFFER_RE.search(body) and (has_loop or is_recursive):
                signals.append("vm_parser_recursion_or_buffer_loop" if is_recursive else "vm_parser_buffer_loop")
                score += 30.0 if is_recursive else 22.0
            elif is_recursive:
                signals.append("vm_unbounded_recursion_risk")
                score += 25.0

            # 5. Narrowing cast / integer / shift arithmetic
            if ARITH_CAST_RE.search(body) and (has_loop or has_ta or PARSER_BUFFER_RE.search(body)):
                signals.append("vm_integer_cast_or_shift_arith")
                score += 20.0

            # 6. Unsafe Cast / pointer indexing with sparse guards
            if TYPE_CAST_DEREF_RE.search(body) and not NULL_OR_TYPE_GUARD_RE.search(body):
                signals.append("vm_unchecked_cast_or_index")
                score += 20.0

            if not signals:
                continue

            # Reward meatier functions where real VM/parser bugs concentrate
            if body_lines >= 25:
                score += 10.0

            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=symbol,
                    start_line=start_line,
                    end_line=end_line,
                    archetype="ENGINE_SUBDIR",
                    risk_signals=signals,
                    score_bonus=round(score, 2),
                )
            )

    return entries
