"""Zero-token C/C++ native API & engine static sink cartographer for OH-TrustSLAM.

Complements SA/IPC stub and DSoftBus/Media extractors by mapping general C/C++
functions across `interfaces/`, `frameworks/`, `services/`, `utils/`, and
runtime/engine subdirectories (`ecmascript/*`, `web_webview`, `drivers_peripheral`)
whenever concrete memory, pointer, lifecycle, or arithmetic risk signals appear.
"""

from __future__ import annotations

import re
from pathlib import Path

from arkhound.infra.fs_walk import CPP_SRC_EXTS, HEADER_EXTS, JS_TS_EXTS, RUST_EXTS, walk_repo_files

from .ipc_stub_parser import _find_matching_brace, _offset_to_line
from .net_media_parser import GenericEntryInfo

INLINE_HEADER_FUNC_RE = re.compile(
    r"^[ \t]{2,8}(?:(?:static|inline|virtual|constexpr)\s+)*"
    r"(?:[\w:<>&*,]+[ \t]+)+?"
    r"([A-Za-z_]\w*)[ \t]*"
    r"\(([^;{}]{0,600})\)[ \t]*(?:const[ \t]*)?(?:override[ \t]*)?(?:\r?\n[ \t]*)?\{",
    re.MULTILINE,
)

# Kernel / HDF driver high-risk sinks (works on kernel/drivers/third_party pure C repos)
KERNEL_DRIVER_SINK_RE = re.compile(
    r"\b(?:copy_from_user|copy_to_user|__copy_from_user|HdfSbufReadBuffer|HdfSbufReadString|"
    r"HdfSbufReadUint32|HdfSbufReadInt32|HdfIoService|HdfRemoteService|kmalloc|kzalloc|vmalloc|kvmalloc|OsalMemCalloc|OsalMemAlloc)\s*\("
)

# ArkTS/JS -> C++ NAPI bridge boundary entries (untrusted app JS enters native C++ memory/object/async layer)
NAPI_BRIDGE_ENTRY_RE = re.compile(
    r"\b(?:napi_get_cb_info|napi_unwrap|napi_get_arraybuffer_info|napi_get_buffer_info|"
    r"napi_get_typedarray_info|napi_create_async_work|napi_queue_async_work)\s*\("
)
NAPI_NATIVE_WORK_RE = re.compile(
    r"\b(?:napi_unwrap|napi_get_arraybuffer_info|napi_get_buffer_info|napi_get_typedarray_info|"
    r"reinterpret_cast|malloc|calloc|realloc|memcpy|memcpy_s)\b"
)

# Socket / Netlink / C string parser boundary sinks (C/C++ network & daemon helpers)
SOCKET_IO_SINK_RE = re.compile(
    r"\b(?:recv|recvfrom|recvmsg|sendmsg|CMSG_DATA|CMSG_FIRSTHDR|nlmsg_ok|NLMSG_DATA)\s*\("
)
C_TEXT_PARSE_SINK_RE = re.compile(r"\b(?:sscanf|sscanf_s|strtok|strtok_r)\s*\(")

# POSIX / C stdio file I/O boundary sinks with heap/buffer ops or unguarded mutating file/dir paths
POSIX_FILE_IO_RE = re.compile(r"\b(?:fopen|open|openat|fread|fwrite|stat|lstat|mkdir|access)\s*\(")
POSIX_FILE_RISK_COMPANION_RE = re.compile(
    r"\b(?:malloc|calloc|realloc|memcpy|memcpy_s|memmove_s|lseek|fseek|ftell)\s*\("
)
POSIX_FILE_MUTATE_RE = re.compile(r"(?:\bmkdir\s*\(|\bO_CREAT\b|\bO_WRONLY\b|\bO_RDWR\b|\"[wa][+b]?\")")

# C goto-cleanup functions with uninitialized local pointers/handles/buffers (CWE-908 / CWE-457 / CWE-415)
C_GOTO_CLEANUP_RE = re.compile(r"\bgoto\s+(?:err|fail|out|exit|clean|end|free)\w*\s*;", re.IGNORECASE)
C_CLEANUP_FREE_RE = re.compile(
    r"\b(?:free|fclose|close|closedir|delete|[A-Za-z_]\w*Free)\b"
)
C_UNINIT_LOCAL_DECL_RE = re.compile(
    r"^[ \t]+(?:(?:struct\s+)?[A-Za-z_]\w*\s*\*+\s*[A-Za-z_]\w*\s*;"
    r"|(?:int|int32_t)\s+[A-Za-z_]*fd[A-Za-z0-9_]*\s*;)",
    re.MULTILINE | re.IGNORECASE,
)

# Bare unchecked *_s safe-copy statement (return value ignored) or arithmetic/cast in size arg
BARE_SAFE_COPY_RE = re.compile(
    r"^[ \t]+(?:memcpy_s|memmove_s|strcpy_s|strncpy_s|sprintf_s|snprintf_s)\s*\(",
    re.MULTILINE,
)

# Iterator invalidation inside C++ loops (`.erase(` without capturing returned iterator)
LOOP_ITER_ERASE_RE = re.compile(
    r"\b(?:for|while)\s*\([^)]*\b(?:it|iter|item|entry)\b[^)]*\)[^{]{0,40}\{[^}]{0,600}\.erase\s*\(",
    re.DOTALL,
)

# Multi-language sink extractors (Rust `.rs` & ArkTS/TS/JS `.ets/.ts/.js`)
RUST_FN_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+([A-Za-z_]\w*)[^{;]{0,300}\{" ,
    re.MULTILINE,
)
RUST_UNSAFE_SINK_RE = re.compile(
    r"\b(?:unsafe\s*\{|from_raw_parts|from_raw_parts_mut|transmute|get_unchecked|get_unchecked_mut|"
    r"copy_nonoverlapping|offset\s*\(|add\s*\(|as\s*\*(?:mut|const)|Box::from_raw|CStr::from_ptr)\b"
)
JS_FN_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:public|private|protected|static)?\s*([A-Za-z_$][\w$]*)\s*\([^;{}]{0,200}\)\s*(?::[^{;]+)?\{)",
    re.MULTILINE,
)
JS_SINK_RE = re.compile(
    r"\b(?:eval|Function|innerHTML|outerHTML|dangerouslySetInnerHTML|execSync|spawnSync|child_process|"
    r"loadUrl|runJavaScript|postMessage|JSON\.parse|fs\.open|fs\.unlink|fileIo\.open|want\.uri)\b"
)

# nlohmann::json unchecked `.at(...)` / `.get<T>()` under `-fno-exceptions` -> std::abort() DoS
NLOHMANN_JSON_HINT_RE = re.compile(r"\b(?:nlohmann::json|jsonObject|jsonBuf|jsonData|\.contains\s*\()")
NLOHMANN_JSON_ACCESS_RE = re.compile(r"(?:\.at\s*\(\s*[^)\n]{1,80}\)|\.get\s*<\s*(?:std::)?(?:string|int\w*|uint\w*|bool|double|float)\s*>\s*\(\s*\))")
NLOHMANN_TYPE_CHECK_RE = re.compile(r"\.is_(?:string|number|number_integer|number_unsigned|boolean|array|object|primitive)\s*\(")

# Untrusted integer/JSON field passed directly as a POSIX file descriptor into lseek/read/pread/fstat
FD_CONSUME_RE = re.compile(r"\b(?:lseek|lseek64|pread|pread64|fstat|read)\s*\(")
UNTRUSTED_INT_SOURCE_RE = re.compile(
    r"(?:\bRead(?:Int32|Uint32|Int64)\s*\(|\bcJSON_GetObjectItem\b|\.get\s*<\s*int|\.at\s*\(|\bstoi\s*\(|\batoi\s*\()"
)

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

# Matches both K&R and OpenHarmony Allman multi-line C/C++ function definitions (including template class qualifiers) without multiline backtracking.
FUNC_DEF_RE = re.compile(
    r"^[ \t]*(?:[\w:<>&*,]+[ \t]+)+?"
    r"((?:[A-Za-z_]\w*(?:<[^<>;{}\r\n]{1,80}>)?::)*~?[A-Za-z_]\w*)[ \t]*"
    r"\(([^;{}]{0,600})\)[ \t]*(?:const[ \t]*)?(?:override[ \t]*)?(?:final[ \t]*)?(?:noexcept(?:\([^)]*\))?[ \t]*)?(?:\r?\n[ \t]*)?\{",
    re.MULTILINE,
)

# Concrete zero-token static risk patterns
NOTHROW_OR_ALLOC_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?"
    r"(?:new\s*\(\s*(?:std::)?nothrow\s*\)|(?:malloc|calloc|realloc|SoftBusMalloc|SoftBusCalloc)\b)"
)
OHOS_NULLABLE_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*[^;\n]*\b(?:ReadParcelable|ReadRemoteObject|iface_cast|cJSON_GetObjectItem|cJSON_Parse|\.promote\s*\()"
)
MEMCPY_S_SAME_LEN_RE = re.compile(
    r"\b(?:memcpy_s|memmove_s)\s*\(\s*[^,]+,\s*([A-Za-z_]\w*(?:(?:\.|->)\w+)*)\s*,\s*[^,]+,\s*\1\s*\)"
)
LITEOS_PATH_RE = re.compile(r"(?:^|/)(?:liteos|liteos_m|liteos_a|lite|mini)(?:/|$)", re.IGNORECASE)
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
# Root-daemon / OS-service high-risk sinks (CWE-78 cmd exec, CWE-22/59 privileged fs/mount, CWE-125/787 ioctl/RawData)
PRIV_CMD_EXEC_RE = re.compile(r"\b(?:ForkExec|ForkExecWithExit|popen|system|execvp|execv|execl|execlp)\s*\(")
PRIV_FS_MOUNT_RE = re.compile(
    r"\b(?:mount|umount|umount2|unlink|unlinkat|rmdir|remove|chown|lchown|chmod|fchmod|rename|symlink|symlinkat)\s*\("
)
PATH_TRAVERSAL_GUARD_RE = re.compile(
    r"\b(?:realpath|canonical|IsValidPath|CheckPath|NormalizePath|PathToRealPath)\b|\"\.\.\"|\.\./"
)
IOCTL_OR_RAWDATA_RE = re.compile(r"\b(?:ioctl|Unmarshalling|ReadRawData|ReadBuffer|memcpy_s|memmove_s)\s*\(")
DYNAMIC_PATH_OR_CMD_RE = re.compile(r"(?:\+|\bStringPrintf\b|\bsnprintf\b|\bpush_back\b|\bemplace_back\b|\.c_str\s*\(\))")
FD_OPEN_RE = re.compile(r"\b(socketpair|socket|open|openat|dup|dup2|CreateFd)\s*\(")
DIV_VAR_RE = re.compile(r"(?<!/)/\s*([A-Za-z_]\w*)\b(?!/)")
PARCEL_INT_READ_RE = re.compile(
    r"(?:\b([A-Za-z_]\w*)\s*=\s*[\w>.]+\s*Read(?:Int32|Uint32|Int64|Uint64|Int16|Uint16)\s*\("
    r"|\bRead(?:Int32|Uint32|Int64|Uint64|Int16|Uint16)\s*\(\s*([A-Za-z_]\w*)\s*\)"
    r"|\.(?:read|ReadBuffer|ReadRawData)\s*\([^;\n]*&\s*([A-Za-z_]\w*)\b"
    r"|\b(?:memcpy|memcpy_s)\s*\(\s*&\s*([A-Za-z_]\w*)\s*,)"
)
PROXY_OR_CLIENT_FILE_RE = re.compile(
    r"(?:^|/)(?:[^/]*_proxy(?:_[a-z0-9]+)*\.(?:c|cc|cpp|cxx|h|hpp)|[^/]*proxy\.cpp|"
    r"[^/]*_client(?:_stub|_proxy)?(?:_[a-z0-9]+)*\.(?:c|cc|cpp|cxx|h|hpp)|"
    r"[^/]*client_stub\.(?:c|cc|cpp|cxx|h|hpp))$",
    re.IGNORECASE,
)
SDK_CLIENT_PATH_RE = re.compile(r"(?:^|/)(?:sdk|client)(?:/|$)", re.IGNORECASE)
ASYNC_RAW_THIS_RE = re.compile(
    r"\b(?:PostTask|PostDelayTask|PostSyncTask|std::thread|Submit|Async|AddDeathRecipient|SetCallback|RegisterCallback)\b"
    r"[^;]{0,180}\[(?:=|&|[^\]\n]*,)?\s*this\b"
)
# Cross-module re-entrant callback inside container iteration (iterator invalidation / UAF)
REENTRANT_LOOP_CALLBACK_RE = re.compile(
    r"\bfor\s*\([^;{}]{0,140}\b(?:listeners?|observers?|callbacks?|handlers?|sessions?|clients?|GetListeners|GetObservers|GetCallbacks)\b[^{]*\{[^}]{0,400}"
    r"(?:->|\.)\s*(?:On[A-Z]\w*|Notify\w*|Callback\w*|Handle\w*|Trigger\w*|Invoke\w*)\s*\(",
    re.DOTALL,
)
# Cross-module byte-vs-element unit mismatch: widening typed pointer cast alongside count/size/len/sample vars
WIDENING_PTR_CAST_RE = re.compile(
    r"(?:reinterpret_cast\s*<\s*(?:const\s+)?(?:u?int(?:16|32|64)_t|float|double|char16_t|char32_t|wchar_t)\s*\*>"
    r"|\(\s*(?:const\s+)?(?:u?int(?:16|32|64)_t|float|double)\s*\*\s*\))"
)
COUNT_OR_SIZE_VAR_RE = re.compile(r"(?:size|len|length|count|samples?|frames?|stride|bytes?|capacity|cap)\b", re.IGNORECASE)

LOCK_GUARD_RE = re.compile(
    r"\b(?:std::)?(?:lock_guard|unique_lock|shared_lock|scoped_lock)\s*<[^>]+>\s+\w+\s*\(\s*([A-Za-z_]\w*)"
    r"|\bpthread_mutex_lock\s*\(\s*&?([A-Za-z_]\w*)"
)
MUTEX_METHOD_LOCK_RE = re.compile(r"\b([A-Za-z_]\w*(?:mutex|mtx|lock)[A-Za-z0-9_]*)\.(?:lock|lock_shared)\s*\(\s*\)", re.IGNORECASE)
DELIBERATE_NOLOCK_RE = re.compile(r"(?:NoLock|WithoutLock|Locked|UnLock|Unlock|Inner)$", re.IGNORECASE)
SYMMETRIC_PAIRS: tuple[tuple[str, str], ...] = (
    ("inc", "dec"),
    ("add", "remove"),
    ("add", "del"),
    ("register", "unregister"),
    ("create", "destroy"),
    ("insert", "erase"),
    ("push", "pop"),
    ("start", "stop"),
    ("enable", "disable"),
)
MEMBER_MUTATE_RE = re.compile(
    r"(?:\b([A-Za-z_]\w*_)\s*(?:\+\+|--|\+=|-=|\*=|/=|=(?!=))"
    r"|(?:\+\+|--)\s*([A-Za-z_]\w*_)\b"
    r"|\b([A-Za-z_]\w*_)\s*(?:\.|->)\s*(?:push_back|emplace_back|emplace|insert|erase|clear|pop_back|resize|reset|swap)\s*\("
    r"|\b([A-Za-z_]\w*_)\s*\[[^\]\n]+\]\s*=(?!=))"
)
MEMBER_DEREF_RE = re.compile(r"\b([A-Za-z_]\w*_)\s*->")
ATOMIC_DECL_RE = re.compile(r"\b(?:std::)?atomic(?:<[^>]+>|_\w+)\s+([A-Za-z_]\w*_)\b")
ATOMIC_OP_RE = re.compile(r"\b([A-Za-z_]\w*_)\.(?:fetch_add|fetch_sub|store|exchange|compare_exchange)\s*\(")
CTOR_DTOR_NAME_RE = re.compile(r"(?:^~|::\s*~)")


def _has_symmetric_twin(short_name: str, locked_func_names: set[str]) -> bool:
    low = short_name.lower()
    for a, b in SYMMETRIC_PAIRS:
        if a in low:
            twin = low.replace(a, b, 1)
            if any(fn.lower() == twin for fn in locked_func_names):
                return True
        if b in low:
            twin = low.replace(b, a, 1)
            if any(fn.lower() == twin for fn in locked_func_names):
                return True
    return False


def _collect_atomic_vars(repo_root: Path, src_file: Path) -> set[str]:
    """Check matching header (if present) and source file for `std::atomic` member declarations."""
    atomics = set(ATOMIC_DECL_RE.findall(src_file.read_text(encoding="utf-8", errors="replace")))
    stem = src_file.stem
    for cand_dir in (src_file.parent.parent / "include", src_file.parent):
        hdr = cand_dir / f"{stem}.h"
        if hdr.is_file():
            atomics.update(ATOMIC_DECL_RE.findall(hdr.read_text(encoding="utf-8", errors="replace")))
    return atomics


def _extract_mutated_members(body: str) -> set[str]:
    mutated: set[str] = set()
    for m in MEMBER_MUTATE_RE.finditer(body):
        var = next((g for g in m.groups() if g), None)
        if var and not var.endswith("Mutex_") and "mutex" not in var.lower() and "lock" not in var.lower():
            mutated.add(var)
    return mutated


def _extract_deref_members(body: str) -> set[str]:
    derefs: set[str] = set()
    for var in MEMBER_DEREF_RE.findall(body):
        if var and not var.endswith("Mutex_") and "mutex" not in var.lower() and "lock" not in var.lower():
            derefs.add(var)
    return derefs


def _extract_held_locks(body: str) -> list[str]:
    locks: list[str] = []
    for m in LOCK_GUARD_RE.finditer(body):
        lk = next((g for g in m.groups() if g), None)
        if lk and lk not in locks:
            locks.append(lk)
    for m in MUTEX_METHOD_LOCK_RE.finditer(body):
        lk = m.group(1)
        if lk and lk not in locks:
            locks.append(lk)
    return locks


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


def _iter_sink_files(scan_root: Path) -> list[Path]:
    """Iterate C/C++ implementation sources AND implementation headers using pruned os.walk."""
    return walk_repo_files(scan_root, exts=(CPP_SRC_EXTS | HEADER_EXTS), include_tests=False)


def analyze_native_sinks(
    repo_root: Path,
    *,
    subdir: str | None = None,
    archetype: str = "NATIVE_SINK",
    exclude_symbols: set[tuple[str, str]] | None = None,
    src_files: list[Path] | None = None,
) -> list[GenericEntryInfo]:
    """Scan C/C++ functions (including inline header implementations) for concrete memory/pointer/lifecycle risk signals."""
    scan_root = (repo_root / subdir) if subdir else repo_root
    if src_files is None and not scan_root.exists():
        return []

    excluded = exclude_symbols or set()
    entries: list[GenericEntryInfo] = []
    files_to_scan = src_files if src_files is not None else _iter_sink_files(scan_root)

    for src_file in files_to_scan:
        text = src_file.read_text(encoding="utf-8", errors="replace")
        is_header = src_file.suffix.lower() in HEADER_EXTS
        if is_header and "{" not in text:
            continue
        rel_path = src_file.relative_to(repo_root).as_posix()
        smart_ptr_vars = set(SMART_PTR_VAR_RE.findall(text))
        atomic_vars = _collect_atomic_vars(repo_root, src_file)
        atomic_vars.update(ATOMIC_OP_RE.findall(text))

        # Pass 1: Extract all functions in this file & learn Lock-Protected Member Invariants (Lock-Delta)
        parsed_funcs: list[tuple[str, int, int, str, list[str], set[str], set[str]]] = []
        var_to_locks: dict[str, set[str]] = {}
        var_locked_funcs: dict[str, set[str]] = {}
        var_locked_count: dict[str, int] = {}
        var_unlocked_count: dict[str, int] = {}
        var_unlocked_deref_count: dict[str, int] = {}
        seen_starts: set[int] = set()

        func_matches = list(FUNC_DEF_RE.finditer(text))
        if is_header:
            func_matches.extend(INLINE_HEADER_FUNC_RE.finditer(text))

        for m in func_matches:
            matched_hdr = m.group(0).lstrip()
            # Reject C++ constructor member-initializer lists (`: member_(arg) {` or `, member_(arg) {`)
            if matched_hdr.startswith((":", ",")):
                continue
            symbol = m.group(1)
            short_name = symbol.split("::")[-1]
            if short_name in CPP_KEYWORDS or short_name.endswith("_"):
                continue
            # Also reject constructor initializer lines (but NEVER C++ access specifiers `public:` / `private:` / `protected:`)
            pre_chunk = text[max(0, m.start() - 220) : m.start()].rstrip()
            if pre_chunk.endswith(",") or (
                pre_chunk.endswith(":") and not re.search(r"\b(?:public|private|protected)\s*:$", pre_chunk)
            ):
                continue
            open_brace = m.end() - 1
            close_brace = _find_matching_brace(text, open_brace)
            start_line = _offset_to_line(text, m.start())
            if start_line in seen_starts:
                continue
            end_line = _offset_to_line(text, close_brace)
            if end_line - start_line < 3:
                continue
            seen_starts.add(start_line)
            body = text[open_brace : close_brace + 1]
            held_locks = _extract_held_locks(body)
            mutated = _extract_mutated_members(body) - atomic_vars
            derefed = _extract_deref_members(body) - atomic_vars
            parsed_funcs.append((symbol, start_line, end_line, body, held_locks, mutated, derefed))

            # Skip constructors/destructors when building lock symmetry statistics
            cls_name = symbol.split("::")[-2] if "::" in symbol else ""
            is_ctor_dtor = bool(CTOR_DTOR_NAME_RE.search(symbol)) or (cls_name and short_name == cls_name)
            if not is_ctor_dtor:
                for var in mutated:
                    if held_locks:
                        var_to_locks.setdefault(var, set()).update(held_locks)
                        var_locked_funcs.setdefault(var, set()).add(short_name)
                        var_locked_count[var] = var_locked_count.get(var, 0) + 1
                    else:
                        var_unlocked_count[var] = var_unlocked_count.get(var, 0) + 1
                if not held_locks:
                    for var in derefed:
                        var_unlocked_deref_count[var] = var_unlocked_deref_count.get(var, 0) + 1

        # Pass 2: Score concrete static memory/pointer/lifecycle AND Lock-Delta concurrency signals
        for symbol, start_line, end_line, body, held_locks, mutated, derefed in parsed_funcs:
            if (rel_path, symbol) in excluded:
                continue
            short_name = symbol.split("::")[-1]
            cls_name = symbol.split("::")[-2] if "::" in symbol else ""
            is_ctor_dtor = bool(CTOR_DTOR_NAME_RE.search(symbol)) or (cls_name and short_name == cls_name)

            signals: list[str] = []
            bonus = 20.0

            # Lock-Delta: non-atomic member mutated/dereferenced WITHOUT lock when sibling method(s) hold a mutex to mutate it
            if not is_ctor_dtor and not held_locks and (mutated or derefed) and not DELIBERATE_NOLOCK_RE.search(short_name):
                asymmetric_hits: list[str] = []
                twin_match = False
                for var in sorted(mutated):
                    if var in var_to_locks and var_locked_count.get(var, 0) >= 1 and var_unlocked_count.get(var, 0) <= 2:
                        expected_lk = sorted(var_to_locks[var])[0]
                        asymmetric_hits.append(f"{var}@{expected_lk}")
                        if _has_symmetric_twin(short_name, var_locked_funcs.get(var, set())):
                            twin_match = True
                if asymmetric_hits:
                    signals.append(f"asymmetric_lock_mutation:{','.join(asymmetric_hits[:3])}")
                    if twin_match:
                        signals.append("symmetric_lock_twin")
                        bonus += 80.0
                    else:
                        bonus += 45.0
                else:
                    # Only flag true outlier unlocked pointer derefs when sibling methods mutate it under lock
                    deref_race_hits = [
                        f"{var}@{sorted(var_to_locks[var])[0]}"
                        for var in sorted(derefed)
                        if var in var_to_locks
                        and var_locked_count.get(var, 0) >= 1
                        and var_unlocked_count.get(var, 0) <= 1
                        and var_unlocked_deref_count.get(var, 0) <= 2
                    ]
                    if deref_race_hits:
                        signals.append(f"asymmetric_lock_deref:{','.join(deref_race_hits[:3])}")
                        bonus += 38.0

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

            # Root-daemon command execution with dynamic arguments (CWE-78)
            if PRIV_CMD_EXEC_RE.search(body) and DYNAMIC_PATH_OR_CMD_RE.search(body):
                signals.append("privileged_cmd_exec")
                bonus += 42.0

            # Privileged filesystem / mount / unlink / chown / symlink op lacking path-traversal/canonicalization guard (CWE-22/59)
            if (
                PRIV_FS_MOUNT_RE.search(body)
                and DYNAMIC_PATH_OR_CMD_RE.search(body)
                and not PATH_TRAVERSAL_GUARD_RE.search(body)
            ):
                signals.append("privileged_fs_or_mount_op")
                bonus += 36.0

            # Kernel ioctl / RawData / Unmarshalling / variable-length buffer copy (CWE-787/125/190)
            if IOCTL_OR_RAWDATA_RE.search(body) and (
                "reinterpret_cast" in body or "static_cast<" in body or "RawData" in body or "ioctl(" in body
            ):
                signals.append("ioctl_or_rawdata_buffer_op")
                bonus += 30.0

            # memcpy_s / memmove_s with identical non-literal variable for both destMax and count (defeats bounds check!)
            same_len_m = MEMCPY_S_SAME_LEN_RE.search(body)
            if same_len_m:
                signals.append(f"memcpy_s_identical_destmax_count:{same_len_m.group(1)}")
                bonus += 42.0

            # Unchecked OpenHarmony nullable API return dereferenced without null guard (CWE-476)
            for nm in OHOS_NULLABLE_ASSIGN_RE.finditer(body):
                nvar = nm.group(1)
                after = body[nm.end() :]
                dm = re.search(rf"(?:\b{re.escape(nvar)}\s*->|\*\s*{re.escape(nvar)}\b)", after)
                if dm and not _has_null_guard_between(after[: dm.start()], nvar):
                    signals.append(f"unchecked_ohos_nullable_deref:{nvar}")
                    bonus += 45.0
                    break

            # Untrusted integer read (Parcel Read* / stream .read(&len) / memcpy(&len)) flowing into alloc/resize/copy/index/loop
            for pm in PARCEL_INT_READ_RE.finditer(body):
                pvar = next((g for g in pm.groups() if g), None)
                if not pvar:
                    continue
                tail = body[pm.end() :]
                use_re = re.compile(
                    rf"(?:\b(?:malloc|calloc|realloc|memcpy|memcpy_s|resize|reserve)\s*\([^;\n]*\b{re.escape(pvar)}\b"
                    rf"|\[\s*{re.escape(pvar)}\s*\]"
                    rf"|\bfor\s*\([^;\n]*;[^;\n]*<\s*{re.escape(pvar)}\b)"
                )
                um = use_re.search(tail)
                if um:
                    between = tail[: um.start()]
                    # Only treat a real upper bound (>= 10 or named MAX/size/len/capacity) as a guard; ignore `var > 0` / `var >= 1`!
                    bound_re = re.compile(
                        rf"\b{re.escape(pvar)}\s*(?:>|>=|<|<=)\s*(?:MAX_|kMax|[A-Z_]+_MAX|[1-9]\d+|size\b|len\b|length\b|capacity\b|sizeof\b)"
                    )
                    if not bound_re.search(between):
                        signals.append(f"parcel_unchecked_size_or_index:{pvar}")
                        bonus += 45.0
                        break

            # Raw `this` captured in async lambda / thread / death-recipient callback (classic OpenHarmony UAF)
            if ASYNC_RAW_THIS_RE.search(body) and "weak_from_this" not in body and "wptr<" not in body:
                signals.append("async_raw_this_capture")
                bonus += 35.0

            # nlohmann::json unchecked `.at()` / `.get<T>()` without type check -> std::abort() under -fno-exceptions
            if (
                NLOHMANN_JSON_HINT_RE.search(body)
                and NLOHMANN_JSON_ACCESS_RE.search(body)
                and not NLOHMANN_TYPE_CHECK_RE.search(body)
                and "try {" not in body
            ):
                signals.append("nlohmann_json_unchecked_type_abort")
                bonus += 38.0

            # Untrusted integer/JSON field passed directly as a POSIX fd (arbitrary fd read/lseek confused deputy)
            if (
                FD_CONSUME_RE.search(body)
                and UNTRUSTED_INT_SOURCE_RE.search(body)
                and "ReadFileDescriptor" not in body
            ):
                signals.append("untrusted_int_as_fd")
                bonus += 36.0

            # Kernel / HDF driver untrusted user buffer & memory ops (C kernel/driver repos)
            if KERNEL_DRIVER_SINK_RE.search(body):
                signals.append("kernel_or_hdf_driver_buffer_op")
                bonus += 34.0

            # Cross-module re-entrant virtual/callback invocation while iterating container (iterator invalidation UAF)
            if REENTRANT_LOOP_CALLBACK_RE.search(body):
                signals.append("reentrant_callback_in_container_loop")
                bonus += 42.0

            # Cross-module byte-vs-element unit mismatch: widening pointer cast alongside length/count/sample vars
            if WIDENING_PTR_CAST_RE.search(body) and COUNT_OR_SIZE_VAR_RE.search(body):
                signals.append("widening_ptr_cast_unit_mismatch_risk")
                bonus += 36.0

            # ArkTS/JS -> C++ NAPI boundary entries performing concrete native unwrap/buffer/memory/cast work
            if NAPI_BRIDGE_ENTRY_RE.search(body) and NAPI_NATIVE_WORK_RE.search(body):
                signals.append("napi_bridge_boundary")
                bonus += 24.0

            # Socket / netlink / C parser boundary operations
            if SOCKET_IO_SINK_RE.search(body) or (
                C_TEXT_PARSE_SINK_RE.search(body) and (end_line - start_line) >= 12
            ):
                signals.append("socket_or_c_parse_boundary")
                bonus += 30.0

            # POSIX/stdio file I/O coupled with heap/buffer allocation or unguarded mutating file/dir paths
            if POSIX_FILE_IO_RE.search(body) and (
                POSIX_FILE_RISK_COMPANION_RE.search(body)
                or (
                    POSIX_FILE_MUTATE_RE.search(body)
                    and DYNAMIC_PATH_OR_CMD_RE.search(body)
                    and not PATH_TRAVERSAL_GUARD_RE.search(body)
                )
            ):
                signals.append("posix_file_io_boundary")
                bonus += 28.0

            # C goto-cleanup function with uninitialized local pointers/fds (CWE-908/457/415)
            if (
                C_GOTO_CLEANUP_RE.search(body)
                and C_CLEANUP_FREE_RE.search(body)
                and C_UNINIT_LOCAL_DECL_RE.search(body)
            ):
                signals.append("c_uninit_goto_cleanup")
                bonus += 34.0

            # Unchecked return value on *_s safe-copy statement in non-trivial C/C++ routines
            if BARE_SAFE_COPY_RE.search(body) and (end_line - start_line) >= 10:
                signals.append("unchecked_safe_copy_return")
                bonus += 22.0

            # Potential STL iterator invalidation in erase-inside-loop
            if LOOP_ITER_ERASE_RE.search(body):
                erase_pos = body.find(".erase(")
                prefix_seg = body[max(0, erase_pos - 16) : erase_pos] if erase_pos >= 0 else ""
                if "= " not in prefix_seg and "=" not in prefix_seg[-4:]:
                    signals.append("stl_iter_erase_in_loop")
                    bonus += 28.0

            if not signals:
                # For ENGINE_SUBDIR, keep non-trivial parser/builtin/runtime functions with safe-copy ops
                if archetype == "ENGINE_SUBDIR" and SAFE_COPY_RE.search(body) and (end_line - start_line) >= 12:
                    signals.append("engine_buffer_operation")
                    bonus += 15.0
                else:
                    continue

            # Prioritize standard-system services/daemons over LiteOS-M/mini layers & client-side SDK/IPC proxies
            if PROXY_OR_CLIENT_FILE_RE.search(rel_path):
                bonus -= 28.0 if SDK_CLIENT_PATH_RE.search(rel_path) else 18.0
            elif rel_path.startswith(("services/", "core/")) or "/services/" in rel_path or "/core/" in rel_path:
                bonus += 10.0
            elif rel_path.startswith(("interfaces/", "frameworks/")) or "/frameworks/" in rel_path:
                bonus += 4.0
            elif SDK_CLIENT_PATH_RE.search(rel_path):
                bonus -= 10.0
            if LITEOS_PATH_RE.search(rel_path):
                bonus -= 10.0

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


def analyze_multilang_sinks(
    repo_root: Path,
    *,
    rust_files: list[Path] | None = None,
    js_ts_files: list[Path] | None = None,
    archetype: str = "NATIVE_SINK",
) -> list[GenericEntryInfo]:
    """Extract high-signal functions from Rust (`.rs`) and ArkTS/TS/JS (`.ets/.ts/.js`) source files."""
    entries: list[GenericEntryInfo] = []
    rs_list = rust_files if rust_files is not None else walk_repo_files(repo_root, exts=RUST_EXTS, include_tests=False)
    for rs_file in rs_list:
        text = rs_file.read_text(encoding="utf-8", errors="replace")
        rel_path = rs_file.relative_to(repo_root).as_posix()
        for m in RUST_FN_RE.finditer(text):
            sym = m.group(1)
            open_b = m.end() - 1
            close_b = _find_matching_brace(text, open_b, language="rust")
            sl = _offset_to_line(text, m.start())
            el = _offset_to_line(text, close_b)
            if el - sl < 2:
                continue
            body = text[open_b : close_b + 1]
            hits = sorted(set(RUST_UNSAFE_SINK_RE.findall(body)))
            if not hits:
                continue
            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=sym,
                    start_line=sl,
                    end_line=el,
                    archetype=archetype,
                    risk_signals=[f"rust_unsafe:{','.join(hits[:4])}"],
                    score_bonus=62.0 if "unsafe" in m.group(0) else 54.0,
                )
            )

    js_list = js_ts_files if js_ts_files is not None else walk_repo_files(repo_root, exts=JS_TS_EXTS, include_tests=False)
    js_skip = {"if", "for", "while", "switch", "catch", "constructor"}
    for js_file in js_list:
        text = js_file.read_text(encoding="utf-8", errors="replace")
        rel_path = js_file.relative_to(repo_root).as_posix()
        for m in JS_FN_RE.finditer(text):
            sym = m.group(1) or m.group(2) or ""
            if not sym or sym in js_skip:
                continue
            open_b = m.end() - 1
            close_b = _find_matching_brace(text, open_b, language="js")
            sl = _offset_to_line(text, m.start())
            el = _offset_to_line(text, close_b)
            if el - sl < 2:
                continue
            body = text[open_b : close_b + 1]
            hits = sorted(set(JS_SINK_RE.findall(body)))
            if not hits:
                continue
            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=sym,
                    start_line=sl,
                    end_line=el,
                    archetype=archetype,
                    risk_signals=[f"ets_js_sink:{','.join(hits[:4])}"],
                    score_bonus=50.0,
                )
            )
    return entries
