"""Deterministic OpenHarmony SA / IPC Stub static analyzer (Layers 2 & 3 of OH-TrustSLAM).

Analyzes `sa_profile/*.json` and `*_stub.cpp` / `OnRemoteRequest` implementations to:
1. Extract IPC dispatch handlers and command codes (map registrations, switch cases, IDL stubs).
2. Measure statement ordering between untrusted `MessageParcel::Read*` deserialization calls
   and permission/identity verification (`VerifyCallingPermission`, `IsSystemApp`, etc.).
3. Expose stub body text so `ServiceImplIndex` can resolve 1-hop delegated `*Service` auth checks.
4. Detect intra-Stub Privilege Delta (outlier handlers lacking checks present in sibling handlers).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CPP_METHOD_SIG_RE = re.compile(
    r"^\s*(?:[\w:<>&*\s]+?)\s+([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*)?\{",
    re.MULTILINE,
)

MAP_BINDING_RE = re.compile(
    r"(?:[A-Za-z_]\w*(?:FuncMap_|funcMap_|Funcs_|funcs_|handlerMap_))\s*\[\s*([^\]]+)\s*\]\s*=\s*&?(?:[A-Za-z_]\w*::)?([A-Za-z_]\w*)",
)
SWITCH_CASE_RE = re.compile(
    r"case\s+([^:]+):\s*(?:\n\s*)?(?:return\s+|ret\s*=\s*|errCode\s*=\s*)?(?:this->)?([A-Za-z_]\w*)\s*\(",
)

PARCEL_READ_RE = re.compile(
    r"\b(?:data|parcel|inData|request)\s*(?:\.|->)\s*(Read(?:Int8|Int16|Int32|Int64|Uint8|Uint16|Uint32|Uint64|"
    r"Bool|Float|Double|String|String16|StringVector|Int32Vector|Uint32Vector|RawData|Buffer|"
    r"UnpadBuffer|FileDescriptor|Parcelable|StrongParcelable|RemoteObject|InterfaceToken|CString))\s*\("
)

# True authorization/privilege verification APIs (excludes bare GetCallingPid/Uid/TokenID identity getters)
AUTH_CHECK_RE = re.compile(
    r"\b(VerifyCallingPermission|VerifyPermission|VerifyAccessToken|CheckCallerPermission|"
    r"CheckPermission|Check[A-Za-z0-9_]*Permission|CheckSystemApp|IsSystemApp|VerifySystemApp|"
    r"VerifyNativeToken|IsRootOrShell|CheckCallingToken|VerifyCallingOrSelfPermission|"
    r"JudgeCallerIsAllowedToUseSystemAPI|IsSystemCalling)\s*\("
)

SENSITIVE_SINK_RE = re.compile(
    r"\b(memcpy|memcpy_s|memmove|strcpy|strncpy|sprintf|snprintf|malloc|calloc|realloc|"
    r"resize|reserve|open|fopen|unlink|remove|rename|chmod|chown|dlopen|system|popen|realpath)\s*\("
)


@dataclass(slots=True)
class StubHandlerInfo:
    file_path: str
    class_name: str
    method_name: str
    start_line: int
    end_line: int
    body: str = ""
    ipc_code: str | None = None
    parcel_reads: list[tuple[int, str]] = field(default_factory=list)
    auth_checks: list[tuple[int, str]] = field(default_factory=list)
    delegated_auth_checks: list[dict[str, Any]] = field(default_factory=list)
    delegated_targets: list[dict[str, Any]] = field(default_factory=list)
    sensitive_sinks: list[tuple[int, str]] = field(default_factory=list)
    pre_auth_reads: int = 0
    privilege_delta: bool = False


def parse_sa_profiles(repo_root: Path) -> list[dict[str, Any]]:
    """Extract System Ability IDs and process metadata from both `sa_profile/*.json` and `sa_profile/*.xml`."""
    profiles: list[dict[str, Any]] = []
    for json_file in repo_root.rglob("sa_profile/*.json"):
        if not json_file.is_file():
            continue
        try:
            data = json.loads(json_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        process = str(data.get("process", ""))
        for sa in data.get("systemability", []) or []:
            sa_id = str(sa.get("name", ""))
            if sa_id:
                profiles.append(
                    {
                        "sa_id": sa_id,
                        "process": process,
                        "libpath": str(sa.get("libpath", "")),
                        "distributed": bool(sa.get("distributed", False)),
                        "source_file": json_file.relative_to(repo_root).as_posix(),
                    }
                )

    for xml_file in repo_root.rglob("sa_profile/*.xml"):
        if not xml_file.is_file():
            continue
        try:
            root = ET.fromstring(xml_file.read_text(encoding="utf-8", errors="replace"))
        except ET.ParseError:
            continue
        process = (root.findtext("process") or "").strip()
        for sa_elem in root.findall("systemability"):
            sa_id = (sa_elem.findtext("name") or "").strip()
            if sa_id:
                profiles.append(
                    {
                        "sa_id": sa_id,
                        "process": process,
                        "libpath": (sa_elem.findtext("libpath") or "").strip(),
                        "distributed": (sa_elem.findtext("distributed") or "").strip().lower() == "true",
                        "source_file": xml_file.relative_to(repo_root).as_posix(),
                    }
                )
    return profiles


def _find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Find matching closing brace index while skipping C++ comments and string literals."""
    depth = 0
    i = open_brace_idx
    n = len(text)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_single:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def recompute_privilege_deltas(handlers: list[StubHandlerInfo]) -> None:
    """Detect intra-Stub Privilege Delta accounting for both Stub-level and 1-hop Service auth checks."""
    by_class: dict[str, list[StubHandlerInfo]] = {}
    for h in handlers:
        if h.method_name != "OnRemoteRequest":
            by_class.setdefault(h.class_name, []).append(h)

    for class_handlers in by_class.values():
        if len(class_handlers) < 3:
            continue
        with_auth = sum(1 for h in class_handlers if (h.auth_checks or h.delegated_auth_checks))
        if with_auth / len(class_handlers) >= 0.5:
            for h in class_handlers:
                if not h.auth_checks and not h.delegated_auth_checks and h.parcel_reads:
                    h.privilege_delta = True


def analyze_stub_file(file_path: Path, repo_root: Path) -> list[StubHandlerInfo]:
    """Extract IPC stub handlers and Pre-Auth Parcel read counts (excludes client-side *Proxy classes)."""
    fname_lower = file_path.name.lower()
    if fname_lower.endswith("_proxy.cpp") or fname_lower.endswith("proxy.cpp"):
        return []
    text = file_path.read_text(encoding="utf-8", errors="replace")
    if "OnRemoteRequest" not in text and "MessageParcel" not in text:
        return []

    rel_path = file_path.relative_to(repo_root).as_posix()

    method_to_code: dict[str, str] = {}
    for code_expr, method in MAP_BINDING_RE.findall(text):
        method_to_code[method] = code_expr.strip()
    for code_expr, method in SWITCH_CASE_RE.findall(text):
        method_to_code.setdefault(method, code_expr.strip())

    handlers: list[StubHandlerInfo] = []
    for match in CPP_METHOD_SIG_RE.finditer(text):
        class_name = match.group(1)
        method_name = match.group(2)
        params = match.group(3)
        if class_name.endswith("Proxy"):
            continue
        if "MessageParcel" not in params and method_name != "OnRemoteRequest" and method_name not in method_to_code:
            continue

        open_brace = match.end() - 1
        close_brace = _find_matching_brace(text, open_brace)
        start_line = _offset_to_line(text, match.start())
        end_line = _offset_to_line(text, close_brace)
        body = text[open_brace : close_brace + 1]

        parcel_reads: list[tuple[int, str]] = []
        auth_checks: list[tuple[int, str]] = []
        sensitive_sinks: list[tuple[int, str]] = []

        for rel_idx, line_str in enumerate(body.splitlines()):
            abs_line = start_line + rel_idx
            for m in PARCEL_READ_RE.finditer(line_str):
                read_fn = m.group(1)
                if read_fn != "ReadInterfaceToken":
                    parcel_reads.append((abs_line, read_fn))
            for m in AUTH_CHECK_RE.finditer(line_str):
                auth_checks.append((abs_line, m.group(1)))
            for m in SENSITIVE_SINK_RE.finditer(line_str):
                sensitive_sinks.append((abs_line, m.group(1)))

        first_auth_line = min((ln for ln, _ in auth_checks), default=10**9)
        pre_auth_reads = sum(1 for ln, _ in parcel_reads if ln < first_auth_line)

        handlers.append(
            StubHandlerInfo(
                file_path=rel_path,
                class_name=class_name,
                method_name=method_name,
                start_line=start_line,
                end_line=end_line,
                body=body,
                ipc_code=method_to_code.get(method_name),
                parcel_reads=parcel_reads,
                auth_checks=auth_checks,
                sensitive_sinks=sensitive_sinks,
                pre_auth_reads=pre_auth_reads,
            )
        )

    return handlers
