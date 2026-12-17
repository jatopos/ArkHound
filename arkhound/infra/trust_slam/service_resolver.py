"""Zero-token 1-hop Stub -> Service implementation resolver for OpenHarmony C++ SA repos.

In OpenHarmony SA modules, `*Stub::HandleFoo()` frequently unmarshals `MessageParcel`
and delegates immediately to `*Service::Foo()` or `innerMgr_->Foo()`, where the real
`VerifyCallingPermission` / `CheckSystemApp` check lives. Resolving that 1-hop callee
dramatically cuts false positives while spotlighting genuine Stub-to-Service auth gaps.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from arkhound.infra.fs_walk import walk_repo_files

from .ipc_stub_parser import AUTH_CHECK_RE, CPP_METHOD_SIG_RE, SENSITIVE_SINK_RE, _find_matching_brace, _offset_to_line

# Matches member / direct calls inside a Stub handler body, excluding Parcel & std helpers
DELEGATE_CALL_RE = re.compile(r"(?:->|\.)?([A-Z][A-Za-z0-9_]{2,})\s*\(")
# Generic all-caps subsystem logging macros (e.g. HILOG_ERROR, ACCOUNT_LOGE, NETMGR_LOG_E, MEDIA_LOGI, HDF_LOGW)
LOG_MACRO_RE = re.compile(r"^[A-Z0-9_]*LOG[EWIDVF]?(?:_[A-Z]+)?$")

IGNORED_CALLS: frozenset[str] = frozenset(
    {
        "ReadInt8",
        "ReadInt16",
        "ReadInt32",
        "ReadInt64",
        "ReadUint8",
        "ReadUint16",
        "ReadUint32",
        "ReadUint64",
        "ReadBool",
        "ReadFloat",
        "ReadDouble",
        "ReadString",
        "ReadString16",
        "ReadStringVector",
        "ReadInt32Vector",
        "ReadUint32Vector",
        "ReadRawData",
        "ReadBuffer",
        "ReadUnpadBuffer",
        "ReadFileDescriptor",
        "ReadParcelable",
        "ReadStrongParcelable",
        "ReadRemoteObject",
        "ReadInterfaceToken",
        "WriteInt32",
        "WriteUint32",
        "WriteBool",
        "WriteString",
        "WriteParcelable",
        "WriteRemoteObject",
        "GetDescriptor",
        "OnRemoteRequest",
        "VerifyCallingPermission",
        "CheckSystemApp",
        "IsSystemApp",
        "VerifyAccessToken",
    }
)


@dataclass(slots=True)
class ServiceMethodRecord:
    file_path: str
    class_name: str
    method_name: str
    start_line: int
    end_line: int
    auth_checks: list[tuple[int, str]] = field(default_factory=list)
    sensitive_sinks: list[tuple[int, str]] = field(default_factory=list)


class ServiceImplIndex:
    """Lightweight repo-wide index of C++ service/manager method implementations."""

    def __init__(self, repo_root: Path, *, cpp_files: list[Path] | None = None) -> None:
        self.repo_root = repo_root
        self.by_method_name: dict[str, list[ServiceMethodRecord]] = {}
        self._build(cpp_files)

    def _build(self, cpp_files: list[Path] | None = None) -> None:
        files = cpp_files if cpp_files is not None else walk_repo_files(self.repo_root, exts={".cpp"}, include_tests=False)
        for cpp_file in files:
            name_lower = cpp_file.name.lower()
            if "stub" in name_lower or "proxy" in name_lower:
                continue

            text = cpp_file.read_text(encoding="utf-8", errors="replace")
            rel_path = cpp_file.relative_to(self.repo_root).as_posix()
            for match in CPP_METHOD_SIG_RE.finditer(text):
                class_name = match.group(1)
                method_name = match.group(2)
                if class_name.endswith("Stub") or class_name.endswith("Proxy"):
                    continue
                open_brace = match.end() - 1
                close_brace = _find_matching_brace(text, open_brace)
                start_line = _offset_to_line(text, match.start())
                end_line = _offset_to_line(text, close_brace)
                body = text[open_brace : close_brace + 1]

                auth_checks: list[tuple[int, str]] = []
                sensitive_sinks: list[tuple[int, str]] = []
                for rel_idx, line_str in enumerate(body.splitlines()):
                    abs_line = start_line + rel_idx
                    for m in AUTH_CHECK_RE.finditer(line_str):
                        auth_checks.append((abs_line, m.group(1)))
                    for m in SENSITIVE_SINK_RE.finditer(line_str):
                        sensitive_sinks.append((abs_line, m.group(1)))

                rec = ServiceMethodRecord(
                    file_path=rel_path,
                    class_name=class_name,
                    method_name=method_name,
                    start_line=start_line,
                    end_line=end_line,
                    auth_checks=auth_checks,
                    sensitive_sinks=sensitive_sinks,
                )
                self.by_method_name.setdefault(method_name, []).append(rec)

    def resolve_delegates(self, stub_method_name: str, stub_body: str) -> list[ServiceMethodRecord]:
        """Find candidate 1-hop service implementation methods invoked by a Stub handler."""
        candidates: list[str] = []
        # Common OHOS naming convention: HandleFoo / ProcFoo / FooInner -> Foo
        stripped = re.sub(r"^(?:Handle|Proc|Cmd|Stub)", "", stub_method_name)
        stripped = re.sub(r"(?:Inner|Stub)$", "", stripped)
        if stripped and stripped != stub_method_name:
            candidates.append(stripped)

        for call_name in DELEGATE_CALL_RE.findall(stub_body):
            if call_name not in IGNORED_CALLS and not LOG_MACRO_RE.fullmatch(call_name) and call_name not in candidates:
                candidates.append(call_name)

        resolved: list[ServiceMethodRecord] = []
        seen: set[tuple[str, int]] = set()
        for name in candidates:
            for rec in self.by_method_name.get(name, [])[:2]:
                key = (rec.file_path, rec.start_line)
                if key not in seen:
                    seen.add(key)
                    resolved.append(rec)
            if len(resolved) >= 3:
                break
        return resolved
