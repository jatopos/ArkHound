"""OpenHarmony 6.0 / 7.0 IDL Interface -> Server RPC Cartographer (OH-TrustSLAM).

OpenHarmony 6.0+ migrated most SystemAbility IPC stubs from handwritten `*_stub.cpp`
to `.idl` declarations (`interface IFoo { ... }`), where build-time codegen creates
`FooStub` and server classes inherit `public FooStub`.

This zero-token parser:
1. Extracts RPC method declarations and `[in]` input types from non-test `*.idl` files.
2. Resolves server classes inheriting `<Name>Stub` across non-test headers.
3. Maps server-side C++ method implementations, checks direct + 1-hop authorization,
   and computes intra-interface Privilege Delta across all sibling RPC methods.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from arkhound.infra.fs_walk import walk_repo_files

from .ipc_stub_parser import AUTH_CHECK_RE, SENSITIVE_SINK_RE, _find_matching_brace, _offset_to_line

IDL_INTERFACE_RE = re.compile(r"\binterface\s+(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\s*\{")
IDL_METHOD_RE = re.compile(
    r"(?:\[([^\]]*)\]\s*)*"
    r"(?:void|boolean|byte|short|int|long|float|double|String|unsigned\s+\w+|List<[^>]+>|Map<[^>]+>|[A-Za-z_][\w:]*)\s+"
    r"([A-Za-z_]\w*)\s*\(([^)]*)\)\s*;",
    re.DOTALL,
)
CLASS_INHERIT_RE = re.compile(
    r"\bclass\s+(?:[A-Z_]+\s+)*([A-Za-z_]\w*)\s*:\s*([^{;]+)\{"
)
STUB_BASE_RE = re.compile(r"\b(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*Stub)\b")

EXTRA_AUTH_RE = re.compile(
    r"\b(VerifySystemPermission|VerifySelfPermission|VerifyPermission|PermissionUtil::\w+|"
    r"CheckSystemApp|CheckCallerPermission|CheckAudioSystemPermission|VerifyClientPermission|"
    r"CheckIsSystemApp|IsSystemApp|CheckCallingUid|VerifyCallingPermission|CheckPermission|"
    r"VerifyAccessToken|CheckAccessToken|CheckCallerIsSystemApp)\b"
)
MUTATING_RPC_RE = re.compile(
    r"^(?:Set|Update|Create|Delete|Remove|Destroy|Load|Unload|Regist|Regiest|Unregist|"
    r"Write|Modify|Add|Reset|Enable|Disable|Start|Stop|Release|Switch|Select|Grant|Revoke|Open|Close|Send|Transfer)",
    re.IGNORECASE,
)
COMPLEX_IN_PARAM_RE = re.compile(
    r"\[in\][^\n,)]*(?:List<|Map<|String|IRemoteObject|FileDescriptor|Ashmem|Config|Param|Info|Descriptor|Buffer|Data|Array)"
)
CLIENT_CALLBACK_IFACE_RE = re.compile(r"(?:Listener|Callback|Client|Cb|Observer)$", re.IGNORECASE)


@dataclass(slots=True)
class IdlMethodDecl:
    interface_name: str
    stub_base_name: str
    method_name: str
    idl_file: str
    in_param_count: int
    has_complex_in_param: bool
    is_oneway: bool


@dataclass(slots=True)
class IdlServerRpcNode:
    file_path: str
    class_name: str
    method_name: str
    interface_name: str
    idl_file: str
    start_line: int
    end_line: int
    in_param_count: int
    has_complex_in_param: bool
    is_oneway: bool
    is_mutating: bool
    auth_checks: list[tuple[int, str]] = field(default_factory=list)
    sensitive_sinks: list[tuple[int, str]] = field(default_factory=list)
    privilege_delta: bool = False
    priority_score: float = 0.0


def _stub_name_for_interface(iface: str) -> str:
    # OpenHarmony IDL convention: `IAudioPolicy` -> `AudioPolicyStub`, `IStandardAudioService` -> `StandardAudioServiceStub`
    if len(iface) >= 2 and iface[0] == "I" and iface[1].isupper():
        return f"{iface[1:]}Stub"
    return f"{iface}Stub"


def _is_test_path(path: Path) -> bool:
    return bool({p.lower() for p in path.parts} & {"test", "tests", "unittest", "fuzztest", "mock", "mocks", "benchmark"})


def parse_idl_interfaces(
    repo_root: Path,
    *,
    idl_files: list[Path] | None = None,
) -> dict[str, list[IdlMethodDecl]]:
    """Parse non-test `.idl` files and group RPC methods by generated `*Stub` base class name."""
    by_stub: dict[str, list[IdlMethodDecl]] = {}
    files = idl_files if idl_files is not None else walk_repo_files(repo_root, exts={".idl"}, include_tests=False)
    for idl_file in files:
        text = idl_file.read_text(encoding="utf-8", errors="replace")
        # Strip C/C++ comments to prevent false method hits inside comments
        cleaned = re.sub(r"//[^\n]*", "", text)
        cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
        rel_idl = idl_file.relative_to(repo_root).as_posix()

        for im in IDL_INTERFACE_RE.finditer(cleaned):
            iface = im.group(1)
            if CLIENT_CALLBACK_IFACE_RE.search(iface):
                continue
            open_b = im.end() - 1
            close_b = _find_matching_brace(cleaned, open_b)
            body = cleaned[open_b + 1 : close_b]
            stub_name = _stub_name_for_interface(iface)

            seen_methods: set[str] = set()
            for mm in IDL_METHOD_RE.finditer(body):
                attrs = (mm.group(1) or "").lower()
                method = mm.group(2)
                params = mm.group(3) or ""
                if method in seen_methods:
                    continue
                seen_methods.add(method)
                in_count = len(re.findall(r"\[in\]", params))
                has_complex = bool(COMPLEX_IN_PARAM_RE.search(params))
                by_stub.setdefault(stub_name, []).append(
                    IdlMethodDecl(
                        interface_name=iface,
                        stub_base_name=stub_name,
                        method_name=method,
                        idl_file=rel_idl,
                        in_param_count=in_count,
                        has_complex_in_param=has_complex,
                        is_oneway="oneway" in attrs,
                    )
                )
    return by_stub


def find_stub_implementing_classes(
    repo_root: Path,
    stub_names: set[str],
    *,
    header_files: list[Path] | None = None,
) -> dict[str, str]:
    """Map concrete server `ClassName -> StubBaseName` by scanning non-test headers."""
    class_to_stub: dict[str, str] = {}
    if not stub_names:
        return class_to_stub
    hdrs = header_files if header_files is not None else walk_repo_files(repo_root, exts={".h", ".hpp"}, include_tests=False)
    for hdr in hdrs:
        text = hdr.read_text(encoding="utf-8", errors="replace")
        for cm in CLASS_INHERIT_RE.finditer(text):
            cls_name = cm.group(1)
            bases_str = cm.group(2)
            for bm in STUB_BASE_RE.finditer(bases_str):
                base = bm.group(1)
                if base in stub_names:
                    class_to_stub[cls_name] = base
                    break
    return class_to_stub


def analyze_idl_server_rpcs(
    repo_root: Path,
    *,
    untrusted_selinux: bool = False,
    idl_files: list[Path] | None = None,
    header_files: list[Path] | None = None,
    cpp_files: list[Path] | None = None,
) -> list[IdlServerRpcNode]:
    """Map OpenHarmony `.idl` server-side RPC implementations and compute intra-interface Privilege Delta."""
    idl_by_stub = parse_idl_interfaces(repo_root, idl_files=idl_files)
    if not idl_by_stub:
        return []

    class_to_stub = find_stub_implementing_classes(repo_root, set(idl_by_stub.keys()), header_files=header_files)
    if not class_to_stub:
        return []

    # Build fast lookup: (ClassName, MethodName) -> IdlMethodDecl
    target_methods: dict[tuple[str, str], IdlMethodDecl] = {}
    target_classes = set(class_to_stub.keys())
    for cls_name, stub_name in class_to_stub.items():
        for decl in idl_by_stub.get(stub_name, []):
            target_methods[(cls_name, decl.method_name)] = decl

    cls_alt = "|".join(re.escape(c) for c in sorted(target_classes, key=len, reverse=True))
    method_def_re = re.compile(
        rf"^[ \t]*(?:[\w:<>&*,]+[ \t]+)*({cls_alt})::([A-Za-z_]\w*)[ \t]*\(([^;{{}}]{{0,700}})\)[ \t]*(?:const[ \t]*)?(?:override[ \t]*)?(?:\r?\n[ \t]*)?\{{",
        re.MULTILINE,
    )

    nodes: list[IdlServerRpcNode] = []
    seen_nodes: set[tuple[str, str, int]] = set()
    cpps = cpp_files if cpp_files is not None else walk_repo_files(repo_root, exts={".cpp"}, include_tests=False)

    for cpp in cpps:
        text = cpp.read_text(encoding="utf-8", errors="replace")
        if not any(cls in text for cls in target_classes):
            continue
        rel_cpp = cpp.relative_to(repo_root).as_posix()

        for m in method_def_re.finditer(text):
            cls_name, meth_name = m.group(1), m.group(2)
            decl = target_methods.get((cls_name, meth_name))
            if decl is None:
                continue
            open_b = m.end() - 1
            close_b = _find_matching_brace(text, open_b)
            start_ln = _offset_to_line(text, m.start())
            end_ln = _offset_to_line(text, close_b)
            key = (rel_cpp, f"{cls_name}::{meth_name}", start_ln)
            if key in seen_nodes or end_ln - start_ln < 2:
                continue
            seen_nodes.add(key)

            body = text[open_b : close_b + 1]
            auth_checks: list[tuple[int, str]] = []
            for am in AUTH_CHECK_RE.finditer(body):
                auth_checks.append((_offset_to_line(text, open_b + am.start()), am.group(1)))
            for em in EXTRA_AUTH_RE.finditer(body):
                ln = _offset_to_line(text, open_b + em.start())
                if (ln, em.group(1)) not in auth_checks:
                    auth_checks.append((ln, em.group(1)))

            sinks: list[tuple[int, str]] = []
            for sm in SENSITIVE_SINK_RE.finditer(body):
                sinks.append((_offset_to_line(text, open_b + sm.start()), sm.group(1)))

            nodes.append(
                IdlServerRpcNode(
                    file_path=rel_cpp,
                    class_name=cls_name,
                    method_name=meth_name,
                    interface_name=decl.interface_name,
                    idl_file=decl.idl_file,
                    start_line=start_ln,
                    end_line=end_ln,
                    in_param_count=decl.in_param_count,
                    has_complex_in_param=decl.has_complex_in_param,
                    is_oneway=decl.is_oneway,
                    is_mutating=bool(MUTATING_RPC_RE.match(meth_name)),
                    auth_checks=auth_checks,
                    sensitive_sinks=sinks,
                )
            )

    # Compute intra-class Privilege Delta across sibling IDL RPC methods
    by_cls: dict[str, list[IdlServerRpcNode]] = {}
    for n in nodes:
        by_cls.setdefault(n.class_name, []).append(n)

    for cls_nodes in by_cls.values():
        if len(cls_nodes) < 4:
            continue
        authed_ratio = sum(1 for n in cls_nodes if n.auth_checks) / len(cls_nodes)
        for n in cls_nodes:
            if authed_ratio >= 0.25 and not n.auth_checks and (n.is_mutating or n.has_complex_in_param):
                n.privilege_delta = True

    # Score each IDL RPC node deterministically (balance against Parcel Stubs and concrete memory sinks)
    for n in nodes:
        body_lines = max(1, n.end_line - n.start_line)
        is_callback_reg = bool(re.search(r"(?:Callback|Listener|Observer)$", n.method_name, re.IGNORECASE))
        score = 20.0
        if untrusted_selinux:
            score += 15.0
        if n.privilege_delta:
            score += 20.0 if is_callback_reg else 30.0
        if not n.auth_checks and n.is_mutating and n.in_param_count > 0:
            score += 10.0 if is_callback_reg else 20.0
        if n.has_complex_in_param:
            score += 10.0
        if n.sensitive_sinks:
            score += 20.0
        if body_lines >= 15:
            score += 10.0
        elif body_lines <= 8 and not n.sensitive_sinks:
            score -= 15.0
        if n.auth_checks and not n.sensitive_sinks and not n.has_complex_in_param:
            score -= 10.0
        n.priority_score = round(max(10.0, score), 2)

    return nodes
