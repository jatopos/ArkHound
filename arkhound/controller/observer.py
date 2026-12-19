"""Cybernetic Observer: cleans raw worker observations into grounded, verifiable state.

Core design principle (from CyberRadix):
Never compress raw security observations into lossy prose facts that discard caller context
or code line grounding. Every candidate code reference is verified directly against the
read-only baseline source tree before entering the dual-ledger.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from arkhound.infra.fs_walk import ALL_CODE_EXTS, walk_repo_files

from .state_db import EvidenceRecord, FindingRecord, StateDB

JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def extract_strict_json_payload(text: str) -> dict[str, Any] | None:
    """Extract the last strictly valid JSON object from an LLM response (no truncation salvage)."""
    matches = JSON_BLOCK_RE.findall(text)
    candidates = list(reversed(matches))
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        candidates.insert(0, stripped)

    for raw in candidates:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _salvage_truncated_audit_json(text: str) -> dict[str, Any] | None:
    """Zero-token safety net: recover top-level verdict + complete findings[] objects from max_tokens-truncated JSON."""
    start = text.find("{")
    if start == -1:
        return None
    tail = text[start:]
    if '"verdict"' not in tail and '"findings"' not in tail:
        return None

    m_verdict = re.search(r'"verdict"\s*:\s*"([A-Za-z_]+)"', tail)
    if not m_verdict and '"findings"' not in tail:
        return None
    m_conf = re.search(r'"confidence"\s*:\s*([0-9]+(?:\.[0-9]+)?)', tail)
    m_ref = re.search(r'"entry_ref"\s*:\s*"([^"]*)"', tail)
    m_esc = re.search(r'"needs_escalation"\s*:\s*(true|false)', tail, re.IGNORECASE)
    m_ctx = re.search(r'"caller_context"\s*:\s*"([^"]*)"', tail)

    findings: list[dict[str, Any]] = []
    m_farr = re.search(r'"findings"\s*:\s*\[', tail)
    if m_farr:
        idx = m_farr.end()
        n = len(tail)
        while idx < n:
            while idx < n and tail[idx] in " \t\r\n,":
                idx += 1
            if idx >= n or tail[idx] == "]":
                break
            if tail[idx] != "{":
                break
            obj_start = idx
            depth = 0
            in_str = False
            esc = False
            obj_end = -1
            while idx < n:
                ch = tail[idx]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            obj_end = idx
                            idx += 1
                            break
                idx += 1
            if obj_end == -1:
                break
            try:
                obj = json.loads(tail[obj_start : obj_end + 1])
                if isinstance(obj, dict) and obj.get("file_path") and obj.get("trigger_line"):
                    findings.append(obj)
            except json.JSONDecodeError:
                pass

    return {
        "entry_ref": m_ref.group(1) if m_ref else "",
        "verdict": m_verdict.group(1) if m_verdict else ("CANDIDATE" if findings else "CLEAN"),
        "confidence": float(m_conf.group(1)) if m_conf else 0.5,
        "needs_escalation": bool(m_esc and m_esc.group(1).lower() == "true"),
        "caller_context": m_ctx.group(1) if m_ctx else "untrusted_external",
        "findings": findings,
        "_salvaged_truncated": True,
    }


def extract_json_payload(text: str) -> dict[str, Any] | None:
    """Extract the last structured JSON object, falling back to lossless truncated-findings salvage."""
    strict = extract_strict_json_payload(text)
    if strict is not None:
        return strict
    return _salvage_truncated_audit_json(text)


MEMORY_SINK_CWES: frozenset[str] = frozenset(
    {
        "CWE-119",
        "CWE-120",
        "CWE-121",
        "CWE-122",
        "CWE-125",
        "CWE-190",
        "CWE-191",
        "CWE-369",
        "CWE-415",
        "CWE-416",
        "CWE-476",
        "CWE-787",
        "CWE-843",
    }
)
CONTROL_HEADER_RE = re.compile(r"^(?:if|for|while)\s*\(.*\)\s*\{$")
CONCRETE_MEM_SINK_RE = re.compile(
    r"(?:\*[A-Za-z_(]|->|\[[^\]]+\]|\b(?:memcpy|memcpy_s|memmove|memmove_s|strcpy|strcpy_s|strncpy|memset|delete|free)\b|::Cast\s*\()"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_CPP_NON_VAR_KEYWORDS: frozenset[str] = frozenset(
    {
        "if", "else", "for", "while", "do", "switch", "case", "return", "break", "continue", "goto",
        "auto", "const", "static", "volatile", "inline", "extern", "mutable", "constexpr", "sizeof",
        "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
        "size_t", "ssize_t", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
        "int64_t", "uint64_t", "uintptr_t", "intptr_t", "string", "std", "true", "false", "nullptr",
        "NULL", "this", "new", "delete", "struct", "class", "enum", "typename", "template", "using",
        "namespace", "public", "private", "protected", "virtual", "override", "final", "try", "catch",
        "throw", "ios", "ios_base", "out", "in", "binary", "trunc", "app", "npos", "c_str", "get",
        "data", "size", "length", "empty", "begin", "end", "find", "rfind", "substr", "open", "close",
        "read", "write", "push_back", "emplace_back", "insert", "erase", "clear", "reset", "release",
        "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "make_unique", "make_shared",
        "unique_ptr", "shared_ptr", "vector", "map", "unordered_map", "set", "fstream", "ifstream",
        "ofstream", "stringstream", "LOGI", "LOGE", "LOGW", "LOGD", "HILOG_INFO", "HILOG_ERROR",
        "HILOG_WARN", "HILOG_DEBUG", "MEDIA_LOGI", "MEDIA_LOGE", "SENSOR_HILOGI", "SENSOR_HILOGE",
    }
)
_LOG_CALL_RE = re.compile(r"^\s*(?:[A-Z0-9_]*LOG[A-Z0-9_]*|HILOG_[A-Z]+|printf|fprintf|std::cout|std::cerr)\s*\(")
_FUNC_SIG_BOUNDARY_RE = re.compile(
    r"^(?:[A-Za-z_][\w:<>,\s\*&]+?\s+)?[A-Za-z_~]\w*(?:::[A-Za-z_~]\w*)+\s*\([^;]*\)\s*(?:const\s*)?(?:override\s*)?\{?\s*$"
)


def _extract_key_vars(line_text: str) -> list[str]:
    """Extract likely data-carrying C/C++ variable identifiers from a sink line (args/subscripts first)."""
    prioritized: list[str] = []
    # 1. Identifiers inside parentheses or brackets (e.g. `file.open(filenameWithPath, ...)`, `buf[idx]`)
    for inner in re.findall(r"[\(\[]([^\)\]]+)[\)\]]", line_text):
        for tok in _IDENT_RE.findall(inner):
            if tok in _CPP_NON_VAR_KEYWORDS or len(tok) < 2 or tok.isupper():
                continue
            if tok not in prioritized:
                prioritized.append(tok)
    # 2. Remaining identifiers on the line
    for tok in _IDENT_RE.findall(line_text):
        if tok in _CPP_NON_VAR_KEYWORDS or len(tok) < 2 or tok.isupper():
            continue
        if tok not in prioritized:
            prioritized.append(tok)
    return prioritized[:6]


def find_in_function_anchor_lines(
    repo_root: Path,
    rel_path: str,
    trigger_line: int,
    *,
    min_delta: int = 6,
    max_delta: int = 35,
    max_anchors: int = 2,
) -> list[int]:
    """Zero-token universal static backtrack inside the same function body.

    Finds the earliest in-function assignment/concatenation/arithmetic origin (or earlier
    dangerous consumer) of the key variable(s) used on `trigger_line`, bounded within
    `min_delta .. max_delta` lines above `trigger_line` and never crossing a function boundary.
    """
    normalized = rel_path.replace("\\", "/").lstrip("/")
    if not normalized or ".." in Path(normalized).parts or trigger_line < 2:
        return []
    full_path = repo_root / normalized
    if not full_path.is_file():
        return []
    try:
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if trigger_line > len(lines):
        return []

    trig_text = lines[trigger_line - 1].strip()
    key_vars = _extract_key_vars(trig_text)
    if not key_vars:
        return []

    # Locate the top boundary of the enclosing function (never walk past a top-level `}` or function header)
    lo_bound = max(1, trigger_line - max_delta)
    func_top = lo_bound
    for ln in range(trigger_line - 1, lo_bound - 1, -1):
        raw = lines[ln - 1]
        stripped = raw.strip()
        if raw.startswith("}") and stripped in {"}", "};"}:
            func_top = ln + 1
            break
        if ln < trigger_line - 1 and not raw.startswith((" ", "\t")) and _FUNC_SIG_BOUNDARY_RE.match(stripped):
            func_top = ln + 1
            break

    # Score candidate upstream lines using the same key variable(s):
    # - Tier A (score 3): reassignment / concatenation / arithmetic mutation (`var = ...`, `var += ...`)
    # - Tier B (score 2): variable initialized from call/expression (`Type var = expr;` or `Type var(expr);`)
    # - Tier C (score 1): earlier function call consuming `var` (e.g. `MkDirRecurse(var, ...)`)
    scored: list[tuple[int, int, int]] = []  # (tier_score, var_rank_neg, line_no)
    for ln in range(func_top, trigger_line - min_delta + 1):
        stripped = lines[ln - 1].strip()
        if _is_non_executable_line(stripped) or _LOG_CALL_RE.match(stripped):
            continue
        if stripped.startswith(("return ", "return;", "break;", "continue;")):
            continue
        for v_idx, var in enumerate(key_vars):
            if not re.search(rf"\b{re.escape(var)}\b", stripped):
                continue
            # Tier A: direct assignment or compound mutation to `var` (e.g. `filenameWithPath = dir + filenameWithPath;`)
            if re.search(rf"^\s*(?:[A-Za-z_][\w:<>\s\*&]*\s+)?{re.escape(var)}\s*(?:\+=|-=|\*=|/=|=)(?!=)", stripped):
                # Prefer explicit operator/concatenation/call RHS over bare default init
                has_expr = bool(re.search(r"(?:->|[+\-*/()\[\]])", stripped.split("=", 1)[1]))
                tier_score = 3 if has_expr else 2
                scored.append((tier_score, -v_idx, ln))
                break
            # Tier B: constructor init `std::string var(src)`
            if re.search(rf"\b{re.escape(var)}\s*\([^)]+\)\s*;", stripped):
                scored.append((2, -v_idx, ln))
                break
            # Tier C: earlier non-trivial call consuming `var` as argument
            if re.search(rf"\b[A-Za-z_]\w*\s*\([^)]*\b{re.escape(var)}\b", stripped) and not stripped.startswith(("if", "while", "for", "switch")):
                scored.append((1, -v_idx, ln))
                break

    if not scored:
        return []

    # Sort by highest tier_score, then highest-priority variable, then EARLIEST line (closest to root origin)
    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    anchors: list[int] = []
    for _score, _vrank, ln in scored:
        if any(abs(ln - prev) <= 5 for prev in anchors):
            continue
        anchors.append(ln)
        if len(anchors) >= max_anchors:
            break
    return anchors


def _is_non_executable_line(line: str) -> bool:
    """Return True if a C/C++ line is blank, a pure comment, standalone brace, or include/pragma directive."""
    s = line.strip()
    if not s:
        return True
    if s in {"*", "*/"} or s.startswith(("//", "/*", "* ", "*\t", "*/", "#include", "#pragma", "#ifndef", "#endif")):
        return True
    if s in {"{", "}", "};", ");", "else", "else {", "} else {", "try {", "do {"}:
        return True
    return False


class Observer:
    """Validates and ingests structured worker outputs into StateDB."""

    def __init__(self, db: StateDB, repo_root: Path, *, required_subdir: str | None = None) -> None:
        self.db = db
        self.repo_root = repo_root
        self.required_subdir = required_subdir.replace("\\", "/").strip("/") if required_subdir else None

    def verify_code_ref(self, rel_path: str, line_no: int) -> tuple[bool, str]:
        """Verify that `rel_path:line_no` exists on the clean baseline source tree."""
        normalized = rel_path.replace("\\", "/").lstrip("/")
        if ".." in Path(normalized).parts:
            return False, "Path traversal rejected"
        full_path = self.repo_root / normalized
        if not full_path.is_file():
            return False, f"File not found on baseline: {normalized}"
        if line_no < 1:
            return False, f"Invalid line number: {line_no}"
        try:
            lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return False, f"Read error: {exc}"
        if line_no > len(lines):
            return False, f"Line {line_no} exceeds file length ({len(lines)})"
        return True, lines[line_no - 1].strip()

    def verify_trigger_line(self, rel_path: str, line_no: int, *, cwe_id: str | None = None) -> tuple[bool, int, str]:
        """Deterministic L1 validator: enforces subdir scope, snaps non-executable lines, and snaps `if (...) {` wrappers to inner memory sinks."""
        normalized = rel_path.replace("\\", "/").lstrip("/")
        if self.required_subdir:
            prefix = f"{self.required_subdir}/"
            if normalized != self.required_subdir and not normalized.startswith(prefix):
                return False, line_no, f"Out-of-scope file `{normalized}` (outside required subdir `{self.required_subdir}`)"

        if ".." in Path(normalized).parts:
            return False, line_no, "Path traversal rejected"
        full_path = self.repo_root / normalized
        if not full_path.is_file():
            return False, line_no, f"File not found on baseline: {normalized}"
        if line_no < 1:
            return False, line_no, f"Invalid line number: {line_no}"
        try:
            lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return False, line_no, f"Read error: {exc}"
        if line_no > len(lines):
            return False, line_no, f"Line {line_no} exceeds file length ({len(lines)})"
        line_text = lines[line_no - 1].strip()

        if not _is_non_executable_line(line_text):
            # For memory/deref/OOB bugs, if the model picked a wrapping `if (...) {` header whose immediate next line
            # is the actual faulting dereference/write/index statement (e.g. `if (q != nullptr) { \n *q++ = c; }`), snap +1!
            cwe_norm = str(cwe_id or "").strip().upper()
            if (
                cwe_norm in MEMORY_SINK_CWES
                and CONTROL_HEADER_RE.match(line_text)
                and line_no < len(lines)
                and not _is_non_executable_line(lines[line_no])
                and CONCRETE_MEM_SINK_RE.search(lines[line_no])
                and not CONTROL_HEADER_RE.match(lines[line_no].strip())
            ):
                return True, line_no + 1, lines[line_no].strip()
            return True, line_no, line_text

        # Deterministic snap (±2 lines) when LLM reports an adjacent comment/brace right next to the real trigger
        for delta in (1, -1, 2, -2):
            cand = line_no + delta
            if 1 <= cand <= len(lines) and not _is_non_executable_line(lines[cand - 1]):
                return True, cand, lines[cand - 1].strip()

        return False, line_no, f"Non-executable L1 trigger line ({line_text!r}) with no executable statement within ±2 lines"

    def verify_evidence_refs(self, evidence_items: list[Any], *, default_file: str = "") -> tuple[int, list[str]]:
        """Programmatically verify `file:line` citations in Falsifier proof/disproof evidence against disk."""
        ref_re = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:c|cc|cpp|cxx|h|hpp|hh|rs|ts|ets|js)):(\d+)")
        verified = 0
        broken: list[str] = []
        seen: set[tuple[str, int]] = set()
        basename_map: dict[str, list[str]] | None = None
        for item in evidence_items or []:
            text = str(item)
            for m in ref_re.finditer(text):
                fp = m.group(1).replace("\\", "/").lstrip("/")
                ln = int(m.group(2))
                if (fp, ln) in seen:
                    continue
                seen.add((fp, ln))
                ok, _ = self.verify_code_ref(fp, ln)
                if not ok and "/" not in fp:
                    if default_file and Path(default_file).name == fp:
                        ok, _ = self.verify_code_ref(default_file, ln)
                    if not ok:
                        if basename_map is None:
                            basename_map = {}
                            for p in walk_repo_files(self.repo_root, exts=ALL_CODE_EXTS, include_tests=False):
                                rel = p.relative_to(self.repo_root).as_posix()
                                basename_map.setdefault(p.name, []).append(rel)
                        for cand_rel in basename_map.get(fp, [])[:4]:
                            ok_c, _ = self.verify_code_ref(cand_rel, ln)
                            if ok_c:
                                ok = True
                                break
                if ok:
                    verified += 1
                else:
                    broken.append(f"{fp}:{ln}")
        return verified, broken

    def ingest_audit_result(
        self,
        *,
        node_id: str,
        repo: str,
        worker_session: str,
        raw_output: str,
    ) -> dict[str, Any]:
        """Parse worker JSON output, ground references on disk, and persist evidence + findings."""
        payload = extract_json_payload(raw_output)
        if not payload:
            self.db.append_evidence(
                EvidenceRecord(
                    node_id=node_id,
                    worker_session=worker_session,
                    evidence_type="PARSE_ERROR",
                    caller_context="unknown",
                    raw_ref=f"session:{worker_session}",
                    structured_fact={"error": "No valid JSON block found", "snippet": raw_output[:400]},
                )
            )
            return {"status": "PARSE_ERROR", "findings": [], "escalate": False}

        caller_ctx = str(payload.get("caller_context", "untrusted_external"))
        self.db.append_evidence(
            EvidenceRecord(
                node_id=node_id,
                worker_session=worker_session,
                evidence_type="AUDIT_OBSERVATION",
                caller_context=caller_ctx,
                raw_ref=str(payload.get("entry_ref", node_id)),
                structured_fact={
                    "verdict": payload.get("verdict"),
                    "confidence": payload.get("confidence"),
                    "auth_observed": payload.get("auth_observed", []),
                    "dataflow_steps": payload.get("dataflow_steps", []),
                    "uncertainties": payload.get("uncertainties", []),
                },
            )
        )

        created_findings: list[FindingRecord] = []
        raw_findings = payload.get("findings") or []
        for item in raw_findings:
            file_path = str(item.get("file_path", "")).replace("\\", "/").lstrip("/")
            try:
                trigger_line = int(item.get("trigger_line", 0))
            except (TypeError, ValueError):
                trigger_line = 0

            valid, calibrated_line, line_text = self.verify_trigger_line(
                file_path, trigger_line, cwe_id=item.get("cwe_id")
            )
            if not valid:
                self.db.append_evidence(
                    EvidenceRecord(
                        node_id=node_id,
                        worker_session=worker_session,
                        evidence_type="GROUNDING_REJECTED",
                        caller_context=caller_ctx,
                        raw_ref=f"{file_path}:{trigger_line}",
                        structured_fact={"reason": line_text, "candidate_title": item.get("title", "")},
                    )
                )
                continue
            trigger_line = calibrated_line

            self.db.append_evidence(
                EvidenceRecord(
                    node_id=node_id,
                    worker_session=worker_session,
                    evidence_type="CODE_SLICE",
                    caller_context=caller_ctx,
                    raw_ref=f"{file_path}:{trigger_line}",
                    structured_fact={"source_line": line_text},
                )
            )

            cap_edge = dict(item.get("capability_edge") or {}) if isinstance(item.get("capability_edge"), dict) else {}
            alt_l1_lines: list[int] = []
            # 1. Optional LLM-reported in-function patch_line (validated on disk; strictly secondary to trigger_line)
            raw_patch_line = item.get("patch_line")
            if raw_patch_line is not None:
                try:
                    pl_int = int(raw_patch_line)
                except (TypeError, ValueError):
                    pl_int = 0
                if pl_int > 0 and 6 <= abs(pl_int - trigger_line) <= 35:
                    ok_pl, cal_pl, _ = self.verify_trigger_line(file_path, pl_int, cwe_id=item.get("cwe_id"))
                    if ok_pl and 6 <= abs(cal_pl - trigger_line) <= 35 and cal_pl not in alt_l1_lines:
                        alt_l1_lines.append(cal_pl)
            # 2. Zero-token universal static backtrack inside the same function body
            for static_ln in find_in_function_anchor_lines(self.repo_root, file_path, trigger_line):
                if static_ln not in alt_l1_lines and all(abs(static_ln - prev) > 5 for prev in alt_l1_lines):
                    alt_l1_lines.append(static_ln)
            if alt_l1_lines:
                cap_edge["_alt_l1_lines"] = alt_l1_lines[:2]

            finding = FindingRecord(
                node_id=node_id,
                repo=repo,
                file_path=file_path,
                trigger_line=trigger_line,
                title=str(item.get("title", "Untitled security weakness")),
                root_cause=str(item.get("root_cause", "")),
                root_predicate=str(item.get("root_predicate", item.get("root_cause", ""))),
                cwe_id=item.get("cwe_id"),
                capability_edge=cap_edge,
                remediation=str(item.get("remediation", "")),
                severity_est=str(item.get("severity_est", "MEDIUM")).upper(),
                confidence=float(item.get("confidence", payload.get("confidence", 0.5))),
            )
            self.db.upsert_finding(finding)
            created_findings.append(finding)

        return {
            "status": str(payload.get("verdict", "CLEAN")).upper(),
            "confidence": float(payload.get("confidence", 0.5)),
            "escalate": bool(payload.get("needs_escalation", False)),
            "uncertainties": payload.get("uncertainties", []),
            "findings": created_findings,
        }
