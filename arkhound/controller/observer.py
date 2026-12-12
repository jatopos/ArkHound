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

from .state_db import EvidenceRecord, FindingRecord, StateDB

JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def extract_json_payload(text: str) -> dict[str, Any] | None:
    """Extract the last structured JSON object from an LLM response."""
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

    # Fallback: locate outermost braces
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


def _is_non_executable_line(line: str) -> bool:
    """Return True if a C/C++ line is blank, a pure comment, standalone brace, or include/pragma directive."""
    s = line.strip()
    if not s:
        return True
    if s.startswith(("//", "/*", "*", "*/", "#include", "#pragma", "#ifndef", "#endif")):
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

    def verify_trigger_line(self, rel_path: str, line_no: int) -> tuple[bool, int, str]:
        """Deterministic L1 validator: enforces subdir scope and rejects/snaps non-executable comment/blank lines."""
        normalized = rel_path.replace("\\", "/").lstrip("/")
        if self.required_subdir:
            prefix = f"{self.required_subdir}/"
            if normalized != self.required_subdir and not normalized.startswith(prefix):
                return False, line_no, f"Out-of-scope file `{normalized}` (outside required subdir `{self.required_subdir}`)"

        ok, line_text = self.verify_code_ref(normalized, line_no)
        if not ok:
            return False, line_no, line_text

        if not _is_non_executable_line(line_text):
            return True, line_no, line_text

        # Deterministic snap (±2 lines) when LLM reports an adjacent comment/brace right next to the real trigger
        full_path = self.repo_root / normalized
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for delta in (1, -1, 2, -2):
            cand = line_no + delta
            if 1 <= cand <= len(lines) and not _is_non_executable_line(lines[cand - 1]):
                return True, cand, lines[cand - 1].strip()

        return False, line_no, f"Non-executable L1 trigger line ({line_text!r}) with no executable statement within ±2 lines"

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

            valid, calibrated_line, line_text = self.verify_trigger_line(file_path, trigger_line)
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

            finding = FindingRecord(
                node_id=node_id,
                repo=repo,
                file_path=file_path,
                trigger_line=trigger_line,
                title=str(item.get("title", "Untitled security weakness")),
                root_cause=str(item.get("root_cause", "")),
                root_predicate=str(item.get("root_predicate", item.get("root_cause", ""))),
                cwe_id=item.get("cwe_id"),
                capability_edge=item.get("capability_edge") or {},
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
