"""Audit report exporter & deterministic PII/Identity compliance sanitizer.

Enforces OpenHarmony CTF submission anonymity rules:
- Strips local host absolute paths, usernames, emails, phone numbers, and API secrets.
- Blocks export if any configured team/member/school/lab identifier remains anywhere in
  exported `report.md`, `ai_audit.log`, or archive filenames.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.state_db import StateDB

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:Users|home)\\[^\\\s\"'`]+(?:\\[^\s\"'`<>|]*)?", re.IGNORECASE)
UNIX_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s\"'`]+(?:/[^\s\"'`<>|]*)?")
SECRET_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{25,}|Bearer\s+[A-Za-z0-9._-]{16,})\b"
)


class ComplianceViolationError(RuntimeError):
    """Raised when forbidden identity/team/PII tokens remain after sanitization."""


class PIISanitizer:
    """Deterministic redaction + strict verification linter."""

    def __init__(
        self,
        *,
        forbidden_terms: list[str] | None = None,
        strip_absolute_paths: bool = True,
        strip_emails_and_phones: bool = True,
    ) -> None:
        self.forbidden_terms = [t.strip() for t in (forbidden_terms or []) if t and t.strip()]
        self.strip_absolute_paths = strip_absolute_paths
        self.strip_emails_and_phones = strip_emails_and_phones

    def sanitize_text(self, text: str) -> str:
        out = SECRET_KEY_RE.sub("<REDACTED_SECRET>", text)
        if self.strip_absolute_paths:
            out = WIN_PATH_RE.sub("<WORKSPACE_PATH>", out)
            out = UNIX_HOME_RE.sub("<WORKSPACE_PATH>", out)
        if self.strip_emails_and_phones:
            out = EMAIL_RE.sub("<REDACTED_EMAIL>", out)
            out = CN_PHONE_RE.sub("<REDACTED_PHONE>", out)
        for term in self.forbidden_terms:
            out = re.sub(re.escape(term), "<REDACTED_ID>", out, flags=re.IGNORECASE)
        return out

    def audit_violations(self, text: str, *, label: str = "content") -> list[str]:
        violations: list[str] = []
        if SECRET_KEY_RE.search(text):
            violations.append(f"{label}: detected secret/API key pattern")
        if self.strip_emails_and_phones and EMAIL_RE.search(text):
            violations.append(f"{label}: detected email address")
        if self.strip_emails_and_phones and CN_PHONE_RE.search(text):
            violations.append(f"{label}: detected phone number")
        if self.strip_absolute_paths and (WIN_PATH_RE.search(text) or UNIX_HOME_RE.search(text)):
            violations.append(f"{label}: detected host absolute user path")
        for term in self.forbidden_terms:
            if re.search(re.escape(term), text, flags=re.IGNORECASE):
                violations.append(f"{label}: detected forbidden term '{term}'")
        return violations

    def assert_clean(self, text: str, *, label: str = "content") -> None:
        violations = self.audit_violations(text, label=label)
        if violations:
            raise ComplianceViolationError("PII compliance check failed:\n- " + "\n- ".join(violations))


class ReportPackager:
    """Exports anonymized Markdown audit reports and structured `ai_audit.log` bundles."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self.sanitizer = PIISanitizer(
            forbidden_terms=cfg.sanitizer.forbidden_terms,
            strip_absolute_paths=cfg.sanitizer.strip_absolute_paths,
            strip_emails_and_phones=cfg.sanitizer.strip_emails_and_phones,
        )

    def render_report_md(self, finding: dict[str, Any], evidence: list[dict[str, Any]]) -> str:
        evidence_lines = "\n".join(
            f"- `{ev['evidence_type']}` ({ev['caller_context']}) @ `{ev['raw_ref']}`: "
            f"`{json.dumps(ev['structured_fact'], ensure_ascii=False)[:300]}`"
            for ev in evidence[:20]
        )
        verdict_map = {
            "SURVIVED": "存活待交付 (SURVIVED)",
            "KILLED_FP": "已拦截误报 (KILLED_FP)",
            "NEEDS_CONTEXT": "上下文不足 (NEEDS_CONTEXT)",
            "PENDING": "待反证核验 (PENDING)",
        }
        verdict_text = verdict_map.get(str(finding.get("falsify_verdict") or ""), str(finding.get("falsify_verdict") or ""))
        cap = finding.get("capability_edge") or {}
        if isinstance(cap, dict) and (cap.get("requires") or cap.get("grants")):
            cap_section = "\n".join(
                [
                    f"- **触发条件**：{cap.get('requires') or '未说明'}",
                    f"- **危害后果**：{cap.get('grants') or '未说明'}",
                ]
            )
        else:
            cap_section = f"```json\n{json.dumps(cap, ensure_ascii=False, indent=2)}\n```"

        raw_md = f"""# 安全审计报告：{finding['title']}

## 1. 基础信息
- **目标代码仓**：`{finding['repo']}`
- **基线版本**：`{self.cfg.release_tag}`
- **漏洞触发位置 (L1)**：`{finding['file_path']}:{finding['trigger_line']}`
- **引入 Commit (L2)**：`{finding.get('intro_commit') or '尚未溯源'}`
- **根因漏洞类型 (L3)**：`{finding.get('cwe_id') or '未分类'}`
- **预估危害等级**：`{finding['severity_est']}`
- **上游查重状态**：`{finding['upstream_status']}`
- **冷启动独立反证结论**：`{verdict_text}`（置信度 `{float(finding['confidence']):.2f}`）

## 2. 漏洞根因与信任边界分析
{finding['root_cause']}

### 冷启动独立反证说明
{finding.get('falsify_reason') or '已基于基线源码完成独立反证核验。'}

## 3. 源码定位与审计证据
{evidence_lines or '- 完整工具调用轨迹见随附 `ai_audit.log`。'}

## 4. 触发前提与安全影响
{cap_section}

## 5. 防御性修复建议
{finding.get('remediation') or '在敏感操作执行前补齐调用方权限校验与严格边界检查。'}
"""
        sanitized = self.sanitizer.sanitize_text(raw_md)
        self.sanitizer.assert_clean(sanitized, label="report.md")
        return sanitized

    def collect_sanitized_audit_log(self, node_id: str) -> str:
        """Assemble and sanitize raw JSONL worker sessions associated with `node_id`."""
        evidence = self.db.get_evidence_for_node(node_id)
        session_ids = sorted({str(ev["worker_session"]) for ev in evidence if ev.get("worker_session")})
        chunks: list[str] = []
        for sid in session_ids:
            log_file = self.cfg.logs_dir / f"{sid}.jsonl"
            if log_file.is_file():
                chunks.append(log_file.read_text(encoding="utf-8", errors="replace"))
        combined = "\n".join(chunks)
        if not combined.strip():
            combined = json.dumps({"node_id": node_id, "evidence": evidence}, ensure_ascii=False, indent=2)
        sanitized = self.sanitizer.sanitize_text(combined)
        self.sanitizer.assert_clean(sanitized, label="ai_audit.log")
        return sanitized

    def export_finding_bundle(
        self,
        finding_id: str,
        output_dir: Path,
        *,
        index: int = 1,
        finding_override: dict[str, Any] | None = None,
    ) -> Path:
        """Export anonymized `OH_audit_<index>.zip` containing `report.md` and `ai_audit.log`."""
        matches = [f for f in self.db.list_findings() if f["finding_id"] == finding_id]
        if not matches:
            raise ValueError(f"Finding not found: {finding_id}")
        finding = dict(matches[0])
        if finding_override:
            finding.update(finding_override)
        evidence = self.db.get_evidence_for_node(finding["node_id"])

        report_md = self.render_report_md(finding, evidence)
        audit_log = self.collect_sanitized_audit_log(finding["node_id"])

        output_dir.mkdir(parents=True, exist_ok=True)
        zip_name = f"OH_audit_{index:02d}.zip"
        self.sanitizer.assert_clean(zip_name, label="zip_filename")
        zip_path = output_dir / zip_name

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("report.md", report_md)
            zf.writestr("ai_audit.log", audit_log)
        return zip_path
