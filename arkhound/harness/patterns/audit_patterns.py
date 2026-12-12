"""Structured task builders for ArkHound audit, falsification, bisect, CWE, and remediation workers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arkhound.controller.state_db import FindingRecord, SurfaceNode

SKILLS_DIR = Path(__file__).resolve().parent.parent.parent / "infra" / "skills"


def _load_skill_text(archetype: str) -> str:
    card_name = "sa_ipc_audit.md" if archetype == "SA_IPC" else "dsoftbus_media_audit.md"
    path = SKILLS_DIR / card_name
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def build_module_prefix(repo: str, module_group: str, archetype: str, sibling_nodes: list[SurfaceNode]) -> str:
    """Build an immutable KV-cacheable prefix shared by all workers auditing the same SA/module cluster."""
    skill_card = _load_skill_text(archetype)
    node_overview = [
        {
            "symbol": n.symbol,
            "file": n.file_path,
            "lines": f"{n.start_line}-{n.end_line}",
            "ipc_code": n.ipc_code,
            "pre_auth_reads": n.pre_auth_reads,
            "privilege_delta": n.privilege_delta,
        }
        for n in sibling_nodes[:25]
    ]
    return (
        f"## Cached Module Context (Immutable Prefix)\n"
        f"- Repository: `{repo}`\n"
        f"- Module Cluster: `{module_group}`\n"
        f"- Archetype: `{archetype}`\n\n"
        f"### Distilled Reference Card\n{skill_card}\n\n"
        f"### Sibling Entry Points in Cluster\n```json\n"
        f"{json.dumps(node_overview, ensure_ascii=False, indent=2)}\n```"
    )


def build_triage_task(node: SurfaceNode, source_slice: str) -> str:
    """Tier-1 fast triage prompt: rapid reachability & risk screening with explicit uncertainty score."""
    return f"""## Task: Tier-1 Fast Security Triage
Target Entry Point:
- node_id: `{node.node_id}`
- file: `{node.file_path}` (lines {node.start_line}-{node.end_line})
- symbol: `{node.symbol}` (ipc_code={node.ipc_code})
- SELinux callers: `{json.dumps(node.selinux_callers)}`
- Static signals: pre_auth_reads={node.pre_auth_reads}, privilege_delta={node.privilege_delta}
- Static auth summary: `{json.dumps(node.auth_summary, ensure_ascii=False)}`

### Entry Function Source
```cpp
{source_slice}
```

### Instructions
1. Inspect whether untrusted external inputs reach a missing/asymmetric permission check,
   unsafe deserialization, integer overflow, memory corruption, or path/FD weakness.
2. Call `read_lines` or `search_code` sparingly (at most 2-3 hops) only if needed to check immediate callees.
3. If the handler is clearly safe or strictly internal/self-triggering, return `CLEAN` immediately.
4. If suspicious or cross-function invariants cannot be confirmed in 1-2 hops, set `needs_escalation: true`.

Return ONLY one ```json``` block:
```json
{{
  "entry_ref": "{node.file_path}:{node.start_line}",
  "verdict": "CLEAN | SUSPECT | CANDIDATE",
  "confidence": 0.0,
  "needs_escalation": false,
  "caller_context": "normal_hap | shell | remote_peer | system_only",
  "auth_observed": ["function_name@line"],
  "dataflow_steps": ["concise source -> sink step with file:line"],
  "uncertainties": ["explicit unresolved questions if any"],
  "findings": [
    {{
      "file_path": "relative/path.cpp",
      "trigger_line": 123,
      "title": "concise title",
      "root_cause": "root cause explanation",
      "root_predicate": "precise boolean condition describing the flaw for git bisect",
      "cwe_id": "CWE-862",
      "severity_est": "CRITICAL | HIGH | MEDIUM | LOW",
      "confidence": 0.75,
      "capability_edge": {{"requires": "normal_hap", "grants": "privilege_or_impact"}},
      "remediation": "concrete defensive code fix"
    }}
  ]
}}
```"""


def build_deep_audit_task(
    node: SurfaceNode,
    source_slice: str,
    prior_evidence: list[dict[str, Any]],
) -> str:
    """Tier-2 deep interprocedural source audit prompt."""
    return f"""## Task: Tier-2 Deep Interprocedural Source Audit
Target Entry Point: `{node.node_id}` (`{node.file_path}:{node.start_line}-{node.end_line}`)
Symbol: `{node.symbol}` | SELinux callers: `{json.dumps(node.selinux_callers)}`

### Entry Source
```cpp
{source_slice}
```

### Prior Structured Evidence (Raw Observations Only)
```json
{json.dumps(prior_evidence[-8:], ensure_ascii=False, indent=2)}
```

### Instructions
1. Trace the complete dataflow and control flow across callees, helper classes, and header definitions.
2. Verify exact permission checks (`VerifyCallingPermission`, `CheckSystemApp`, `GetCallingUid/TokenID`),
   bounds validation, integer arithmetic, lifetime/locking, and caller reachability.
3. For each real vulnerability found, pinpoint the **exact single trigger line** on the baseline source tree
   and write a precise `root_predicate` suitable for historical git bisecting, plus a minimal defensive fix.
4. Exclude self-triggering or dead-code issues with no external untrusted attack path.

Return ONLY one ```json``` block with the exact schema:
```json
{{
  "entry_ref": "{node.file_path}:{node.start_line}",
  "verdict": "CLEAN | CANDIDATE",
  "confidence": 0.0,
  "needs_escalation": false,
  "caller_context": "normal_hap | shell | remote_peer | system_only",
  "auth_observed": ["function_name@line"],
  "dataflow_steps": ["file:line -> file:line"],
  "uncertainties": [],
  "findings": [
    {{
      "file_path": "relative/path.cpp",
      "trigger_line": 123,
      "title": "concise vulnerability title",
      "root_cause": "root cause mechanics",
      "root_predicate": "exact boolean statement of the defective code condition",
      "cwe_id": "CWE-787",
      "severity_est": "CRITICAL | HIGH | MEDIUM | LOW",
      "confidence": 0.85,
      "capability_edge": {{"requires": "caller context", "grants": "security boundary impact"}},
      "remediation": "minimal defensive C++ fix"
    }}
  ]
}}
```"""


def build_falsifier_task(finding: FindingRecord, node: SurfaceNode | None) -> str:
    """Tier-3 cold-start adversarial falsification prompt (zero upstream dialogue bias)."""
    selinux_info = json.dumps(node.selinux_callers) if node else "[]"
    return f"""## Task: Cold-Start Independent Adversarial Falsification (Disprove First)
You have NO prior conversation context. Your primary job is to **disprove** the candidate finding
below and eliminate false positives, self-triggering issues, or Trap answers.

### Candidate Under Review
- finding_id: `{finding.finding_id}`
- repo: `{finding.repo}`
- target location: `{finding.file_path}:{finding.trigger_line}`
- title: `{finding.title}`
- claimed root cause: `{finding.root_cause}`
- claimed CWE: `{finding.cwe_id}`
- SELinux callers on entry SA: `{selinux_info}`

### Mandatory Verification Steps (use tools to inspect raw files directly)
1. Confirm `{finding.file_path}:{finding.trigger_line}` exists and matches the claimed code.
2. Search callers and upstream entry points to check whether an untrusted external caller can
   actually reach this line with attacker-controlled input (reject self-triggering / internal-only paths).
3. Check for hidden guards: caller-side permission checks, wrapper validation, safe integer bounds,
   sanitizers, locks, or early returns that invalidate the claim.
4. Decide strictly among three verdicts:
   - `KILLED_FP`: Found a concrete guard, unreachable path, or mistaken assumption.
   - `SURVIVED`: Attempted disproof failed; external reachability and root cause are verified in source.
   - `NEEDS_CONTEXT`: External component/header outside this repo is required to decide.

Return ONLY one ```json``` block:
```json
{{
  "verdict": "SURVIVED | KILLED_FP | NEEDS_CONTEXT",
  "confidence": 0.0,
  "verified_trigger_line": {finding.trigger_line},
  "verified_cwe_id": "{finding.cwe_id or 'CWE-0'}",
  "verified_severity": "{finding.severity_est}",
  "disproof_or_proof_evidence": ["file:line: exact factual observation"],
  "reason": "concise justification",
  "refined_root_predicate": "precise boolean condition of the flaw for git bisect",
  "remediation": "minimal defensive C++ patch recommendation"
}}
```"""


def build_sem_bisect_prompt(code_snapshot: str, commit_diff: str, predicate: str) -> str:
    """Binary semantic oracle prompt for O(log k) SemBisect-Blame."""
    return f"""## Task: Binary Semantic Git Bisect Oracle
Evaluate strictly whether the vulnerability predicate holds in this historical code snapshot.

### Vulnerability Root-Cause Predicate
{predicate}

### Historical Code Snapshot at This Commit
```cpp
{code_snapshot[:7000]}
```

### Commit Patch Context
```diff
{commit_diff[:5000]}
```

Answer ONLY with one ```json``` block:
```json
{{
  "has_flaw": true,
  "rationale": "1-2 sentences citing exact lines or missing checks in this snapshot"
}}
```"""


def build_cwe_prompt(finding: FindingRecord, code_slice: str) -> str:
    """Strict root-cause CWE classification prompt (Onsite Level 3)."""
    cwe_card_path = SKILLS_DIR / "cwe_root_cause_map.md"
    cwe_guide = cwe_card_path.read_text(encoding="utf-8", errors="replace") if cwe_card_path.is_file() else ""
    return f"""## Task: Root-Cause CWE Classification (Level 3)
Classify strictly by the **root cause** at `{finding.file_path}:{finding.trigger_line}`, not downstream symptoms.

{cwe_guide}

### Finding
- Title: {finding.title}
- Root Cause: {finding.root_cause}
- Code Slice:
```cpp
{code_slice}
```

Return ONLY one ```json``` block:
```json
{{
  "cwe_id": "CWE-862",
  "rationale": "concise root-cause justification"
}}
```"""


def build_patch_advisor_task(finding: FindingRecord, code_slice: str) -> str:
    """Defensive remediation & regression test advisor for PR-Delta governance."""
    return f"""## Task: Minimal Defensive Remediation & Regression Verification Design
Design a minimal, idiomatic OpenHarmony C++ security patch for the confirmed weakness below.

- Location: `{finding.file_path}:{finding.trigger_line}`
- CWE: `{finding.cwe_id}`
- Root Cause: `{finding.root_cause}`

### Vulnerable Code Context
```cpp
{code_slice}
```

Return ONLY one ```json``` block:
```json
{{
  "patch_summary": "what defensive check/fix is added",
  "unified_diff_suggestion": "--- a/{finding.file_path}\\n+++ b/{finding.file_path}\\n...",
  "regression_test_plan": "how an OpenHarmony XTS/GTest unit test verifies both the fix and normal behavior"
}}
```"""
