"""Structured task builders for ArkHound audit, falsification, bisect, CWE, and remediation workers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arkhound.controller.state_db import FindingRecord, SurfaceNode

SKILLS_DIR = Path(__file__).resolve().parent.parent.parent / "infra" / "skills"


def _load_skill_text(archetype: str) -> str:
    if archetype == "SA_IPC":
        card_name = "sa_ipc_audit.md"
    elif archetype == "ENGINE_SUBDIR":
        card_name = "ark_vm_audit.md"
    elif archetype == "NATIVE_SINK":
        card_name = "native_memory_audit.md"
    else:
        card_name = "dsoftbus_media_audit.md"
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


def build_batch_triage_task(items: list[tuple[SurfaceNode, str]]) -> str:
    """Zero-tool single-turn batch screening prompt for 2-6 small sibling nodes at once."""
    blocks: list[str] = []
    for idx, (node, snippet) in enumerate(items, start=1):
        blocks.append(
            f"### Node #{idx}\n"
            f"- node_id: `{node.node_id}`\n"
            f"- archetype: `{node.archetype}` | file: `{node.file_path}` (lines {node.start_line}-{node.end_line})\n"
            f"- symbol: `{node.symbol}` | pre_auth_reads={node.pre_auth_reads} | privilege_delta={node.privilege_delta}\n"
            f"- static_summary: `{json.dumps(node.auth_summary, ensure_ascii=False)[:500]}`\n"
            f"```cpp\n{snippet}\n```"
        )
    joined = "\n\n".join(blocks)
    return f"""## Task: Fast Zero-Tool Batch Security Triage ({len(items)} Sibling Nodes)
Screen ALL {len(items)} nodes below in ONE pass without calling tools.
For each node decide strictly:
- `CLEAN`: clearly guarded / safe / benign wrapper / test-only / obvious false alarm.
- `SUSPECT`: plausible security flaw (asymmetric locking race CWE-362, unchecked allocation deref CWE-476,
  smart-ptr double free CWE-415, dangling/async-this UAF CWE-416, OOB/buffer overflow CWE-787/125,
  integer overflow/div-by-zero CWE-190/369, missing SA auth / UID spoofing CWE-862/863) needing deeper verification.

{joined}

Return ONLY one ```json``` block listing EVERY `node_id`:
```json
{{
  "results": [
    {{
      "node_id": "exact_node_id",
      "verdict": "CLEAN | SUSPECT",
      "confidence": 0.0,
      "reason": "1-sentence grounded observation",
      "likely_line": 0,
      "likely_cwe": "CWE-476"
    }}
  ]
}}
```"""


def build_triage_task(node: SurfaceNode, source_slice: str) -> str:
    """Tier-1 fast triage prompt: rapid reachability & risk screening with explicit uncertainty score."""
    if node.archetype == "ENGINE_SUBDIR":
        focus_instr = (
            "1. Audit EVERY function in this VM / JS-engine / parser code window for real crash, memory-corruption, or security bugs:\n"
            "   - Out-of-bounds read/write / buffer overflow (CWE-125/787/119/121/122): cursor past `end_`/`range_`, unchecked `Span`/array/string index, `memcpy`/`memcpy_s` size mismatch.\n"
            "   - Null/Exception dereference & Type confusion (CWE-476/843): missing `RETURN_EXCEPTION_IF_ABRUPT_COMPLETION`, `nullptr`/`IsHole`/`IsUndefined`/`IsHeapObject` guard before `::Cast` or pointer deref.\n"
            "   - Use-After-Free / Detached ArrayBuffer / Raw pointer across GC (CWE-416): raw `EcmaString*`/`TaggedObject*`/`uint8_t*` or cached `length`/`data` reused after GC alloc or JS re-entrancy (`ToNumber`/`GetProperty`/`Call`/`toJSON`/`replacer`/`valueOf`).\n"
            "   - Integer overflow / underflow / signedness wrap / div-by-zero / shift UB (CWE-190/191/369/681).\n"
            "   - Unbounded recursion / infinite loop / reachable fatal `ASSERT`/`UNREACHABLE()`/`LOG_ECMA(FATAL)` crash (CWE-674/835/617).\n"
            "2. Prioritize real crashing/memory-safety/security defects over harmless spec-formatting nitpicks.\n"
            "3. Report ALL distinct bugs found in this window (up to 5). Keep `file_path` inside this target file/subdir."
        )
    elif node.archetype == "NATIVE_SINK":
        focus_instr = (
            "1. Inspect this C/C++ native SDK / service function for concrete code-level defects:\n"
            "   asymmetric locking / concurrent data race on shared non-atomic members (CWE-362 / CWE-667),\n"
            "   unchecked `new (std::nothrow)` or `malloc`/`calloc`/`realloc` null pointer dereference (CWE-476),\n"
            "   manual `delete` on `sptr`/`shared_ptr`/`unique_ptr` (CWE-415), dangling temporary `.c_str()` or UAF (CWE-416),\n"
            "   unchecked `map[k]->` dereference, buffer/OOB read or write (CWE-787/CWE-125), integer overflow (CWE-190),\n"
            "   or resource/FD leaks (CWE-775/CWE-401).\n"
            "2. For `asymmetric_lock_mutation` signals, check the member declaration in the header (is it `std::atomic`?)\n"
            "   and check sibling methods + callers (do callers hold the mutex externally, or is this a real lock omission?).\n"
            "3. Call `read_lines`, `find_callers`, or `search_code` sparingly (at most 2-3 hops) to verify invariants.\n"
            "4. If all flagged sinks are properly guarded (mutex held by all callers, `std::atomic`, null/bounds check), return `CLEAN`."
        )
    else:
        focus_instr = (
            "1. Inspect whether untrusted external inputs reach a missing/asymmetric permission check,\n"
            "   unsafe deserialization, integer overflow, memory corruption, or path/FD weakness.\n"
            "2. Call `read_lines` or `search_code` sparingly (at most 2-3 hops) only if needed to check immediate callees.\n"
            "3. If the handler is clearly safe or strictly internal/self-triggering, return `CLEAN` immediately.\n"
            "4. If suspicious or cross-function invariants cannot be confirmed in 1-2 hops, set `needs_escalation: true`."
        )
    return f"""## Task: Tier-1 Fast Security Triage
Target Entry Point:
- node_id: `{node.node_id}`
- archetype: `{node.archetype}`
- file: `{node.file_path}` (lines {node.start_line}-{node.end_line})
- symbol: `{node.symbol}` (ipc_code={node.ipc_code})
- SELinux callers: `{json.dumps(node.selinux_callers)}`
- Static signals: pre_auth_reads={node.pre_auth_reads}, privilege_delta={node.privilege_delta}
- Static auth/risk summary: `{json.dumps(node.auth_summary, ensure_ascii=False)}`

### Entry Function Source
```cpp
{source_slice}
```

### Instructions
{focus_instr}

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
    if node.archetype == "ENGINE_SUBDIR":
        deep_instr = (
            "1. Systematically inspect EVERY function in this VM / JS-engine / parser code window end-to-end (do NOT stop after finding just 1 bug — real engine files frequently contain 2-5 distinct vulnerabilities!).\n"
            "2. Hunt specifically for real **crash, memory-corruption, and security defects** reachable from JS/ArkTS/JSON/TypedArray/Number/String/Error inputs:\n"
            "   - **OOB Read/Write & Buffer Overflow (`CWE-125`/`CWE-787`/`CWE-119`/`CWE-121`/`CWE-122`)**: parser cursor advancing past `end_`/`range_`, off-by-one loop/index on `Span`/buffer/string/`CVector`, wrong size in `memcpy`/`memcpy_s`/`memmove_s`, UTF-8/UTF-16 surrogate/backslash overrun, stack buffer overflow.\n"
            "   - **Null / Exception Dereference & Proven Type Confusion (`CWE-476`/`CWE-843`)**: calling JS helpers (`ToObject`, `ToNumber`, `ToString`, `ToBigInt`, `ToIndex`, `ToPropertyKey`, `GetProperty`, `Call`, `New*`) without `RETURN_EXCEPTION_IF_ABRUPT_COMPLETION` / null / `IsHole()` / `IsWeak()` / `IsHeapObject()` checks before dereferencing or casting. **STRICT ANTI-NOISE RULE**: Do NOT report bare internal-helper `ASSERT`-only `Foo::Cast(...)` or debug-only `#if ...TRACE` code unless `find_callers`/`read_lines` proves an attacker-controlled JS/ArkTS path reaches it with a mismatched type, `Hole`, cleared weak ref, or `EXCEPTION_VALUE`!\n"
            "   - **Use-After-Free / Detached ArrayBuffer / GC Raw-Pointer Hazard (`CWE-416`)**: holding raw `EcmaString*`/`TaggedObject*`/`uint8_t*`/`uint16_t*` or cached `length`/`byteLength` across GC allocations (`factory->New*`, `Flatten`, `ToString`) or JS re-entrancy (`toJSON`, `replacer`, getters, `Proxy`, `valueOf`, `SpeciesConstructor`, `comparefn`).\n"
            "   - **Integer Overflow / Signedness / Div-by-Zero / Shift UB (`CWE-190`/`CWE-191`/`CWE-369`/`CWE-681`)**: negative length cast to `size_t`/`uint32_t`, `INT_MIN` negation/div, `offset + length` wraparound, shift >= bitwidth, division/modulo by 0.\n"
            "   - **Stack Overflow / Infinite Loop / Reachable Fatal Crash (`CWE-674`/`CWE-835`/`CWE-617`)**: unbounded recursion without depth check, non-advancing parser loop, reachable `LOG_ECMA(FATAL)` / `UNREACHABLE()` / `CHECK` / `ASSERT` crash.\n"
            "3. Use `read_lines`, `search_code`, and `find_callers` to verify caller guards and helper contracts in sibling headers/files BEFORE reporting.\n"
            "4. **Scope & Quality**: Report ONLY genuine crash/memory-safety/security defects (skip harmless spec-formatting nitpicks that cannot crash or corrupt memory). Set `file_path` to the exact file inside this window (`" + node.file_path + "`) and pinpoint the **exact single trigger line** on the baseline source tree. Report up to 5 distinct confirmed defects per window."
        )
    elif node.archetype == "NATIVE_SINK":
        deep_instr = (
            "1. Trace pointer allocations, null checks, object ownership (`sptr`/raw `new`/`delete`), buffer sizes, and container accesses across callees and headers.\n"
            "2. Confirm whether the defect (e.g. dereferencing a `new (std::nothrow)` / `malloc` pointer without a null check, double-free on smart pointer, dangling `.c_str()`, OOB access) truly lacks a guard.\n"
            "3. For each real defect, pinpoint the **exact single trigger line** (e.g. the exact dereference / delete / copy line) on the baseline source tree and write a precise boolean `root_predicate` for git bisect.\n"
            "4. Exclude only defects that are genuinely prevented by an existing guard or unreachable dead code."
        )
    else:
        deep_instr = (
            "1. Trace the complete dataflow and control flow across callees, helper classes, and header definitions.\n"
            "2. Verify exact permission checks (`VerifyCallingPermission`, `CheckSystemApp`, `GetCallingUid/TokenID`),\n"
            "   bounds validation, integer arithmetic, lifetime/locking, and caller reachability.\n"
            "3. For each real vulnerability found, pinpoint the **exact single trigger line** on the baseline source tree\n"
            "   and write a precise `root_predicate` suitable for historical git bisecting, plus a minimal defensive fix.\n"
            "4. Exclude self-triggering or dead-code issues with no external untrusted attack path."
        )
    variant_seed = node.auth_summary.get("variant_seed") if isinstance(node.auth_summary, dict) else None
    variant_note = ""
    if isinstance(variant_seed, dict):
        variant_note = (
            f"\n### Confirmed Sibling Variant Seed (Check for Same/Related Anti-Pattern)\n"
            f"- Seed Location: `{variant_seed.get('seed_location')}` ({variant_seed.get('seed_cwe')})\n"
            f"- Seed Defect: {variant_seed.get('seed_title')}\n"
            f"- Matched Primitive: `{variant_seed.get('matched_anchor')}` (twin_file={variant_seed.get('twin_file')})\n"
            f"- Check whether THIS function independently reproduces the same or a closely related flaw; report ONLY if genuinely vulnerable here.\n"
        )
    return f"""## Task: Tier-2 Deep Interprocedural Source Audit
Target Entry Point: `{node.node_id}` (`{node.file_path}:{node.start_line}-{node.end_line}`)
Archetype: `{node.archetype}` | Symbol: `{node.symbol}` | SELinux callers: `{json.dumps(node.selinux_callers)}`{variant_note}

### Entry Source
```cpp
{source_slice}
```

### Prior Structured Evidence (Raw Observations Only)
```json
{json.dumps(prior_evidence[-8:], ensure_ascii=False, indent=2)}
```

### Instructions
{deep_instr}
- **L1 Trigger-Line Convention**: For memory/deref/OOB/crash bugs, set `trigger_line` to the exact faulting dereference/copy/cast/index statement (not an earlier allocation/declaration). For missing-check bugs (missing permission/null/lock/exception check), set `trigger_line` to the first unguarded sink line (or exact line where the missing check belongs).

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


def build_falsifier_task(
    finding: FindingRecord,
    node: SurfaceNode | None,
    source_context: str = "",
) -> str:
    """Tier-3 cold-start adversarial falsification prompt (zero upstream dialogue bias)."""
    selinux_info = json.dumps(node.selinux_callers) if node else "[]"
    archetype = node.archetype if node else "SA_IPC"
    if archetype == "ENGINE_SUBDIR":
        step2 = (
            "2. Check callers, helper definitions, and JS/ArkTS runtime entry points to confirm:\n"
            "   (a) this line is reachable live code from untrusted JS/JSON/TypedArray/Number/String inputs (not dead code/tests),\n"
            "   (b) the defect is NOT prevented by an upstream guard, and\n"
            "   (c) it causes a concrete crash, memory-safety violation (OOB/UAF/null-deref/type-confusion/stack-overflow/SIGFPE/fatal-ASSERT/UNREACHABLE/infinite-loop), or security bypass — reject harmless non-crashing spec-formatting nitpicks as `KILLED_FP`, but DO keep real reachable crashes/OOB/UAF/fatal-assert/type-confusion bugs as `SURVIVED`!"
        )
    elif archetype == "NATIVE_SINK":
        step2 = (
            "2. Check callers and surrounding code to confirm the function is reachable live code (not dead code/tests)\n"
            "   and that the exact memory/null-deref/lifecycle defect is NOT prevented by a guard (note: native SDK/library\n"
            "   functions are valid audit targets even when not an SA IPC stub)."
        )
    else:
        step2 = (
            "2. Search callers and upstream entry points to check whether an untrusted external caller can\n"
            "   actually reach this line with attacker-controlled input (reject self-triggering / internal-only paths)."
        )
    src_section = (
        f"\n### Baseline Source Context Around `{finding.file_path}:{finding.trigger_line}`\n```cpp\n{source_context}\n```\n"
        if source_context
        else ""
    )
    return f"""## Task: Cold-Start Independent Adversarial Falsification (Disprove First)
You have NO prior conversation context. Your primary job is to **disprove** the candidate finding
below and eliminate false positives, nonexistent flaws, or Trap answers.

### Candidate Under Review
- finding_id: `{finding.finding_id}`
- repo: `{finding.repo}` (archetype: `{archetype}`)
- target location: `{finding.file_path}:{finding.trigger_line}`
- title: `{finding.title}`
- claimed root cause: `{finding.root_cause}`
- claimed CWE: `{finding.cwe_id}`
- SELinux callers on entry SA: `{selinux_info}`
{src_section}
### Mandatory Verification Steps (use tools to inspect raw files, headers, and callers directly)
1. Confirm `{finding.file_path}:{finding.trigger_line}` exists and matches the claimed code. Calibrate `verified_trigger_line` strictly to the exact faulting sink line (deref/copy/cast/index for memory bugs, or first unguarded sink / check-insertion line for missing-check bugs — never a blank line, comment, or earlier declaration).
{step2}
3. Check for hidden guards: null checks, caller-side permission checks, wrapper validation, safe integer bounds,
   sanitizers, locks, or early returns that invalidate the claim.
4. Decide strictly among three verdicts:
   - `KILLED_FP`: Found a concrete guard, unreachable dead code, or mistaken assumption.
   - `SURVIVED`: Attempted disproof failed; the defect and root cause are verified in baseline source.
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


def build_l1_calibrator_prompt(finding: FindingRecord, numbered_code_slice: str) -> str:
    """Zero-tool precision trigger-line calibrator for confirmed SURVIVED findings (Level 1)."""
    return f"""## Task: Level-1 Exact Vulnerability Trigger-Line Calibration
You are given a confirmed security/memory-safety vulnerability and numbered source lines around the initial line `{finding.trigger_line}` in `{finding.file_path}`.

### Confirmed Vulnerability
- Title: {finding.title}
- CWE: {finding.cwe_id or "UNKNOWN"}
- Root Cause: {finding.root_cause}
- Initial Reported Line: {finding.trigger_line}

### Numbered Source Context (`{finding.file_path}`)
```cpp
{numbered_code_slice}
```

### Rules
1. Pick the **single most direct executable statement line** where the defect manifests or triggers:
   - OOB read/write / buffer overflow (`CWE-125`/`787`/`119`/`121`/`122`): the exact memory copy (`memcpy`/`memcpy_s`), array/pointer index/write (`*q++ = ...`, `arr[i] = ...`), or loop bound/read statement — NEVER a function signature or wrapping `if (...) {{` header unless the condition itself is the defective check!
   - Null/Exception deref or Type Confusion (`CWE-476`/`843`/`755`): the exact pointer dereference (`ptr->...`), unchecked `Foo::Cast(...)`, or the exact unguarded call line missing `RETURN_EXCEPTION_IF_ABRUPT_COMPLETION`.
   - Race / Lock omission (`CWE-362`): the exact unguarded shared-member read/write/mutation statement inside the unlocked function.
   - Path traversal / Command injection / Missing auth (`CWE-22`/`78`/`862`/`639`): the exact dangerous sink (`open`/`unlink`/`ForkExec`/`system`) or the exact privileged dispatch/operation line lacking the check.
2. NEVER pick a comment, blank line, brace-only line, or function signature.
3. If the initial line `{finding.trigger_line}` is ALREADY the exact best trigger line, keep `{finding.trigger_line}` unchanged.

Return ONLY one ```json``` block:
```json
{{
  "trigger_line": {finding.trigger_line},
  "reason": "1 concise sentence citing the exact executable statement on that line"
}}
```"""
