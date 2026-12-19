"""Structured task builders for ArkHound audit, falsification, bisect, CWE, and remediation workers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arkhound.controller.state_db import FindingRecord, SurfaceNode

SKILLS_DIR = Path(__file__).resolve().parent.parent.parent / "infra" / "skills"

ZH_OUTPUT_RULE = (
    "Language requirement: Write ALL human-readable descriptive fields "
    "(`title`, `root_cause`, `reason`, `capability_edge.requires`, `capability_edge.grants`, "
    "`remediation`, `rationale`, `patch_summary`, `regression_test_plan`) in concise, professional "
    "**Simplified Chinese (简体中文)**. Keep code identifiers, file paths, C/C++ symbols, line numbers, "
    "`CWE-NNN`, commit SHAs, and fixed enum tokens (`CLEAN`/`SUSPECT`/`CANDIDATE`/`SURVIVED`/`KILLED_FP`/"
    "`NEEDS_CONTEXT`, `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) verbatim without translating them."
)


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


def build_module_prefix(
    repo: str,
    module_group: str,
    archetype: str,
    sibling_nodes: list[SurfaceNode],
    *,
    shard_context: dict[str, Any] | None = None,
) -> str:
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
    shard_block = ""
    if isinstance(shard_context, dict):
        s_root = str(shard_context.get("shard_root") or "").strip()
        if s_root and s_root != ".":
            shown = list(shard_context.get("files_shown") or [])
            total_files = int(shard_context.get("total_files") or len(shown))
            src_c = int(shard_context.get("src_count") or 0)
            hdr_c = int(shard_context.get("header_count") or 0)
            coupled_shards = list(shard_context.get("coupled_shards") or [])
            coupled_files = list(shard_context.get("coupled_files") or [])
            more_note = f" (+{total_files - len(shown)} more)" if total_files > len(shown) else ""
            coupled_note = ""
            if coupled_shards or coupled_files:
                coupled_note = (
                    f"- Cross-Module Coupled Partners (2D Structural Entropy ΔH<0): "
                    f"`{json.dumps(coupled_shards, ensure_ascii=False)}` "
                    f"| Key Coupled Files: `{json.dumps(coupled_files[:8], ensure_ascii=False)}`\n"
                )
            shard_block = (
                f"\n### Virtual Mini-Repo Scope (Zero-Copy Sub-Module)\n"
                f"- Sub-Module Root: `{s_root}` ({src_c} source files, {hdr_c} headers{more_note})\n"
                f"{coupled_note}"
                f"- Sibling Files in Mini-Repo:\n```json\n"
                f"{json.dumps(shown, ensure_ascii=False)}\n```\n"
                f"- Scoping & Contract Rule: Treat `{s_root}` as your primary mini-repo first — pass `subdir=\"{s_root}\"` "
                f"to `search_code`/`find_definition`/`find_callers` for fast, low-noise lookups, and verify cross-file "
                f"`requires`/`ensures` invariants (nullability, lock discipline, buffer ownership/bounds, integer range) "
                f"across sibling files (and any Structural-Entropy coupled partners above). You may also call "
                f"`inspect_module_shard` on any other directory/file to view its mini-repo map & coupled partners before "
                f"widening to full-repo search (omit `subdir`).\n"
            )
    return (
        f"## Cached Module Context (Immutable Prefix)\n"
        f"- Repository: `{repo}`\n"
        f"- Module Cluster: `{module_group}`\n"
        f"- Archetype: `{archetype}`\n"
        f"{shard_block}\n"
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

{ZH_OUTPUT_RULE}

Return ONLY one ```json``` block listing EVERY `node_id`:
```json
{{
  "results": [
    {{
      "node_id": "exact_node_id",
      "verdict": "CLEAN | SUSPECT",
      "confidence": 0.0,
      "reason": "1句基于源码的中文判断依据",
      "likely_line": 0,
      "likely_cwe": "CWE-476"
    }}
  ]
}}
```"""


def build_triage_task(node: SurfaceNode, source_slice: str) -> str:
    """Tier-1 fast triage prompt: concise, general first-principles C/C++ risk screening."""
    if node.archetype == "ENGINE_SUBDIR":
        focus_instr = (
            "1. Audit EVERY function in this runtime/engine code window for concrete crash, memory-safety, or security defects "
            "(OOB read/write, buffer/integer overflow, UAF/stale pointer across allocation or re-entrant callback, "
            "unchecked exception/null/type confusion, unbounded recursion, infinite loop, or reachable fatal abort).\n"
            "2. Focus on real reachable defects; ignore harmless formatting/spec nits and dead debug code.\n"
            "3. Report up to 5 distinct defects inside this file/scope."
        )
    elif node.archetype == "NATIVE_SINK":
        focus_instr = (
            "1. Inspect this C/C++ function for concrete defects: memory corruption (OOB/overflow), lifetime errors "
            "(UAF/double-free/dangling pointer), unchecked nullable dereference, asymmetric-locking data races on shared "
            "non-atomic state, integer overflow/div-by-zero, or unsafe path/command handling.\n"
            "2. Use tools sparingly (2-3 hops) to check headers, locks, atomic types, and caller guards.\n"
            "3. If properly guarded or unreachable from external inputs, return `CLEAN`."
        )
    else:
        focus_instr = (
            "1. Inspect whether untrusted external inputs reach a missing/asymmetric authorization check, unsafe "
            "deserialization, memory corruption, lifetime/concurrency race, integer overflow, or injection weakness.\n"
            "2. Use tools sparingly (2-3 hops) to check immediate callees and caller trust boundaries.\n"
            "3. If clearly safe or internal-only, return `CLEAN`; if cross-function invariants remain uncertain, set `needs_escalation: true`."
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
- {ZH_OUTPUT_RULE}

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
  "uncertainties": ["如有未决问题请用简体中文简述"],
  "findings": [
    {{
      "file_path": "relative/path.cpp",
      "trigger_line": 123,
      "title": "简明中文漏洞标题（保留关键函数/类名）",
      "root_cause": "简体中文根因分析（保留函数名、变量名与行号）",
      "root_predicate": "precise boolean condition describing the flaw for git bisect",
      "cwe_id": "CWE-862",
      "severity_est": "CRITICAL | HIGH | MEDIUM | LOW",
      "confidence": 0.75,
      "capability_edge": {{"requires": "中文触发前提与调用者上下文", "grants": "中文安全边界突破与危害后果"}},
      "remediation": "具体可落地的简体中文防御性修复建议"
    }}
  ]
}}
```"""


def build_deep_audit_task(
    node: SurfaceNode,
    source_slice: str,
    prior_evidence: list[dict[str, Any]],
    *,
    concise: bool = False,
) -> str:
    """Tier-2 deep interprocedural source audit prompt (general, minimal-intrusion first principles)."""
    if node.archetype == "ENGINE_SUBDIR":
        deep_instr = (
            "1. Systematically audit EVERY function in this focused code window end-to-end (do not stop after finding only 1 defect).\n"
            "2. Check BOTH classic memory bugs AND subtle structural/invariant violations:\n"
            "   - Out-of-bounds read/write, buffer overflow, cursor/length/capacity mismatch (`CWE-125`/`787`/`119`/`121`/`122`).\n"
            "   - **Order-of-operations & Paired-Container Invariants**: verify capacity/growth checks run *before* shifting/writing elements, and when an object maintains paired backing arrays/fields (e.g. keys+values, hashes+values, ptr+len), verify resize/copy updates ALL paired fields consistently!\n"
            "   - **Exact Runtime Type-Tag vs Weak Guard (`CWE-843`)**: verify subtype casts (`::Cast`, `JSHandle<SubType>`, `static_cast<Derived*>`) are guarded by the *exact* type check (e.g. `IsJSFunction()`), NOT merely `!IsUndefined()`/`!= nullptr` (which admits `JSProxy`/`JSBoundFunction`/sibling subclasses).\n"
            "   - Lifetime/re-entrancy hazards: UAF, detached/resized buffers, stale length/pointer across allocation/GC or user callbacks (`CWE-416`/`415`).\n"
            "   - Unchecked null, pending-exception (`RETURN_EXCEPTION_IF_ABRUPT_COMPLETION`), integer overflow/signedness truncation, div-by-zero, or unbounded recursion (`CWE-476`/`755`/`190`/`191`/`369`/`674`).\n"
            "3. Use `read_lines`, `search_code`, `find_definition`, `find_callers`, and `inspect_module_shard` to verify helper contracts and caller guards before reporting.\n"
            "4. Report ONLY genuine reachable defects (skip harmless formatting/spec nits and dead debug code). Keep `file_path` inside `"
            + node.file_path
            + "` and report up to 5 distinct defects."
        )
    elif node.archetype == "NATIVE_SINK":
        deep_instr = (
            "1. Trace allocations, nullability, object ownership/lifetimes, mutex/atomic concurrency, buffer bounds, and integer arithmetic across callees and headers.\n"
            "2. Confirm the defect is reachable from external/public API, IPC, or untrusted input and truly lacks an upstream guard.\n"
            "3. For each concrete crash, memory-safety, concurrency, or security defect, pinpoint the exact single trigger line and a concise boolean `root_predicate` for git bisect.\n"
            "4. Exclude guarded paths, dead/test code, and minor non-crashing style/leak nits."
        )
    else:
        deep_instr = (
            "1. Trace dataflow and control flow end-to-end across callees, helper classes, and headers.\n"
            "2. Verify authorization/identity ownership checks, input/bounds validation, integer arithmetic, lifetime/locking invariants, and external caller reachability.\n"
            "3. For each concrete security or memory-safety defect, pinpoint the exact single trigger line, a concise boolean `root_predicate` for git bisect, and a minimal defensive fix.\n"
            "4. Exclude internal-only or self-triggering paths with no external untrusted boundary."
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
    schema_extra = (
        ""
        if concise
        else ',\n      "capability_edge": {"requires": "中文触发前提与调用方权限", "grants": "中文安全影响与危害后果"},\n'
        '      "remediation": "最小化防御性 C++ 修复建议（简体中文）"'
    )
    concise_note = (
        "\n- **Concise Onsite Mode**: Keep `root_cause` to 2-3 dense factual sentences with exact symbols/line numbers; omit patch/remediation/test-plan prose."
        if concise
        else ""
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
- **Deterministic Verification & Sharding Tools**: Do NOT guess macro/struct sizes, multi-hop caller guards, or integer overflow/underflow math — use `resolve_constant_or_type`, `trace_call_chain`, `verify_bounds_math`, and `inspect_module_shard` (to inspect any sub-module's zero-copy mini-repo file list & 2D Structural Entropy coupled partners) directly. If complex multi-hop invariants remain unresolved when turns run low, set `"needs_escalation": true` and list the exact callee/question in `uncertainties`.
- **L1 Trigger-Line Convention**: For memory/deref/OOB/crash bugs, set `trigger_line` to the exact faulting dereference/copy/cast/index statement (not an earlier allocation/declaration). For missing-check bugs (missing permission/null/lock/exception check), set `trigger_line` to the first unguarded sink line (or exact line where the missing check belongs).{concise_note}
- {ZH_OUTPUT_RULE}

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
      "title": "简明中文漏洞标题（保留关键函数/类名）",
      "root_cause": "简体中文漏洞根因与触发路径分析（保留准确代码符号与行号）",
      "root_predicate": "exact boolean statement of the defective code condition",
      "cwe_id": "CWE-787",
      "severity_est": "CRITICAL | HIGH | MEDIUM | LOW",
      "confidence": 0.85{schema_extra}
    }}
  ]
}}
```"""


def build_hard_escalation_task(
    node: SurfaceNode,
    source_slice: str,
    prior_evidence: list[dict[str, Any]],
    uncertainties: list[Any],
    *,
    concise: bool = False,
) -> str:
    """Tier-3 deep hypothesis-driven investigation for hard multi-hop/logic bugs escalated from Tier-2."""
    schema_extra = (
        ""
        if concise
        else ',\n      "capability_edge": {"requires": "中文触发前提与调用方权限", "grants": "中文安全影响与危害后果"},\n'
        '      "remediation": "最小化防御性 C++ 修复建议（简体中文）"'
    )
    return f"""## Task: Tier-3 Hard-Challenge Deep Investigation (Escalated from Tier-2)
Target Entry Point: `{node.node_id}` (`{node.file_path}:{node.start_line}-{node.end_line}`)
Archetype: `{node.archetype}` | Symbol: `{node.symbol}` | SELinux callers: `{json.dumps(node.selinux_callers)}`

### Unresolved Multi-Hop Questions / Hypotheses from Tier-2
```json
{json.dumps(uncertainties[:10], ensure_ascii=False, indent=2)}
```

### Entry Source
```cpp
{source_slice}
```

### Prior Structured Evidence
```json
{json.dumps(prior_evidence[-8:], ensure_ascii=False, indent=2)}
```

### Deep Investigation Strategy (Hard Bugs Only — CLEAR Causal Chain + ObliVul)
1. Follow EVERY unresolved hypothesis above across 2-4 hops (callers, callees, helper classes, headers, state transitions, error paths, and cross-function contracts).
2. Actively use deterministic verification tools to prove or refute subtle invariants:
   - `trace_call_chain` to verify full caller reachability and whether ALL callers truly guard the inputs.
   - `resolve_constant_or_type` to inspect exact `#define`/enum/struct sizes and bit-width limits.
   - `verify_bounds_math` to mathematically check signed/unsigned conversions, negative offsets, `stride*height` overflows, and off-by-one bounds under exact C two's-complement semantics.
3. Look beyond superficial syntax sinks for **hard** vulnerability classes:
   - Cross-function contract mismatches (validator allows negative/oversized/mismatched state that callee assumes is bounded).
   - Uninitialized memory / partial-read / missing-index bugs (e.g., `malloc` without zeroing + short `fread`/`read` ignored, loop missing `[i]` index).
   - State-machine / lifecycle / re-entrancy / TOCTOU / async callback UAF bugs.
   - Permission/gate bypasses (OR-logic fallthrough, legacy API-version compat shims, missing UID/URI ownership checks, confused-deputy FD spoofing).
4. **CLEAR Causal Chain Requirement**: For every reported finding, verify all 4 links with exact `file:line`: `Entrypoint -> Precondition -> Root Cause -> Sink/Impact`, and construct a minimal concrete triggering state/input. Report ONLY medium/high/critical structurally verified defects (never `LOW`/defensive nits). If disproved, return `CLEAN`.
5. {ZH_OUTPUT_RULE}

Return ONLY one ```json``` block:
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
      "title": "简明中文漏洞标题（保留关键函数/类名）",
      "root_cause": "简体中文漏洞根因与跨函数验证路径（保留准确代码符号与行号）",
      "root_predicate": "exact boolean statement of the defective code condition",
      "cwe_id": "CWE-787",
      "severity_est": "CRITICAL | HIGH | MEDIUM | LOW",
      "confidence": 0.85{schema_extra}
    }}
  ]
}}
```"""


def build_falsifier_task(
    finding: FindingRecord,
    node: SurfaceNode | None,
    source_context: str = "",
    *,
    concise: bool = False,
) -> str:
    """Tier-3 cold-start adversarial falsification prompt (zero upstream dialogue bias)."""
    selinux_info = json.dumps(node.selinux_callers) if node else "[]"
    archetype = node.archetype if node else "SA_IPC"
    if archetype == "ENGINE_SUBDIR":
        step2 = (
            "2. Check callers, helper definitions, and public runtime entries to confirm:\n"
            "   (a) this code is reachable live code from untrusted input (not dead/test/debug code),\n"
            "   (b) no upstream guard prevents the flaw, and\n"
            "   (c) it causes a concrete crash, memory-safety violation (OOB/UAF/null-deref/type-confusion/stack-overflow/fatal-assert/infinite-loop), or security bypass — reject harmless formatting/spec nits as `KILLED_FP`."
        )
    elif archetype == "NATIVE_SINK":
        step2 = (
            "2. Check callers and surrounding code to confirm:\n"
            "   (a) the function is reachable live code via a public native API, IPC service, or external untrusted data (not dead/test/internal-init code, and NOT a client-side `*_proxy.cpp` helper reading trusted SA server replies),\n"
            "   (b) no upstream guard prevents the flaw, and\n"
            "   (c) it causes a concrete crash, memory-safety violation (OOB/UAF/double-free/null-deref/unbounded-alloc DoS), multi-threaded data race, or security/auth bypass — reject minor code smells (shadowed/unused variables, error-code/bool return mismatch `CWE-704`/`CWE-252` that does not bypass auth or crash, error-path resource leaks, single-threaded flag races) as `KILLED_FP`."
        )
    else:
        step2 = (
            "2. Search callers and upstream entry points to confirm an untrusted external caller can reach this sink "
            "without an intervening guard (reject internal-only, dead, client-proxy-only, error-code-swallowing nits, or self-triggering paths as `KILLED_FP`)."
        )
    src_section = (
        f"\n### Baseline Source Context Around `{finding.file_path}:{finding.trigger_line}`\n```cpp\n{source_context}\n```\n"
        if source_context
        else ""
    )
    remed_field = "" if concise else ',\n  "remediation": "最小化防御性 C++ 修复建议（简体中文）"'
    concise_note = (
        " Keep `reason` and `disproof_or_proof_evidence` crisp (<= 3 bullet refs with exact `file:line`) and omit remediation/test plans."
        if concise
        else ""
    )
    # Anti-conformity ("Conformity Breaks Conformal"): pass the minimal objective predicate/claim rather than
    # long persuasive prose from the upstream auditor so the falsifier verifies independently from source.
    claim_summary = (finding.root_predicate or "").strip() or str(finding.root_cause or "").strip()
    if len(claim_summary) > 320:
        claim_summary = claim_summary[:317] + "..."
    return f"""## Task: Cold-Start Independent Adversarial Falsification (ObliVul Counterfactual + Disprove First)
You have NO prior conversation context and MUST ignore any upstream auditor confidence. Your primary job is to
**independently disprove** the candidate claim below from source code and eliminate false positives, low-severity
defensive nits, or Trap answers.

### Candidate Under Review (Minimal Objective Claim Only)
- finding_id: `{finding.finding_id}`
- repo: `{finding.repo}` (archetype: `{archetype}`)
- target location: `{finding.file_path}:{finding.trigger_line}`
- claimed CWE: `{finding.cwe_id}`
- objective claim to test: `{claim_summary}`
- SELinux callers on entry SA: `{selinux_info}`
{src_section}
### Mandatory Verification Steps (ObliVul Bidirectional Counterfactual + CLEAR Causal Chain)
1. Confirm `{finding.file_path}:{finding.trigger_line}` exists and matches the claimed code. Calibrate `verified_trigger_line` strictly to the exact faulting sink line (deref/copy/cast/index for memory bugs, or first unguarded sink / check-insertion line for missing-check bugs — never a blank line, comment, or earlier declaration).
{step2}
3. Deterministically verify constants, guards, and math before deciding:
   - Use `trace_call_chain` to check multi-hop callers and hidden upstream permission/bounds guards.
   - Use `resolve_constant_or_type` for any macro/const/struct size involved in the claim.
   - For integer overflow, signed/unsigned wrap, negative index/offset, or buffer-size mismatch claims, call `verify_bounds_math` with concrete witness values to mathematically prove whether ALL branch guards and the overflow/OOB condition hold simultaneously (reject as `KILLED_FP` if no witness can satisfy both guards and fault!).
4. **ObliVul Bidirectional Counterfactual Validation (MANDATORY)**:
   - **(a) Forward Counterfactual Witness**: Construct ONE concrete minimal triggering input/state (exact integer sizes, string bytes, count, or thread interleaving) that satisfies EVERY preceding guard and still triggers the fault. Check C/C++ standard library semantics literally (e.g., `strcmp("", s)` only inspects `s[0]`, so if `size >= 1` no OOB read witness exists -> `KILLED_FP`!).
   - **(b) Reverse Counterfactual Guard Necessity**: Ask whether existing upstream/local guards (e.g., `IsInvalidLength`, `memcpy_s` bounds, `CmCheckBlob`, permission checks) ALREADY satisfy the safety obligation on all reachable paths. If harm only occurs when hypothetically deleting an existing guard, mark `KILLED_FP`.
   - **(c) CLEAR 4-Link Causal Chain & Severity Gate**: Verify `Entrypoint -> Precondition -> Root Cause -> Sink/Impact`. Reject purely defensive recommendations, bounded pre-auth allocations, code style nits, or `LOW` severity findings as `KILLED_FP` (do NOT mark `LOW` findings as `SURVIVED`). **CRITICAL CALIBRATION**: Do NOT dismiss genuine C/C++ memory-safety or null-dereference bugs in public NDK/NAPI/native libraries as "OOM-only / theoretical / in-process-only" — specifically, unchecked `new (std::nothrow)` / `malloc` / `calloc` / `realloc` dereferences (`CWE-476`), uninitialized memory reads (`CWE-457`), UAF/double-free (`CWE-416`/`CWE-415`), and buffer OOB (`CWE-125`/`CWE-787`) ARE valid `MEDIUM`/`HIGH` OpenHarmony defects whenever no null/bounds guard exists in code!
5. Decide strictly among three verdicts:
   - `KILLED_FP`: Found a concrete guard, impossible witness, unreachable dead code, or `LOW`/defensive non-vulnerability.
   - `SURVIVED`: Attempted disproof failed; a concrete reachable MEDIUM/HIGH/CRITICAL defect with a valid `concrete_witness` and `causal_chain` is verified in baseline source. (If the initial candidate misstated the direction/CWE or pointed to an adjacent line in the same function, mark `SURVIVED` and correct `verified_trigger_line`, `verified_cwe_id`, and `refined_root_predicate`.)
   - `NEEDS_CONTEXT`: External component/header outside this repo is required to decide.
6. {ZH_OUTPUT_RULE}{concise_note}

Return ONLY one ```json``` block:
```json
{{
  "verdict": "SURVIVED | KILLED_FP | NEEDS_CONTEXT",
  "confidence": 0.0,
  "verified_trigger_line": {finding.trigger_line},
  "verified_cwe_id": "{finding.cwe_id or 'CWE-0'}",
  "verified_severity": "{finding.severity_est}",
  "concrete_witness": "最小触发输入/状态（如 certsCount=2 时 (*retObj)[1].uri 未初始化；若已证伪则填空串）",
  "causal_chain": ["Entrypoint@file:line", "Precondition@file:line", "RootCause@file:line", "SinkImpact@file:line"],
  "disproof_or_proof_evidence": ["file:line: 简体中文事实依据"],
  "reason": "简洁专业的简体中文反证结论",
  "refined_root_predicate": "precise boolean condition of the flaw for git bisect"{remed_field}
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

{ZH_OUTPUT_RULE}

Return ONLY one ```json``` block:
```json
{{
  "cwe_id": "CWE-862",
  "rationale": "简洁的简体中文根因归类说明"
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

{ZH_OUTPUT_RULE}

Return ONLY one ```json``` block:
```json
{{
  "patch_summary": "简体中文说明新增的防御性校验与修复要点",
  "unified_diff_suggestion": "--- a/{finding.file_path}\\n+++ b/{finding.file_path}\\n...",
  "regression_test_plan": "简体中文说明如何通过 OpenHarmony XTS/GTest 单测验证修复与正常路径"
}}
```"""
