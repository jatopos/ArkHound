"""Repo-Wide Autonomous Hypothesis Hunter patterns (`v0.5.0`, Less-Than-Nothing + CyberRadix hybrid).

Rather than only auditing isolated static windows bottom-up, these 3 specialist hunters get
full repo-wide read-only search/navigation tools (`search_code`, `find_files`, `read_lines`,
`find_definition`, `find_callers`), a Pre-Baseline Git-Heat map (<= baseline_ref), and
orthogonal bug-class hunting intents so they achieve 100% repository-wide reach in ~60-90s.
Every candidate they surface is still verified by the Cold-Start Independent Falsifier.
"""

from __future__ import annotations

from typing import Any


def build_repo_hunter_specs(
    *,
    repo: str,
    archetype: str,
    subdir: str | None,
    hot_files: list[tuple[str, float]],
    top_entries: list[str],
    file_sample: list[str],
) -> list[tuple[str, str]]:
    """Return [(hunter_name, task_prompt), ...] for 3 orthogonal repo-wide specialist hunters."""
    scope_desc = f"subdirectory `{subdir}/` inside `{repo}`" if subdir else f"repository `{repo}`"
    scope_rule = (
        f"ALL reported `file_path` values MUST start with `{subdir.rstrip('/')}/` (stay strictly inside this challenge subdir!)."
        if subdir
        else "Focus strictly on standard-system production code (prefer `services/`, `/server/`, `hdi_service/`; skip `test/`, `unittest/`, `fuzztest/`, `mock/`, and `liteos/`/`mini/`)."
    )
    hot_block = (
        "\n".join(f"  - `{fp}` (pre-baseline git heat={sc:.1f})" for fp, sc in hot_files[:20])
        if hot_files
        else "  (no pre-baseline git heat available)"
    )
    entry_block = "\n".join(f"  - {line}" for line in top_entries[:15]) if top_entries else "  (none)"
    sample_block = ", ".join(f"`{f}`" for f in file_sample[:30]) if file_sample else "(use find_files)"

    common_header = f"""## Task: Autonomous Repo-Wide Vulnerability Hunter
Target Scope: {scope_desc} (archetype: `{archetype}`)

### Pre-Baseline Git-Heat Hotspots (Most Active / Recently Bug-Fixed Files Before Release)
{hot_block}

### High-Priority Static Trust-Boundary Hints
{entry_block}

### Sample Files in Scope
{sample_block}

### Operating Method (Fast, High-Signal, Repo-Wide)
- You have full read-only repo tools: `search_code`, `find_files`, `read_lines`, `find_definition`, `find_callers`.
- Do NOT read random files sequentially from line 1. Use targeted `search_code` queries (pass `subdir="{subdir}"` when scoped) across the ENTIRE target scope to find high-impact sinks, then `read_lines` & `find_callers` to confirm reachability and missing guards!
- {scope_rule}
- **STRICT QUALITY BAR**: Report ONLY real, externally-triggerable, concrete crash/memory-corruption/security bugs (up to 6 distinct findings). NEVER report theoretical OOM `Create()/malloc()` null checks, dead `#if` debug/trace code, or bare internal-helper `ASSERT`-only `Foo::Cast(...)` without proving an untrusted caller path can supply a wrong type!
- Pinpoint the **EXACT single executable trigger line** (the actual deref, copy, OOB index, race mutation, or missing-check call — never a comment, brace, or function signature).
"""

    json_footer = """
Return ONLY one ```json``` block at the end:
```json
{
  "hunter_summary": "concise summary of patterns searched and files audited",
  "findings": [
    {
      "file_path": "repo/relative/path.cpp",
      "trigger_line": 123,
      "title": "concise vulnerability title",
      "root_cause": "exact concrete trigger path from public entry + why the guard is missing/broken",
      "root_predicate": "precise boolean condition of the flaw for git bisect",
      "cwe_id": "CWE-787",
      "severity_est": "CRITICAL | HIGH | MEDIUM",
      "confidence": 0.85,
      "capability_edge": {"requires": "untrusted JS / normal_hap / remote_peer", "grants": "OOB write / UAF / crash / bypass"},
      "remediation": "minimal defensive C++ fix"
    }
  ]
}
```"""

    if archetype == "ENGINE_SUBDIR":
        return [
            (
                "hunter_engine_oob",
                common_header
                + """
### Specialist Mission #1: Heap/Stack OOB Read/Write & Integer/Capacity Mismatch
Hunt repo-wide across ALL files in scope for concrete, JS/ArkTS-triggerable OOB & integer bugs:
1. **`JSArray` logical length vs physical capacity / Dictionary / COW confusion**: search for `GetArrayLength`, `CopyTaggedArrayElement`, `GetElements`, `SetElement`, `TaggedArray::Cast` where code trusts `array->GetArrayLength()` instead of checking `IsDictionaryMode()`, `IsCOWArray()`, or `elements->GetLength()`.
2. **Buffer / String / Parser cursor & copy OOB (`CWE-125`/`787`/`121`/`122`)**: search for `memcpy_s`, `memcpy`, `memmove`, `Span<`, `current_`, `end_`, `range_`, `WriteUInt`, `ReadUInt`, `FromUtf`, `ToUtf`, `SubString`, `Parse` where cursor/offset/length arithmetic can overrun, underflow, or truncate (`int64 -> uint32` / `int32 -> size_t`).
3. **Container / TypedArray / Compiler IR index OOB (`CWE-125`/`787`/`190`/`191`)**: negative index, `offset + len` uint32 wraparound, unchecked vector/array/gate indexing reachable from JS/ArkTS bytecode.
"""
                + json_footer,
            ),
            (
                "hunter_engine_uaf_gc",
                common_header
                + """
### Specialist Mission #2: Use-After-Free, Detached ArrayBuffer & GC Raw-Pointer Hazards
Hunt repo-wide across ALL files in scope for concrete lifetime & re-entrancy crashes (`CWE-416`/`CWE-787`/`CWE-125`):
1. **Detached / Resized ArrayBuffer / TypedArray across JS re-entrancy**: search for `GetArrayBufferData`, `GetDataPoint`, `GetByteLength`, `GetViewedArrayBuffer` combined with `ToNumber`, `ToIndex`, `ToString`, `ToObject`, `GetProperty`, `Call`, `SpeciesConstructor`, `comparefn`, `replacer`, `valueOf` — where user JS callback can detach or resize the buffer and the code reuses cached `data` pointer or `length` without re-checking `IsDetachedBuffer()` / updated length!
2. **Raw pointer across GC safepoint**: search for `GetDataUtf8`, `GetDataUtf16`, `GetDataLatin1`, `TaggedObject *`, `EcmaString *`, `uint8_t *`, `JSTaggedValue *` cached BEFORE an allocating call (`factory->New`, `Flatten`, `GrowCapacity`, `ToString`, `GetProperty`) and dereferenced AFTER!
3. **Re-entrancy container mutation**: caching `elements`/`length`/`size` before invoking a user JS callback (`ForEach`, `Sort`, `Map`, `Filter`, `Find`, `Every`, `Some`, `Reduce`, `From`) that shrinks or clears the container.
"""
                + json_footer,
            ),
            (
                "hunter_engine_abrupt_crash",
                common_header
                + """
### Specialist Mission #3: Missing Abrupt-Completion Checks, Proven Type Confusion & Reachable Fatal Crashes
Hunt repo-wide across ALL files in scope for concrete VM crashes (`CWE-476`/`CWE-755`/`CWE-843`/`CWE-617`/`CWE-674`/`CWE-835`):
1. **Missing `RETURN_EXCEPTION_IF_ABRUPT_COMPLETION` / `RETURN_VALUE_IF_ABRUPT_COMPLETION`**: search for calls to `ToObject`, `ToString`, `ToNumber`, `ToInt32`, `ToUint32`, `ToIndex`, `ToPropertyKey`, `GetProperty`, `FastGetProperty`, `Call`, `NewTaggedArray` whose return value (which may be `EXCEPTION_VALUE` / `Hole` / `Undefined`!) is IMMEDIATELY cast (`::Cast`), dereferenced, or stored into an object slot without checking `thread->HasPendingException()`!
2. **Weak-Ref / Hole / Proxy / Sendable Type Confusion**: search for `GetWeakReferent`, `IsWeak`, `JSProxy`, `JSShared`, `IsHole`, `GetTaggedValue` where a cleared weak slot, `Hole`, or `JSProxy` reaches a concrete wrong-type dereference from public JS entry.
3. **Reachable `UNREACHABLE()` / `LOG_ECMA(FATAL)` / Division-by-zero / Unbounded recursion / Infinite loop (`CWE-617`/`369`/`674`/`835`)** reachable from valid JS/ArkTS input (never dead `#if TRACE` code).
"""
                + json_footer,
            ),
        ]

    # OS System Ability / Media / Network / Driver Repo Hunters
    return [
        (
            "hunter_sa_mem_inject",
            common_header
            + """
### Specialist Mission #1: Untrusted IPC / Media / Network Memory Corruption & Path/Command Injection
Hunt repo-wide across privileged `services/`, `hdi_service/`, `server/`, and parser files for concrete externally-reachable memory/injection bugs (`CWE-787`/`125`/`190`/`22`/`78`):
1. **Broken `memcpy_s` / OOB copies**: search for `memcpy_s`, `memmove_s`, `memcpy`, `strcpy`, `sprintf`, `ReadRawData`, `ReadBuffer`, `Unmarshalling` where `destMax == count` (same untrusted variable passed for both!), or untrusted `ReadUint32`/`ReadInt32` length flows into allocation/copy/array-index without `MAX_*` upper bound or with `width * height` / `count * sizeof(...)` integer overflow.
2. **Path Traversal / Arbitrary File Op / Command Injection (`CWE-22`/`78`)**: search for `ForkExec`, `popen`, `system`, `mount`, `unlink`, `remove`, `rename`, `chmod`, `chown`, `open`, `fopen`, `Extract` using IPC/network-controlled strings without `realpath`/canonicalization or `".."` / shell metacharacter checks.
"""
            + json_footer,
        ),
        (
            "hunter_sa_lifecycle_race",
            common_header
            + """
### Specialist Mission #2: Cross-Process UAF, Double-Free & Mutex Lock-Delta Data Races
Hunt repo-wide across privileged `services/`, `hdi_service/`, and `server/` files for concrete concurrency & lifetime bugs (`CWE-416`/`415`/`362`):
1. **Asymmetric Mutex Locking (Lock-Delta, `CWE-362`)**: search for `lock_guard`, `unique_lock`, `shared_lock`, `mutex_`, `mtx_` inside core service classes, then inspect sibling IPC/callback methods that read/write/erase the SAME shared `std::map`/`std::vector`/`sptr`/`shared_ptr` member WITHOUT holding that mutex!
2. **Use-After-Free & Dangling `this` (`CWE-416`/`415`)**: search for `PostTask`, `PostDelayTask`, `std::thread`, `AddDeathRecipient`, `SetCallback`, `delete `, `free(`, `erase(` where raw `this` or a raw pointer/iterator is captured or retained past destruction / map erasure / `sptr` release without `wptr`/`weak_from_this`.
"""
            + json_footer,
        ),
        (
            "hunter_sa_auth_null",
            common_header
            + """
### Specialist Mission #3: Cross-Process Privilege/IDOR Bypass & Externally-Triggerable Null Deref
Hunt repo-wide across privileged `services/`, `hdi_service/`, and `server/` IPC stubs/handlers for concrete trust-boundary & crash bugs (`CWE-862`/`639`/`476`):
1. **Missing Auth / Cross-Process IDOR (`CWE-862`/`639`)**: search for `OnRemoteRequest`, `Stub::`, `.idl` implementations, `VerifyCallingPermission`, `IsSystemApp`, `GetCallingUid`, `GetCallingTokenID` — find privileged state-mutating IPC handlers lacking sibling permission checks OR accepting attacker-supplied `clientID`/`userId`/`sessionId`/`pid`/`uid` without verifying ownership against `GetCallingUid()`/`GetCallingPid()`!
2. **Externally-Triggerable Null Deref (`CWE-476`)**: search for `ReadParcelable`, `ReadRemoteObject`, `iface_cast`, `cJSON_GetObjectItem`, `.promote()`, `new (std::nothrow)`, `Find` where an attacker sending an empty/malformed IPC parcel or missing JSON field triggers an immediate null pointer dereference in the privileged service (NEVER report internal OOM `Create()`/`malloc()` null checks!).
"""
            + json_footer,
        ),
    ]
