<div align="center">

<p>
  <img src="docs/assets/arkhound_icon.svg" alt="ArkHound Brand Icon" width="116" height="116">
</p>

# ArkHound

**Autonomous White-Box Security Auditing, Commit-Level Provenance & Operations Console for OpenHarmony C/C++ Source**

*OHOS Surface Dissection · Baseline-Anchored Compute Funnel · Semantic Git Bisect · Tarball `.git` Hydration*

<p>
  <a href="README.md">简体中文</a> ｜ <strong>English</strong>
</p>

<p>
  <a href="https://github.com/jatopos/ArkHound"><img src="https://img.shields.io/badge/version-v1.0.0-0f665d?style=flat-square" alt="Version"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-1d4f8a?style=flat-square&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://gitcode.com/openharmony"><img src="https://img.shields.io/badge/OpenHarmony-v6.0%20%7C%20v7.0-122220?style=flat-square" alt="OpenHarmony"></a>
  <img src="https://img.shields.io/badge/tools-Anthropic%20%26%20OpenAI%20Native-a36114?style=flat-square" alt="Native Tools">
  <img src="https://img.shields.io/badge/tests-16%2F16%20passing-147a57?style=flat-square" alt="Tests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-495b58?style=flat-square" alt="License"></a>
</p>

<p>
  <a href="#core-engineering-architecture">Architecture</a> ·
  <a href="#three-task-modes">Task Modes</a> ·
  <a href="#system-architecture-blueprint">Blueprint</a> ·
  <a href="#operations-console">Operations Console</a> ·
  <a href="#representative-benchmark-results">Benchmarks</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#references">References</a>
</p>

<p>
  <img src="docs/assets/arkhound_hero_en.svg" alt="ArkHound OpenHarmony White-Box Auditing Banner" width="100%">
</p>

</div>

---

## Why ArkHound?

OpenHarmony system repositories span millions of lines of native C/C++ across SELinux policies, SystemAbility IPC servers, `.idl` remote interfaces, concurrent memory/lock primitives, and the ArkTS runtime (`arkcompiler_ets_runtime`). Auditing OS-scale native codebases runs into four hard engineering realities:

1. **Cross-Layer Privilege Boundaries**: Whether an entry point is reachable from an untrusted app (`normal_hap` / `shell`) depends simultaneously on recursive `sepolicy/*.te` attribute expansion, `sa_profile` service registration, and cross-file `Stub → ServiceImpl` authorization checks. Inspecting files in isolation consistently misreads the real attack surface.
2. **C++ Signal-to-Noise & Cost Imbalance**: Client proxies (`/client/`) and thin boilerplate wrappers account for the bulk of IPC files. Feeding entire trees directly to an LLM wastes compute and buries genuine server-side unlocked races, pre-auth deserialization flaws, and memory corruption under noise.
3. **Baseline Drift & Line-Number Hallucination**: Production security reporting demands exact `file:line` coordinates anchored to an immutable release tag (such as `OpenHarmony v6.0 / v7.0`). Off-by-N line drift, out-of-scope paths, or missed mutex/null guards immediately invalidate a report.
4. **The Gap Between Trigger Line (L1) and Introducing Commit (L2)**: Locating the trigger line is only step one. Full delivery requires pinpointing the first introducing commit (L2) across thousands of historical commits, handling official gitless `tar.gz` release archives, classifying root causes (L3), deduplicating against security advisories, and exporting PII-free bundles.

**ArkHound** addresses this end-to-end OS auditing pipeline through **Static Surface Dissection → Tiered Compute Funnel → Release-Tag Grounding → Semantic Git Bisect → Operations Console Delivery**.

---

## Core Engineering Architecture

### 1. OHOS Surface Dissector (Zero-Token Static Anatomy)
> Module: [arkhound/infra/trust_slam/](arkhound/infra/trust_slam)

Before spending a single LLM token, ArkHound runs a five-layer deterministic static anatomy pass over the target OpenHarmony repository to compress millions of lines into ranked, permission-aware entry points:
- **SELinux & SA Reachability Graph**: Parses `sepolicy/*.te` (with recursive `typeattribute` expansion), `service_contexts`, and `sa_profile/*.json` to mark SystemAbilities reachable from `normal_hap` / `shell`.
- **1-Hop IPC Stub / `.idl` / C Dispatch Table Analysis**: Covers `OnRemoteRequest`, OpenHarmony 6.0/7.0 `.idl` definitions, and C dispatch tables, resolving `Stub → ServiceImpl` authorization checks across files to highlight pre-auth `MessageParcel::Read*` surfaces and intra-stub Privilege Deltas.
- **Native C++ Memory & Concurrency Signals**: Detects cross-function asymmetric locking (**Lock-Delta**, automatically excluding `std::atomic`), unchecked `new (std::nothrow)` / `malloc` dereferences, manual `delete` on `OHOS::sptr`, dangling temporary `.c_str()` pointers, raw `this` async captures, and DSoftBus / media parsing sinks.
- **ArkVM Function-Aligned Windows**: Slices engine subdirectories such as `arkcompiler_ets_runtime` strictly along C++ function boundaries and merges overlapping signals to avoid mid-function blind spots.
- **Shallow-Clone-Safe Git-Heat & PR-Delta**: Computes churn on `blob:none` shallow clones in milliseconds (`git log --no-renames`) and extracts scoped diff surfaces for any `base..head` range.

### 2. Baseline-Anchored Compute Funnel
> Modules: [arkhound/harness/](arkhound/harness) · [arkhound/controller/scheduler.py](arkhound/controller/scheduler.py) · [observer.py](arkhound/controller/observer.py)

Engineered around C++ audit economics and deterministic coordinate verification with zero repository-specific hardcoded rules:
- **Three-Stage Compute Funnel**:
  - **Stage 0 (0 Token)**: Deterministic mapping and priority scheduling with same-file cooldown decay (`-6.0 × file_seen`) so no single large file starves neighboring modules; supports one-click **Continue Exploring L1 (+10)** after task completion (automatically skipping known coordinates on second-pass deep exploration).
  - **Tier 1 (Zero-Tool 5-in-1 Batch Screen)**: Rapidly prunes thin, safe boilerplate IPC/SDK wrappers and escalates only suspect nodes.
  - **Tier 2 (Native Parallel Cross-Function Audit)**: Natively speaks both **Anthropic Messages** and **OpenAI-Compatible** tool-calling protocols with 3–6 parallel source reads per turn, module-grouped rolling KV prefix caching, fine-grained `thinking: auto | enabled | disabled | hybrid` control, and adaptive `429/503/529` backoff.
- **C++ Inline Symbol Preview Toolbox**: Read-only codebase tools tailored for C++ template qualifiers and header-inline member definitions—`find_definition` returns up to 16 numbered body lines in a single call alongside `read_lines`, `search_code`, `find_callers`, `find_files`, `git_blame_line`, and context compaction.
- **Release-Tag Coordinate Gate & Precision Re-Ranking**:
  - Every candidate passes through `Observer` to verify `file:line` strictly inside the active release baseline (`v6.0` / `v7.0`), snapping comment/blank-line offsets, rejecting out-of-scope paths, and salvaging complete structured records from truncated outputs.
  - High-risk candidates undergo isolated verification in a fresh session specifically auditing hidden C++ null checks, mutex guards, and caller reachability. Surviving findings are re-ranked using **server-over-`/client/` priority**, **soft file-repeat decay (`-0.03 × rep`)**, **primary-surface priority**, and **±3-line cross-wave deduplication**.

### 3. Commit Provenance & Tarball `.git` Hydration
> Modules: [arkhound/infra/git_archaeology/](arkhound/infra/git_archaeology) · [l2_l3_explorer.py](arkhound/infra/l2_l3_explorer.py) · [adapters/](arkhound/adapters)

- **$O(\log k)$ Semantic Git Bisect**: Given a grounded L1 coordinate and root-cause predicate, bisects Git history across file renames and function symbol anchors to pinpoint the introducing commit (L2), pairing PR merges with author commits and supporting unlimited `+5` progressive L2/L3 exploration rounds.
- **Zero-Pollution `.git` Hydration for Full `tar.gz` Archives**: For official gitless OpenHarmony source tarballs, triggering L2 bisect or PR-Delta automatically runs `git clone --no-checkout` into a shared `.arkhound_git_cache/<repo>` without touching the extracted source tree—also triggerable manually from the console or global chat.
- **Advisory Deduplication, Capability Chains & Sanitized Delivery**: Produces native bilingual Chinese/English reports with per-workspace caching, backed by `AdvisoryMirror` deduplication, `TrustChainAnalyzer` cross-repo capability chaining, `PortfolioOptimizer` selection, and `PIISanitizer` zero-leak ZIP packaging.

---

## Three Task Modes

ArkHound streamlines white-box auditing and arena operations into three ready-to-run task modes, launchable directly from the console's **New Combat Task** dialog or natural-language chat:

| Task Mode | Best For | How to Launch | Core Execution Workflow |
| --- | --- | --- | --- |
| **1. Quick Start (`prompt`)** | Ad-hoc investigations & natural-language dispatch | One plain-language prompt box—zero extra fields | Automatically parses intent, matches the target repository, subdirectory, or challenge ID, and starts auditing immediately (e.g., *"Hunt concurrency races and null derefs in `multimedia_audio_framework`"* or *"Solve `#154 ecmascript/containers` with manual submission"*) |
| **2. 0day Mining (`0day`)** | Deep unknown-vulnerability hunting & release diffs | Pick a repository (optional subdirectory; defaults to full repo) | Runs the complete 5-layer zero-token dissector → tiered cross-function deep audit → isolated guard verification, with PR-Delta diff scoping, bounded variant expansion, and one-click **Continue Exploring L1 (+10)** deep passes |
| **3. Nday Contest (`nday`)** | Timed OpenHarmony CTF tracks & baseline attribution | Auto-matches challenge ID from repo/subdir or launches from **Contest Ops** | Grounds coordinates against `v6.0 / v7.0` release tags with precision re-ranking; supports **Manual** and **Auto** submission (automatically waiting through cooldowns and resuming), progressive **L1 → L2 → L3** delivery, and unlimited **`+5`** L2/L3 expansion rounds |

---

## System Architecture Blueprint

<div align="center">
  <img src="docs/assets/arkhound_concept_en.svg" alt="ArkHound v1.0.0 OpenHarmony Architecture Blueprint" width="100%">
</div>

---

## Operations Console

ArkHound ships with an integrated **FastAPI + React 19 + Tailwind** Operations Console featuring **7 modules** and built-in **Chinese / English UI switching** (while retaining full headless CLI support):

| Overview · Live Telemetry & Leaderboard | Global Commander Chat · 14 Native Control Tools |
| :---: | :---: |
| <img src="docs/assets/screenshots/overview.png" alt="Operations Overview" width="100%"> | <img src="docs/assets/screenshots/chat.png" alt="Global Commander Chat" width="100%"> |

| Task War Room · Lead Auditor & `+10` Re-Explore | Findings & Delivery · Verify, Bisect & Sanitized ZIP |
| :---: | :---: |
| <img src="docs/assets/screenshots/warroom.png" alt="Task War Room" width="100%"> | <img src="docs/assets/screenshots/findings.png" alt="Findings Workbench" width="100%"> |

| Repository Assets · Multi-Version & `.git` Hydration | System Settings · Unified / Per-Tier Model Routing |
| :---: | :---: |
| <img src="docs/assets/screenshots/repos.png" alt="Repository Assets" width="100%"> | <img src="docs/assets/screenshots/settings.png" alt="System Settings" width="100%"> |

- **Overview**: Active runs, surviving findings, node coverage, spend telemetry, live contest rankings, challenge solve matrix, and score progression charts.
- **Global Commander Chat**: Equipped with **14 native console tools** to inspect overall status, launch/stop/continue/archive/delete any `#N` task, query findings across tasks, trigger isolated verification and L2/L3 bisect, read local source files, switch source roots, hydrate `.git` caches, and update model/budget settings—with pinned multi-thread chats, SSE live thinking/tool cards, and full GFM Markdown rendering.
- **Task Center & War Rooms**: Unified `#1..#N` task numbering; each war room offers a real-time thinking main session, split progress vs. debrief/submission views (progressive L1 → L2 → L3 delivery, unlimited `+5` L2/L3 expansion, `+10` L1 continuation), surface node explorer, and JSONL trace replay.
- **Contest Ops**: Live platform challenge sync, manual submission and auto-submission (automatically resuming after cooldowns), and human approval gates.
- **Repository Assets**: Free switching across multiple OpenHarmony v6.0 / v7.0 source roots, automatic parsing of full `tar.gz` trees, manual repo add/remove, and one-click `.git` history hydration.
- **Findings & Delivery**: Cross-task "All Tasks" aggregation or reverse `#N` task picker, bilingual findings view, re-verification, advisory check, L2 commit bisect, Markdown export, and PII-sanitized ZIP bundles.
- **System Settings**: Unified one-model-for-all-tiers or per-tier independent routing, automatic model discovery, live connectivity ping, and `0600` local `.env` credential management.

---

## Representative Benchmark Results

Evaluated on the official **OpenHarmony `v6.0` baseline** using **`ArkHound v1.0.0` + `GLM-5.3-Flash`** with **zero repository-specific rules**:

| Target Repository / Submodule (OpenHarmony v6.0) | Archetype | Audited Nodes | Duration | Nominal Cost | Symbol Peek Hit | Grounded Coordinate (L1) | **Rank** |
| --- | --- | ---: | ---: | ---: | ---: | --- | :---: |
| **`#146 ecmascript/regexp`** | `ENGINE_SUBDIR` | `22 / 22` | `11.0 min` | `$0.127` | `80.0%` | `ecmascript/regexp/regexp_parser.cpp:955` | **#1** |
| **`#141 multimedia_audio_framework`** | `SA_IPC` + Lock-Delta | `30 / 844` | `10.6 min` | `$0.142` | **`90.9%`** | `services/audio_service/server/src/audio_service.cpp:1420` | **#2** |
| **`#154 ecmascript/containers`** | `ENGINE_SUBDIR` | `40 / 55` | `13.4 min` | `$0.183` | — | `ecmascript/containers/containers_vector.cpp:673` | **#3** (Live Hit) |
| **`#151 Sensors_medical_sensor`** | `SA_IPC` + Native SDK | `25 / 25` | **`5.7 min`** | **`$0.063`** | **`100.0%`** | `interfaces/native/src/medical_native_impl.cpp:73` | **#6** |

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/jatopos/ArkHound.git
cd ArkHound

python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

# Headless CLI core only
pip install -e .
# Full installation (CLI + Web Operations Console)
pip install -e ".[web]"
```

### 2. Configure Models & Source Baseline

```bash
cp config.example.yaml config.yaml
```

Create a local `.env` file in your workspace (strictly gitignored—never commit secrets):

```env
# Anthropic-compatible endpoint (e.g., GLM-5.3-Flash / Claude)
GLM_API_KEY="your-api-key"
# Or OpenAI-compatible endpoint (e.g., DeepSeek / OpenAI / vLLM)
# DEEPSEEK_API_KEY="sk-..."

# Optional: competition platform session
HARMONY_CTF_BASE_URL="https://thuctf.tsinghua.edu.cn/harmonyctf/"
HARMONY_CTF_COOKIE_JAR="~/.cache/harmony_ctf_platform/agent.cookies"
```

Set `ohos_source_root` and `sepolicy_root` in `config.yaml` (or configure them visually under **Repository Assets** and **System Settings** once the console is running).

### 3. Launch the Web Operations Console

```bash
cd frontend && pnpm install && pnpm build && cd ..
arkhound -c config.yaml ui --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` in your browser (click `中文 / EN` in the top-right bar to switch UI language at any time).

### 4. Run Unit Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## CLI Reference

```bash
# 1) Zero-token OHOS surface dissection
arkhound -c config.yaml map --repo account_os_account

# 2) PR-Delta diff scoping (auto-hydrates .git cache if missing)
arkhound -c config.yaml pr-delta --repo account_os_account --base OpenHarmony-7.0-Release --head HEAD

# 3) White-box audit loop (0day deep mode / onsite fast mode / +10 re-exploration)
arkhound -c config.yaml audit --repo account_os_account --mode onsite --max-nodes 30 --concurrency 2
arkhound -c config.yaml audit --repo account_os_account --mode onsite --target-new-findings 10 --reexplore-covered

# 4) Platform status & single/full-arena orchestration (manual by default; add --live for auto-submit with cooldown resume)
arkhound -c config.yaml platform whoami
arkhound -c config.yaml platform games
arkhound -c config.yaml compete --game-id 2 --challenge-id 141 --repo multimedia_audio_framework --max-nodes 30 --concurrency 2
arkhound -c config.yaml compete-all --game-id 2 --max-nodes 40 --concurrency 2 --live

# 5) Standalone Semantic Git Bisect for introducing commit (Level 2)
arkhound -c config.yaml bisect \
  --repo multimedia_audio_framework \
  --file-path services/audio_service/server/src/audio_service.cpp \
  --line 1420 \
  --predicate "Unlocked increment of non-atomic stream counter racing with locked decrement"

# 6) Capability chains, top-3 per-repo portfolio, PII-sanitized export & single-file HTML dashboard
arkhound -c config.yaml portfolio --max-per-repo 3
arkhound -c config.yaml sanitize -o ./exports
arkhound -c config.yaml stats --benchmark ./nday_ground_truth.json -o ./stats_report.md --html ./dashboard.html

# 7) Launch the interactive Web Operations Console
arkhound -c config.yaml ui --host 127.0.0.1 --port 8765
```

---

## Project Structure

```text
ArkHound/
├── README.md                           # Simplified Chinese README (default)
├── README.en.md                        # English README
├── docs/assets/
│   ├── arkhound_icon.svg               # Celadon Slate geometric brand icon
│   ├── arkhound_hero.svg               # Concept banner (ZH / _en.svg EN)
│   ├── arkhound_concept.svg            # Architecture blueprint (ZH / _en.svg EN)
│   └── screenshots/                    # Sanitized operations console previews
├── arkhound/
│   ├── cli.py                          # Unified CLI entrypoint
│   ├── config.py                       # Typed config, tiered routing, .env & shared .git cache resolver
│   ├── infra/
│   │   ├── trust_slam/                 # 5-layer zero-token OHOS dissector (SELinux / IPC / IDL / Sink / ArkVM / Git-Heat)
│   │   ├── git_archaeology/
│   │   │   ├── sem_bisect.py           # O(log k) semantic bisect & bidirectional baseline/upstream check
│   │   │   ├── git_hydrator.py         # Auto/manual --no-checkout .git cache hydration for full tar.gz archives
│   │   │   └── advisory_mirror.py      # Local security advisory index & duplicate-finding gate
│   │   ├── l2_l3_explorer.py           # Unlimited +5 progressive L2 / L3 exploration engine
│   │   └── skills/                     # Distilled OpenHarmony domain audit cards
│   ├── harness/
│   │   ├── model_router.py             # Tiered router (Anthropic/OpenAI native tools, KV cache, thinking, 429 pacing)
│   │   ├── runner.py                   # Native parallel tool-call loop, JSON recovery & JSONL trace logging
│   │   ├── tools.py                    # Read-only C++ inspection toolbox (with inline symbol preview)
│   │   └── patterns/audit_patterns.py  # Screen / deep audit / isolated verification / bisect / CWE / patch templates
│   ├── controller/
│   │   ├── state_db.py                 # SQLite WAL state store (surface nodes, verified observations, findings, telemetry)
│   │   ├── observer.py                 # Release-tag coordinate gate & truncated JSON salvage
│   │   ├── scheduler.py                # Async worker pool, same-file cooldown decay & +10 deep continuation
│   │   ├── competition_mode.py         # Timed multi-track orchestration, precision re-ranking, lazy L2 & cooldown resume
│   │   ├── variant_hunter.py           # Bounded sibling/twin variant expansion
│   │   ├── impact_graph.py             # Cross-repo capability chains & per-repo Top-3 portfolio optimizer
│   │   └── watchdog.py                 # Crash-recovery supervisor
│   ├── adapters/
│   │   ├── platform_client.py          # Arena client (cookies, X25519+AES-GCM, rate/lock guardrails)
│   │   └── report_packager.py          # Report generator & zero-leak PII-sanitized ZIP packager
│   ├── web/                            # FastAPI Operations Console backend (global chat / war room / i18n)
│   └── eval/                           # Benchmark evaluator & single-file HTML telemetry dashboard
├── frontend/                           # React 19 + TypeScript + Tailwind v4 Operations Console frontend
├── tests/                              # 16 end-to-end automated unit tests
├── config.example.yaml                 # Configuration template
└── pyproject.toml
```

---

## Compliance & Responsible Use

ArkHound is designed strictly for **authorized OpenHarmony white-box source code auditing, static privilege-boundary analysis, Git history provenance research, false-positive filtering, and defensive patch engineering**. It does not include automated exploit payload generation or offensive execution components against unauthorized targets. Please use strictly within authorized open-source security reviews, academic research, and compliant competitions.

---

## References

- https://github.com/RuoJi6/ARTEX
- https://github.com/oritera/Cairn
- https://github.com/Rabbit0007/Rabbit
- https://github.com/microsoft/FreeHand
- https://github.com/N1nEmAn/sapper-v2
- https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash
- https://github.com/Yean-Sec/StrikeAgent_Coder-Flash
- https://github.com/Ernket/CodeScan-Artex
- https://github.com/can1357/oh-my-pi
