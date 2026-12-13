<div align="center">

<p>
  <img src="docs/assets/arkhound_icon.svg" alt="ArkHound Icon" width="116" height="116">
</p>

# ArkHound

**面向 OpenHarmony C/C++ 系统源码的控制论驱动白盒安全审计、Active SLAM 信任边界测绘与 Git 语义考古 Agent 框架**

*Cybernetic OpenHarmony Source Auditing · Active SLAM Coverage (∀) × Grounded Evidence Ledger (∃) · Minimal-Intrusion Harness*

<p>
  <a href="https://github.com/jatopos/ArkHound"><img src="https://img.shields.io/badge/version-v0.9.1-14b8a6?style=flat-square" alt="Version"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://gitcode.com/openharmony"><img src="https://img.shields.io/badge/OpenHarmony-v6.0%20%7C%20v7.0-0ea5e9?style=flat-square" alt="OpenHarmony"></a>
  <img src="https://img.shields.io/badge/tools-Anthropic%20%26%20OpenAI%20Native-f59e0b?style=flat-square" alt="Native Tools">
  <img src="https://img.shields.io/badge/tests-5%2F5%20passing-10b981?style=flat-square" alt="Tests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="License"></a>
</p>

<p>
  <a href="#设计哲学与演进脉络">设计哲学</a> ·
  <a href="#系统架构详图">系统架构</a> ·
  <a href="#端到端闭环流程">闭环流程</a> ·
  <a href="#核心能力">核心能力</a> ·
  <a href="#消融实验与实测数据">消融实测</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#cli-命令参考">CLI 参考</a>
</p>

<p>
  <img src="docs/assets/arkhound_hero.svg" alt="ArkHound Cybernetic Concept Banner" width="100%">
</p>

</div>

---

## 为什么是 ArkHound？

传统的“单黑板 / 固定流水线”安全 Agent 在面对千万行级 OpenHarmony C/C++ 系统代码仓时，普遍会陷入三个结构性瓶颈：

1. **黑板上下文膨胀与摘要失真**：探索轨迹越长，共享状态越臃肿；早期一句话摘要（如“该接口安全”）会污染后续推理，抹杀未验证路径。
2. **达成型搜索（∃）与完备覆盖（∀）的底层冲突**：OS 源码审计不是“找到一个入口即停机”，而是要对 SELinux 暴露面、IPC Stub、IDL 服务、原生内存 Sink 与运行时引擎做到**可度量、可收敛、无盲区**的覆盖探索。
3. **过度侵入损害模型原生能力**：堆砌僵硬的仓库特化规则与冗长提示词，反而绑住前沿大模型的跨函数推理本能。

**ArkHound** 从控制论（Cybernetics）与“少于无（Less Than Nothing）”出发，**不写一行仓库特化规则**，而是把全部工程重心收敛到 **Information（精准的静态地形与工具反馈）+ Feedback（确定性校验与预算闭环）** 上。

---

## 设计哲学与演进脉络

ArkHound 在白盒 OS 源码审计与限时评测场景下，吸收并重构了以下前沿 AI 安全框架的核心思想：

| 思想来源 | 借鉴的核心原则 | ArkHound `v0.9.1` 的白盒工程落地 |
| --- | --- | --- |
| **[CyberRadix / Cairn](https://github.com/oritera/Cairn)** & **[ARTEX](https://github.com/RuoJi6/ARTEX)** | 控制论闭环 + 区分覆盖图（∀）与探索轨迹（∃） | SQLite WAL 双账本显式分离 `surface_nodes (∀)` 与 `evidence_ledger (∃)`；**Active SLAM 按文件前沿多样性衰减**（`-6.0 × file_seen`）消除模板文件饿死效应 |
| **[FreeHand](https://github.com/microsoft/FreeHand)** & **ChainReactor (*Less Than Nothing*)** | 极简非侵入 Harness，把控制权交还给模型 | ~200 词短系统指令、3–6× 原生并行工具调用、模型自管理上下文压缩（`prune_context`）、实时 `[METER]` 预算与剩余轮次反馈、1 轮 JSON 畸形自修复 |
| **[Rabbit](https://github.com/Rabbit0007/Rabbit)** & **[CodeScan-Artex](https://github.com/Ernket/CodeScan-Artex)** | 无偏见独立审查与结构化回写 | **Tier-3 冷启动对抗式证伪器（Cold-Start Falsifier）**：零历史对话上下文，主动证伪优先（`SURVIVED` / `KILLED_FP` / `NEEDS_CONTEXT`），结合源码基线强制校验防幻觉 |
| **[oh-my-pi](https://github.com/can1357/oh-my-pi)** | IDE 级源码工具体验与鲁棒运行时 | **IDE Peek 风格 `find_definition`**：支持 C++ 模板限定符与头文件类内内联成员函数解析，一步返回 ≤16 行函数体预览（命中率 `30% → 80%–100%`） |
| **[sapper-v2](https://github.com/N1nEmAn/sapper-v2)** & **[StrikeAgent](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash)** | 限时多轨竞赛编排与分层模型经济 | **VOI-Router** 四级分层路由（Tier 0 静态 → Tier 1 批筛 → Tier 2 深审 → Tier 3 反证）+ **`compete-all` 零人工竞赛编排器**（ROI 排序、懒加载 L2、风控/冷却护栏） |

---

## 系统架构详图

<div align="center">
  <img src="docs/assets/arkhound_concept.svg" alt="ArkHound v0.9.1 Technical Architecture Blueprint" width="100%">
</div>

---

## 端到端闭环流程

```mermaid
flowchart LR
    subgraph T0["Tier 0 · 0 Token 静态制图 (OH-TrustSLAM)"]
        A1["SELinux + SA Profile<br/>typeattribute 展开"] --> A5["Surface Nodes<br/>SQLite WAL (∀)"]
        A2["IPC Stub / IDL / C-Table<br/>1-Hop Service 鉴权 + Privilege Delta"] --> A5
        A3["Native Sink + Lock-Delta<br/>非对称锁 / 未判空分配 / sptr"] --> A5
        A4["Engine Cohesive Windows<br/>100% 函数对齐 + 重叠合并"] --> A5
        A6["Pre-Baseline Git-Heat<br/>blob:none 兼容 + 克制 L4b 回退"] --> A5
    end

    subgraph CTRL["控制论调度与极简执行环 (VOI-Router + FreeHand)"]
        A5 --> B1["Active SLAM 前沿队列<br/>按文件多样性衰减 + 模块前缀亲和"]
        B1 -->|"短薄非异常 SA_IPC"| B2["Tier 1 · Batch Triage<br/>5 合 1 零工具快速筛除"]
        B2 -->|"CLEAN"| DONE1(("AUDITED_CLEAN"))
        B2 -->|"SUSPECT"| B3["Tier 2 · Deep Audit<br/>原生并行工具 + IDE Peek + KV 缓存"]
        B1 -->|"高风险 / Engine 窗口"| B3
        B3 --> B4["Observer 确定性落盘校验<br/>基线 file:line 强校验 + 截断抢救"]
        B4 -->|"conf >= 0.50"| B5["Tier 3 · Cold-Start Falsifier<br/>零上下文独立证伪"]
        B5 -->|"KILLED_FP"| DONE2(("误报拦截"))
    end

    subgraph OUT["精准排序 · 语义考古 · 全自动竞赛/治理输出"]
        B5 -->|"SURVIVED"| C1["Onsite Precision Re-Ranker<br/>软衰减 + Server/Client 边界 + 跨波去重"]
        C1 --> C2["Level 1 定位提交<br/>X25519 + AES-GCM"]
        C2 -->|"命中 Track"| C3["Lazy SemBisect-Blame<br/>O(log k) 语义二分 <= baseline_ref"]
        C3 --> C4["Level 2 Commit + Level 3 CWE<br/>trackId 绑定提交"]
        C1 --> C5["TrustChainAnalyzer + Top-3 组合<br/>PII 脱敏打包 + 单文件 HTML 看板"]
    end
```

---

## 核心能力

### 1. `OH-TrustSLAM` 五层零 Token 静态测绘（[infra/trust_slam/](arkhound/infra/trust_slam)）
- **Layer 1 · SELinux 与 SA 画像**：自动解析 `sepolicy/*.te`（含 `typeattribute` 属性递归展开）、`service_contexts` 与 `sa_profile/*.json`，判定哪些 SA 可由非特权 `normal_hap` / `shell` 触达。
- **Layer 2 · IPC Stub / IDL RPC / C 派发表**：支持 `OnRemoteRequest` 虚函数映射、OpenHarmony 6.0/7.0 `.idl` 服务端 RPC 及 C 结构体派发表，并执行 **Stub → Service 1-Hop 跨文件鉴权追踪**，精准识别 **鉴权前 `MessageParcel::Read*` 反序列化面** 与 **同 Stub 权限落差（Privilege Delta）**。
- **Layer 3 · 原生内存 Sink 与 Lock-Delta 并发检测**：自动捕获非对称加锁变更（自动排除 `std::atomic`）、未判空 `new (std::nothrow)` / `malloc` 解引用、`OHOS::sptr` 手动 `delete`、临时 `.c_str()` 悬垂指针、异步回调裸 `this` 捕获及 `DSoftBus` / 媒体解析面。
- **Layer 4 · 运行时引擎 100% 函数对齐窗口**：面向 `arkcompiler_ets_runtime` 等语言/渲染引擎，按函数边界切分连贯上下文窗口，自动合并重叠 `NATIVE_SINK` 信号（避免重复审计）并修正自声明递归误判。
- **Layer 4b · `blob:none` 安全 Git-Heat 与 PR-Delta**：使用 `--no-renames` + `GIT_TERMINAL_PROMPT=0` + 进程内缓存，在无 blob 浅克隆仓库上耗时从 **>120s 降至 0.14s（>850× 加速）**；回退规模随主节点数自适应收敛且不与主节点重复叠加热度。

### 2. `VOI-Router` + `FreeHand` 极简非侵入运行时（[harness/](arkhound/harness)）
- **双协议原生并行工具调用**：同时原生支持 **Anthropic Messages API**（Claude / BigModel GLM 等，完整转换 `tools` / `tool_use` / `tool_result` 与交替角色合并）与 **OpenAI-Compatible API**（DeepSeek / OpenAI / vLLM），单轮并行发起 3–6 次代码查证。
- **滚动多轮 KV 缓存 + 推理模式控制**：自动为 `system` 前缀与最新 `user` 轮次追加 Anthropic `ephemeral` 缓存断点；提供通用 `thinking: auto | enabled | disabled | hybrid` 控制（支持工具采集轮关闭思考保高速、最终研判轮按需开启深度思考）。
- **自适应限速与容错**：内置全局请求微错峰与 HTTP `429/503/529` 共享退避重试，HTTP `401/402/403` 欠费/鉴权异常快速止损保留 `UNVISITED` 断点。
- **IDE 级只读 C++ 工具箱（[tools.py](arkhound/harness/tools.py)）**：`find_definition` 支持模板限定符与头文件类内内联成员函数回退解析，并直接返回 ≤16 行带行号的函数体预览；配合 `read_lines`、`search_code`、`find_callers`、`find_files`、`git_blame_line`、`prune_context` 构建完整只读沙箱。

### 3. 控制论调度、冷启动证伪与精准排序（[controller/](arkhound/controller)）
- **Active SLAM 按文件前沿多样性衰减**：在有界节点预算下对同文件重复节点施加 `-6.0 × file_seen` 衰减，防止单个模板化 Stub 文件耗尽预算而饿死周边核心解析/加密逻辑。
- **确定性 `Observer` 门禁**：强制校验每条 `file:line` 存在于基线源码且不越界子目录，自动修正注释/空行/单行 `if (...) {` 偏移，并在 `max_tokens` 截断时无损抢救已完成 JSON 片段。
- **独立冷启动证伪 + 精准重排**：现场模式过滤 `< 0.50` 低置信度草稿后送入零上下文 Tier-3 证伪器；重排器采用 **软文件重复衰减（`-0.03 × rep`）**、**Server 优先于 `/client/` 客户端代理**、**主信任边界节点优先于 `HOT_SVC` 回退节点** 及 **跨波次 `file:line` 去重（±3 行）**。

### 4. `SemBisect-Blame` 双向 Git 语义考古与全自动竞赛编排
- **懒加载 $O(\log k)$ 语义二分（[sem_bisect.py](arkhound/infra/git_archaeology/sem_bisect.py)）**：仅在 Level 1 命中真实 Track 后按需触发；支持改名追踪、符号锚定抗行号漂移、`blob:none` 仓库防挂死，并正向复用至 `release_tag..upstream_ref` 及离线安全公告镜像（[advisory_mirror.py](arkhound/infra/git_archaeology/advisory_mirror.py)）防止撞洞。
- **0 人工竞赛全自动编排（[competition_mode.py](arkhound/controller/competition_mode.py) & [platform_client.py](arkhound/adapters/platform_client.py)）**：原生支持官方 Cookie 鉴权、X25519 + SHA-256 + AES-GCM 载荷加密、按 `未解 Track / 文件数` ROI 自动排程、严格 `trackId` 绑定（`L1 → Lazy L2 → L3`）及冷却/锁题/Trap 防护。
- **跨仓能力链、PII 脱敏与单文件 HTML 看板**：`TrustChainAnalyzer` 发现跨仓多跳组合、`PortfolioOptimizer` 优选每仓 Top-3、`PIISanitizer` 零泄露门禁、`arkhound stats --html` 一键输出暗色路演可视化面板。

---

## 消融实验与实测数据

ArkHound 严格遵循 **“一切改动必须经过受控 A/B 对比，无效或负优化立即回退”** 的工程纪律：

### 1. 关键架构迭代的受控 A/B 消融记录

| 版本 | 改动内容 | 受控对比结果 | 决策 |
| --- | --- | --- | :---: |
| `v0.5.1` | `git_heat` 增加 `--no-renames` + `GIT_TERMINAL_PROMPT=0` | `blob:none` 浅克隆耗时 **`>120s → 0.14s`（>850× 加速）** | **保留** |
| `v0.6.0` | 盲目跨文件轮询 → 零 Token **软文件重复衰减（`-0.03·rep`）** | 5 题 Top-5 召回率 **`60% (3/5) → 100% (5/5)`**，均值排名 **`5.0 → 2.6`** | **保留** |
| `v0.6.0` | 强化 `NATIVE_SINK` 冷启动反证提示 | `#142` 同 55 节点：耗时 **`-24.2%`**，`SURVIVED` 噪声 **`-39.0%`**，误报拦截 **`+325%`** | **保留** |
| `v0.7.0` | 提高现场轮次上限（`6/5 → 10/8`） | `#139` 耗时 `+68%`、成本 `+87%`、命中 Track 增幅 **`0`** | **已回退** |
| `v0.8.0` | 去除 Repo-Wide Hunters 与仓库特化规则 | 8 场实测 `0/8` 命中且单题多花 `~90s / $0.20`；净删 `595` 行回归通用 | **已移除** |
| `v0.8.4` | Anthropic 可控 `thinking="disabled"` + 现场 `<0.50` 反证过滤 | `GLM-5.3-Flash` 平均延迟 **`39.9s → 8.4s`（4.5× 提速）**，输出 Token **`-73%`** | **保留** |
| `v0.8.5` | Anthropic 滚动多轮 KV 缓存 + `ENGINE_SUBDIR/NATIVE_SINK` 重叠合并 | `#146` 节点 `25 → 22`，输入 Token **`-15.4%`**，输出 **`-24.7%`**，成本 **`-15.0%`** | **保留** |
| `v0.8.6` | `find_definition` 类内内联解析 + 16 行 IDE Peek 预览 | `#146` 工具命中率 **`30.0% → 80.0%`**，误报拦截 **`+71%`** | **保留** |
| `v0.9.0` | 克制 Layer 4b 回退 + 重启 `SA_IPC` 批筛 + `HOT_SVC` 排序折减 | `#151 (69f182c)` 耗时 **`-42.7%`（597s → 342s）**，成本 **`-53.9%`（`$0.136 → $0.063`）**，命中排名 **`#17 → #6`（+11 名）** | **保留** |
| `v0.9.1` | 信任边界服务端加分排除 `/client/` 目录 | `#141` 命中排名 **`#3 → #2`**（仅次于同文件相邻孪生无锁缺陷） | **保留** |

### 2. `v0.9.1` + `GLM-5.3-Flash` 跨题型代表性实测（零仓库特化）

| 赛题（OpenHarmony v6.0 基准） | 架构类型 | 审计节点 | 总耗时 | 名义成本 | `find_definition` 命中 | 命中目标 | **最终排名** |
| --- | --- | ---: | ---: | ---: | ---: | --- | :---: |
| **`#146 ecmascript/regexp`** | `ENGINE_SUBDIR` | `22 / 22` | `11.0 min` | `$0.127` | `80.0%` | `ecmascript/regexp/regexp_parser.cpp:955` | **#1** |
| **`#141 multimedia_audio_framework`** | `SA_IPC` + Lock-Delta | `30 / 844` | `10.6 min` | `$0.142` | **`90.9%`** | `services/audio_service/server/src/audio_service.cpp:1420` | **#2** |
| **`#154 ecmascript/containers`** | `ENGINE_SUBDIR` | `40 / 55` | `13.4 min` | `$0.183` | — | `ecmascript/containers/containers_vector.cpp:673` | **#3**（Live 命中） |
| **`#151 Sensors_medical_sensor`**（`69f182c`） | `SA_IPC` + Native SDK | `25 / 25` | **`5.7 min`** | **`$0.063`** | **`100.0%`** | `interfaces/native/src/medical_native_impl.cpp:73` | **#6** |

---

## 快速开始

### 1. 安装环境

```bash
git clone https://github.com/jatopos/ArkHound.git
cd ArkHound

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e .
```

### 2. 配置模型与密钥

```bash
cp config.example.yaml config.yaml
```

在项目根目录创建 `.env`（已被 `.gitignore` 严格忽略，绝不入库）：

```env
# Anthropic 协议兼容模型（如 GLM-5.3-Flash / Claude）
GLM_API_KEY="your-api-key"
# 或 OpenAI 兼容模型（如 DeepSeek / OpenAI / vLLM）
# DEEPSEEK_API_KEY="sk-..."

# 可选：竞赛平台配置
HARMONY_CTF_BASE_URL="https://thuctf.tsinghua.edu.cn/harmonyctf/"
HARMONY_CTF_COOKIE_JAR="~/.cache/harmony_ctf_platform/agent.cookies"
```

编辑 `config.yaml` 指定 `ohos_source_root` 与 `sepolicy_root` 指向本地干净的 OpenHarmony 源码基线目录。

### 3. 验证单元测试

```bash
python -m unittest discover -s tests -v
```

---

## CLI 命令参考

```bash
# 1) 零 Token 静态测绘（OH-TrustSLAM）
arkhound -c config.yaml map --repo account_os_account

# 2) PR-Delta 增量 CI 信任边界差分（含 1-Hop ServiceImpl 变更追踪）
arkhound -c config.yaml pr-delta --repo account_os_account --base OpenHarmony-7.0-Release --head HEAD

# 3) 通用白盒审计主循环（0day 深度模式 / onsite 高速模式）
arkhound -c config.yaml audit --repo account_os_account --mode onsite --max-nodes 30 --concurrency 2

# 4) 竞赛平台登录、状态查询与单题全自动评测（默认 dry-run；加 --live 正式加密提交）
arkhound -c config.yaml platform whoami
arkhound -c config.yaml platform games
arkhound -c config.yaml compete --game-id 2 --challenge-id 141 --repo multimedia_audio_framework --max-nodes 30 --concurrency 2
arkhound -c config.yaml compete --game-id 2 --challenge-id 141 --repo multimedia_audio_framework --max-nodes 30 --concurrency 2 --live

# 5) 整场 0 人工全自动竞赛模式（自动拉取未解题、按 ROI 排序、自动推导源码/Git 基线并提交 L1->L2->L3）
arkhound -c config.yaml compete-all --game-id 2 --max-nodes 40 --concurrency 2 --live

# 6) 独立运行 O(log k) SemBisect-Blame 追溯漏洞引入 Commit（Level 2）
arkhound -c config.yaml bisect \
  --repo multimedia_audio_framework \
  --file-path services/audio_service/server/src/audio_service.cpp \
  --line 1420 \
  --predicate "Unlocked increment of non-atomic stream counter racing with locked decrement"

# 7) 跨仓能力链分析、每仓 Top-3 优选、PII 脱敏打包与单文件 HTML 路演看板
arkhound -c config.yaml portfolio --max-per-repo 3
arkhound -c config.yaml sanitize -o ./exports
arkhound -c config.yaml stats --benchmark ./nday_ground_truth.json -o ./stats_report.md --html ./dashboard.html

# 8) 启动 Cybernetic Observatory 交互式 Web 控制台（feat/web-ui 分支）
pip install -e ".[web]"
cd frontend && pnpm install && pnpm build && cd ..
arkhound -c config.yaml ui --host 127.0.0.1 --port 8765
```

---

## 项目结构

```text
ArkHound/
├── docs/assets/
│   ├── arkhound_icon.svg               # 品牌几何图标（Cybernetic Hound × Active SLAM）
│   ├── arkhound_hero.svg               # 暗色概念主图（SLAM ∀ → Audit ∃ → Falsify → Bisect）
│   └── arkhound_concept.svg            # v0.9.1 四层工程架构详图
├── arkhound/
│   ├── cli.py                          # 统一命令行入口（map / audit / compete / compete-all / bisect / stats）
│   ├── config.py                       # 强类型配置与 .env 加载（支持 thinking 模式与多 Tier 路由）
│   ├── infra/
│   │   ├── trust_slam/                 # Tier 0 零 Token 五层静态制图
│   │   │   ├── cartographer.py         # 主测绘器（重叠合并 + 克制 Layer 4b 回退 + PR-Delta）
│   │   │   ├── selinux_parser.py       # SELinux typeattribute 递归展开
│   │   │   ├── ipc_stub_parser.py      # SA/IPC Stub + C 派发表 + Pre-Auth & Privilege Delta
│   │   │   ├── idl_parser.py           # OpenHarmony 6.0/7.0 IDL 服务端 RPC 映射
│   │   │   ├── service_resolver.py     # Stub -> ServiceImpl 1-Hop 鉴权解析
│   │   │   ├── native_sink_parser.py   # 内存/生命周期/sptr/Lock-Delta 并发静态检测
│   │   │   ├── net_media_parser.py     # DSoftBus 网络与多媒体解析面提取
│   │   │   ├── engine_parser.py        # VM/引擎 100% 函数对齐窗口切分
│   │   │   └── git_heat.py             # blob:none 安全的基线前变更热度统计
│   │   ├── git_archaeology/
│   │   │   ├── sem_bisect.py           # O(log k) 语义二分与双向基线/上游溯源
│   │   │   └── advisory_mirror.py      # 本地安全公告索引与防撞洞门禁
│   │   └── skills/                     # OpenHarmony 蒸馏审计微卡片
│   ├── harness/
│   │   ├── model_router.py             # VOI-Router（Anthropic/OpenAI 原生工具、滚动缓存、hybrid 思考、429 节流）
│   │   ├── runner.py                   # FreeHand 极简并行工具循环、JSON 恢复与 JSONL 轨迹
│   │   ├── tools.py                    # 只读沙箱工具（含类内内联 + IDE Peek find_definition）
│   │   └── patterns/audit_patterns.py  # Triage / DeepAudit / Cold-Start Falsifier / SemBisect / CWE / Patch
│   ├── controller/
│   │   ├── state_db.py                 # SQLite WAL 双账本（surface_nodes + evidence_ledger + findings + telemetry）
│   │   ├── observer.py                 # 基线行号确定性校验、行号对齐与截断 JSON 抢救
│   │   ├── scheduler.py                # 异步持续调度池、Active SLAM 按文件多样性衰减与批筛
│   │   ├── competition_mode.py         # 限时多轨编排、精准重排、懒加载 L2 与跨波次去重
│   │   ├── variant_hunter.py           # 有界孪生/同类变体扩展
│   │   ├── impact_graph.py             # 跨仓能力链（TrustChainAnalyzer）与每仓 Top-3 优化
│   │   └── watchdog.py                 # 零策略进程崩溃自愈守护
│   ├── adapters/
│   │   ├── platform_client.py          # 官方竞赛后端客户端（Cookie、X25519+AES-GCM、风控/冷却护栏）
│   │   └── report_packager.py          # 报告打包与 PII 零泄露门禁
│   └── eval/
│       ├── ablation_eval.py            # Nday 指标评估器与 Markdown 报告生成
│       └── html_dashboard.py           # 零依赖单文件暗色 HTML 路演看板
├── tests/test_arkhound_core.py         # 核心子系统端到端单元测试套件
├── config.example.yaml                 # 配置模板
└── pyproject.toml
```

---

## 致谢与灵感来源

本项目的设计演进深受以下优秀开源项目与社区研究的启发：

- [oritera/Cairn](https://github.com/oritera/Cairn) · [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) · [Rabbit0007/Rabbit](https://github.com/Rabbit0007/Rabbit) · [Ernket/CodeScan-Artex](https://github.com/Ernket/CodeScan-Artex) — 状态空间探索图、覆盖建模与独立审查范式
- [microsoft/FreeHand](https://github.com/microsoft/FreeHand) · ChainReactor (*Less Than Nothing*) — 极简非侵入 Harness、控制论闭环与实时预算反馈
- [can1357/oh-my-pi](https://github.com/can1357/oh-my-pi) · [N1nEmAn/sapper-v2](https://github.com/N1nEmAn/sapper-v2) · [StrikeAgent AtkBrain](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash) / [Coder](https://github.com/Yean-Sec/StrikeAgent_Coder-Flash) — 面向工程与竞赛场景的高效 Agent 运行时与工具设计

---

## 合规与安全声明

ArkHound 定位于**授权场景下的 OpenHarmony 白盒源码安全审计、静态信任边界测绘、Git 历史语义溯源、防误报证伪与防御性补丁研究**。框架不包含自动化漏洞利用载荷生成或面向未授权目标的攻击执行组件，请严格在授权的开源代码安全审查、学术研究与合规赛事范围内使用。
