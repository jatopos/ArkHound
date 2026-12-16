<div align="center">

<p>
  <img src="docs/assets/arkhound_icon.svg" alt="ArkHound Icon" width="116" height="116">
</p>

# ArkHound

**面向 OpenHarmony C/C++ 系统源码的自主白盒安全审计、历史断代与实战指挥平台**

*Boundary Atlas · Split-Rail Ledger · Light-Rein Kernel · Cold-Bench Adjudication · Chrono-Bisect*

<p>
  <a href="https://github.com/jatopos/ArkHound"><img src="https://img.shields.io/badge/version-v0.9.1-14b8a6?style=flat-square" alt="Version"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://gitcode.com/openharmony"><img src="https://img.shields.io/badge/OpenHarmony-v6.0%20%7C%20v7.0-0ea5e9?style=flat-square" alt="OpenHarmony"></a>
  <img src="https://img.shields.io/badge/tools-Anthropic%20%26%20OpenAI%20Native-f59e0b?style=flat-square" alt="Native Tools">
  <img src="https://img.shields.io/badge/tests-16%2F16%20passing-10b981?style=flat-square" alt="Tests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="License"></a>
</p>

<p>
  <a href="#方舟猎迹理念体系">核心理念</a> ·
  <a href="#系统架构蓝图">系统架构</a> ·
  <a href="#端到端闭环流程">闭环流程</a> ·
  <a href="#核心能力矩阵">核心能力</a> ·
  <a href="#方舟实战控制台">实战控制台</a> ·
  <a href="#消融实验与实测数据">实测数据</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#参考项目">参考项目</a>
</p>

<p>
  <img src="docs/assets/arkhound_hero.svg" alt="ArkHound ArkTrace Concept Banner" width="100%">
</p>

</div>

---

## 为什么构建 ArkHound？

在面对千万行级 OpenHarmony C/C++ 系统源码（SystemAbility IPC 服务、IDL 接口、原生多媒体/网络驱动、方舟虚拟机运行时）时，通用对话式代码审计工具往往撞上三道硬墙：

1. **盲目撒网与上下文失真**：让模型直接面对海量目录，要么在无关样板代码上耗尽 Token，要么把早期片面判断揉进长对话历史，导致后续推理被先入为主地误导。
2. **定位飘移与“自证其罪”**：同一段对话既负责找洞又负责验收，极易产生行号幻觉、忽略上层鉴权或锁保护，把正常防御路径误判为高危漏洞。
3. **只停留在代码行，难以完成历史断代与工程交付**：真实系统安全治理与高强度对抗场景不仅要求精准给出缺陷触发行（L1），还要求回溯首次引入缺陷的历史提交（L2）、归因根本漏洞类型（L3）、防撞洞校验以及零隐私泄露的规范化交付。

针对上述问题，ArkHound 提出并落地了一套专属于操作系统级白盒源码审计的原创工程模型——**方舟猎迹（ArkTrace）**。

---

## 方舟猎迹理念体系

**ArkTrace（地形先行 · 双轨隔离 · 轻羁推理 · 疑罪从无 · 历史断代）** 将一次完整的操作系统源码狩猎拆解为五个环环相扣的原语：

### 1. 边界地形图（Boundary Atlas · 零 Token 静态勘界）
操作系统源码并非随机迷宫，而是由 **SELinux 暴露面、IPC/IDL 入口、原生内存/并发汇点与运行时引擎** 构成的确定性地形。大模型不应花昂贵算力在样板代码里“盲搜”，而是由静态勘界引擎先以 **0 Token** 绘制出带风险高程的边界地形图，再施加 **同源冷却衰减（Same-File Cooldown）** 防止单个模板文件耗尽预算。

### 2. 双轨事实账本（Split-Rail Ledger · 覆面轨 × 证据轨）
ArkHound 基于 SQLite WAL 在存储层将审计状态物理拆分为两条独立轨道：
- **覆面轨（Terrain Rail）**：只维护系统入口节点的勘探状态、优先级与断点进度，支持随时中断续跑、以及全部扫完后的排除已知点二次深挖（`+10`）；
- **证据轨（Evidence Rail）**：只以只追加（append-only）方式记录经过基线源码行号核验的原始事实与漏洞实体。

两条轨道互不污染：既能精确度量“还剩多少未勘探边界”，也能彻底杜绝旧摘要污染新推理。

### 3. 轻羁猎犬内核（Light-Rein Kernel · 梯级算力路由）
**不写一行针对特定仓库的硬编码特化规则**。ArkHound 以极简系统约束配合高信息密度只读代码勘查工具（单轮 3–6× 原生并行调用、类内内联符号直达预览、滚动前缀缓存、实时成本与剩余轮次反馈），并将算力按入口复杂度自动分流为 **零成本勘界 → 批量零工具初筛 → 深度跨函数追踪** 三个梯级，把推理资源集中在真正危险的信任边界上。

### 4. 隔离法庭证伪（Cold-Bench Adjudication · 疑罪从无）
任何初审阶段产出的候选漏洞都不能“自己证明自己”。所有候选必须先通过确定性 **基线锚点门禁（Observer）** 校验文件与行号真实存在，随后送入**零历史记忆的隔离证伪席（Cold-Bench）**——默认假设候选为误报，强制跨文件检索隐藏判空、锁保护、上层鉴权与调用可达性。只有“推翻失败”的真缺陷才会被标记为 `SURVIVED` 进入交付池。

### 5. 时空断代与历史补齐（Chrono-Bisect & Lazy `.git` Hydration）
定位缺陷位置（L1）只是起点。ArkHound 将历史溯源做成按需触发的**时空断代引擎**：
- 以 $O(\log k)$ 语义二分沿文件重命名链与函数符号锚点锁定首次引入缺陷的 Commit（L2），同时支持 PR Merge 与作者提交自动配对，以及无限轮次 `+5` 的 L2/L3 渐进探索；
- 针对官方发布的无 `.git` 全量 `tar.gz` 源码包，内置 **共享 `.arkhound_git_cache` 按需/手动 `.git` 历史补齐**（`git clone --no-checkout`，不污染原源码目录），让纯快照源码同样具备完整的历史断代与增量差分能力。

---

## 系统架构蓝图

<div align="center">
  <img src="docs/assets/arkhound_concept.svg" alt="ArkHound v0.9.1 ArkTrace Architecture Blueprint" width="100%">
</div>

---

## 端到端闭环流程

```mermaid
flowchart LR
    subgraph S0["Stage 0 · 边界地形图 (0 Token 静态勘界)"]
        A1["SELinux + SA 画像<br/>typeattribute 递归展开"] --> A5["覆面轨 surface_nodes<br/>SQLite WAL"]
        A2["IPC Stub / IDL / C 派发表<br/>1-Hop Service 鉴权 + 权限落差"] --> A5
        A3["原生内存汇点 + 非对称锁检测<br/>空指针 / sptr / 异步裸 this"] --> A5
        A4["运行时引擎函数对齐窗<br/>重叠合并 + 边界归集"] --> A5
        A6["基线前变更热度 & PR 增量差分<br/>浅克隆兼容 + 克制回退"] --> A5
    end

    subgraph S1["Stage 1–3 · 双轨调度 × 轻羁猎犬内核 × 隔离法庭证伪"]
        A5 --> B1["前沿调度队列<br/>同源冷却衰减 + 模块前缀亲和"]
        B1 -->|"短薄样板 IPC 入口"| B2["Tier 1 · 零工具批量初筛<br/>5 合 1 快速滤除安全封装"]
        B2 -->|"CLEAN"| DONE1(("AUDITED_CLEAN"))
        B2 -->|"SUSPECT"| B3["Tier 2 · 深度跨函数追踪<br/>并行原生工具 + 符号直达 + 滚动缓存"]
        B1 -->|"高危边界 / 引擎窗口"| B3
        B3 --> B4["基线锚点门禁 (Observer)<br/>file:line 实存核验 + 截断 JSON 抢救"]
        B4 -->|"conf >= 0.50"| B5["Tier 3 · 隔离法庭证伪 (Cold-Bench)<br/>零前文上下文独立反证"]
        B5 -->|"KILLED_FP"| DONE2(("误报拦截"))
    end

    subgraph S2["Stage 4 · 精准重排 · 时空断代 · 全局控制台交付"]
        B5 -->|"SURVIVED"| C1["实战精准重排器<br/>软文件衰减 + 服务端边界优先 + 跨波去重"]
        C1 --> C2["L1 定位交付<br/>人工审批 / 自动提交 + 冷却恢复"]
        C2 -->|"命中 / 按需触发"| C3["Chrono-Bisect 时空断代<br/>自动 .git 补齐 + O(log k) 语义二分"]
        C3 --> C4["L2 Commit / L3 CWE 递进交付<br/>无限轮次 +5 探索 + 公告查重"]
        C1 --> C5["方舟实战控制台 & 全局对话<br/>原生中文报告 + PII 脱敏 ZIP 打包"]
    end
```

---

## 核心能力矩阵

### 1. 五层零 Token 边界地形图（[infra/trust_slam/](arkhound/infra/trust_slam)）
- **Layer 1 · SELinux 与 SA 画像**：自动解析 `sepolicy/*.te`（支持 `typeattribute` 属性递归展开）、`service_contexts` 与 `sa_profile/*.json`，精确标定非特权 `normal_hap` / `shell` 可直达的系统服务。
- **Layer 2 · IPC Stub / IDL RPC / C 派发表**：覆盖 `OnRemoteRequest`、OpenHarmony 6.0/7.0 `.idl` 服务端 RPC 及 C 结构体派发表，执行 **Stub → Service 1-Hop 跨文件鉴权解析**，识别 **鉴权前 `MessageParcel::Read*` 反序列化面** 与 **同 Stub 权限落差（Privilege Delta）**。
- **Layer 3 · 原生内存汇点与非对称锁检测**：静态识别跨函数非对称加锁（自动排除 `std::atomic`）、未判空 `new (std::nothrow)` / `malloc` 解引用、`OHOS::sptr` 手动 `delete`、临时 `.c_str()` 悬垂指针、异步回调裸 `this` 捕获及 DSoftBus/多媒体解析入口。
- **Layer 4 · 运行时引擎函数对齐窗**：面向 `arkcompiler_ets_runtime` 等语言与渲染引擎，按函数边界切分连贯上下文窗口并合并重叠静态信号，避免同一缺陷被重复审计。
- **Layer 4b · 浅克隆安全变更热度与 PR-Delta**：采用 `--no-renames` + `GIT_TERMINAL_PROMPT=0` + 进程内缓存，在 `blob:none` 浅克隆仓库上将统计耗时从 **>120s 降至 0.14s（>850× 加速）**。

### 2. 轻羁猎犬内核与只读 C++ 工具箱（[harness/](arkhound/harness)）
- **双协议原生并行工具调用**：完整支持 **Anthropic Messages API**（GLM / Claude 等，含 `tools` / `tool_use` / `tool_result` 协议转换与交替角色归并）与 **OpenAI-Compatible API**（DeepSeek / OpenAI / vLLM），单轮并行发起 3–6 次源码查证。
- **滚动 KV 缓存与思考模式可控**：自动对不可变模块上下文与最新对话轮次追加缓存断点；支持 `thinking: auto | enabled | disabled | hybrid` 精细控制（工具采集轮关闭冗长思考提速，研判轮按需开启）。
- **自适应限速与故障保护**：内置全局微错峰节流与 HTTP `429/503/529` 退避重试，遇到 `401/402/403` 异常立即保断点止损；单轮 JSON 畸形自动修复，零策略守护进程自动恢复中断任务。
- **直达式只读 C++ 勘查工具（[tools.py](arkhound/harness/tools.py)）**：`find_definition` 支持 C++ 模板限定符与头文件类内内联成员函数解析，一步返回 ≤16 行带行号函数体预览（命中率由 `30%` 提升至 `80%–100%`）；配套 `read_lines`、`search_code`、`find_callers`、`find_files`、`git_blame_line` 与模型自控 `prune_context`。

### 3. 双轨调度、隔离法庭证伪与精准重排（[controller/](arkhound/controller)）
- **同源冷却衰减 + 无限继续探索**：前沿调度对同文件重复节点施加 `-6.0 × file_seen` 衰减保证全局覆盖广度；任务完成后支持在原工作区一键 **继续探索 L1 (+10)**（全覆盖后自动排除已知点二次深挖）。
- **确定性基线锚点门禁**：强制核验每条 `file:line` 真实存在于目标基线且不越界子目录，自动校准注释/空行/单行 `if (...) {` 偏移，并在输出截断时抢救完整 JSON 片段。
- **隔离法庭证伪 + 精准重排**：过滤低置信度草稿后进入零上下文 Tier-3 独立证伪；重排器综合 **软文件重复衰减（`-0.03 × rep`）**、**服务端优先于 `/client/` 代理**、**主边界优先于回退节点** 与 **±3 行跨波去重**。

### 4. 时空断代、按需 `.git` 补齐与规范化交付（[infra/git_archaeology/](arkhound/infra/git_archaeology)）
- **Chrono-Bisect 与 L2/L3 无限渐进探索**：支持 $O(\log k)$ 语义二分、改名追踪、PR Merge ↔ 作者提交自动配对，以及基于 `l2_l3_explorer.py` 的无限轮次每轮 `+5` L2/L3 候选扩展。
- **全量 `tar.gz` 源码按需/手动 `.git` 历史补齐（[git_hydrator.py](arkhound/infra/git_archaeology/git_hydrator.py)）**：当目标目录不含 `.git` 时，触发 L2 溯源或 PR-Delta 会自动将单仓完整历史拉取至共享 `.arkhound_git_cache/<repo>`（不改动原源码目录），也支持在界面或对话中一键手动补齐。
- **原生简体中文审计与脱敏交付**：新审计产出的标题、根因分析、反证结论与修复建议默认以专业简体中文输出；历史英文记录支持自动翻译并按工作区缓存；配合 `TrustChainAnalyzer`、`PortfolioOptimizer`、`AdvisoryMirror` 防撞洞校验与 `PIISanitizer` 零泄露打包导出。

---

## 方舟实战控制台

在 `feat/web-ui` 分支内置了 **FastAPI + React 19 + Tailwind** 实战控制台，覆盖从自然语言调度到交付打包的全流程：

- **战情总览**：聚合运行中任务、累计存活漏洞、节点覆盖率与花费，实时同步竞赛排名、解题矩阵、积分走势与赛场动态。
- **全局总控对话（侧边栏「对话」）**：内置 **14 个控制台原生工具**，直接用自然语言管理 ArkHound 的一切——查看态势、发起/停止/继续/归档/删除任意 `#编号` 任务、跨任务检索漏洞、跑反证与 L2/L3 探索、直读 C/C++ 源码、切换源码版本与补齐 `.git`、调整模型与预算；支持多会话管理（置顶 / 重命名 / 删除）、实时思考与工具执行流式卡片、完整 GFM Markdown 表格/代码渲染以及一键跳转作战室。
- **任务中心与专属作战室**：所有任务统一从 `#1` 开始顺序编号；点击任意任务进入独立作战室，包含 **实时思考主会话**、分拆式 **作战进度** 与 **战报与提交**（支持 L1 → L2 → L3 递进交付、无限 `+5` L2/L3 探索与 `+10` 继续深挖）、攻击面节点浏览及工具轨迹回放。
- **代码仓资产**：支持多源码目录配置自由切换（如 OpenHarmony v6.0 / v7.0）、全量 `tar.gz` 目录自动解析子仓、手动增删代码仓与一键补齐 `.git` 历史。
- **漏洞与交付**：支持 **全部任务汇总** 与按 `#编号` 倒序切换任务、自动中文翻译与中英文原文对照、重新反证、官方公告查重、触发 SemBisect 溯源、导出中文 Markdown 报告与 PII 脱敏 ZIP 交付包。
- **系统设置**：支持 **统一总配置（一模三用）** 与 **分 Tier 独立配置**、自动探测远端可用模型列表、连通性实测及本地 `.env`（`0600`）密钥管理。

---

## 消融实验与实测数据

ArkHound 坚持 **“所有架构改动均经受控 A/B 对比，负向或零收益立即回退”** 的迭代准则：

### 1. 关键架构迭代的受控 A/B 记录

| 版本 | 改动内容 | 受控对比结果 | 决策 |
| --- | --- | --- | :---: |
| `v0.5.1` | `git_heat` 增加 `--no-renames` + `GIT_TERMINAL_PROMPT=0` | `blob:none` 浅克隆耗时 **`>120s → 0.14s`（>850× 加速）** | **保留** |
| `v0.6.0` | 盲目跨文件轮询 → 零 Token **软文件重复衰减（`-0.03·rep`）** | 5 题 Top-5 召回率 **`60% (3/5) → 100% (5/5)`**，均值排名 **`5.0 → 2.6`** | **保留** |
| `v0.6.0` | 强化原生汇点隔离证伪提示 | `#142` 同 55 节点：耗时 **`-24.2%`**，`SURVIVED` 噪声 **`-39.0%`**，误报拦截 **`+325%`** | **保留** |
| `v0.7.0` | 提高现场轮次上限（`6/5 → 10/8`） | `#139` 耗时 `+68%`、成本 `+87%`、命中增幅 **`0`** | **已回退** |
| `v0.8.0` | 移除仓库特化检测器 | 8 场实测 `0/8` 命中且单题多花 `~90s / $0.20`；净删 `595` 行回归通用 | **已移除** |
| `v0.8.4` | 可控 `thinking="disabled"` + 现场 `<0.50` 反证过滤 | `GLM-5.3-Flash` 平均延迟 **`39.9s → 8.4s`（4.5× 提速）**，输出 Token **`-73%`** | **保留** |
| `v0.8.5` | 滚动多轮 KV 缓存 + 引擎/汇点窗口重叠合并 | `#146` 节点 `25 → 22`，输入 Token **`-15.4%`**，输出 **`-24.7%`**，成本 **`-15.0%`** | **保留** |
| `v0.8.6` | `find_definition` 类内内联解析 + 16 行函数体预览 | `#146` 工具命中率 **`30.0% → 80.0%`**，误报拦截 **`+71%`** | **保留** |
| `v0.9.0` | 克制 Layer 4b 回退 + 重启 `SA_IPC` 批筛 + 回退节点排序折减 | `#151 (69f182c)` 耗时 **`-42.7%`（597s → 342s）**，成本 **`-53.9%`（`$0.136 → $0.063`）**，命中排名 **`#17 → #6`（+11 名）** | **保留** |
| `v0.9.1` | 信任边界服务端加分排除 `/client/` 目录 | `#141` 命中排名 **`#3 → #2`**（仅次于同文件相邻孪生无锁缺陷） | **保留** |

### 2. `v0.9.1` + `GLM-5.3-Flash` 跨类型代表性实测（零仓库特化）

| 目标（OpenHarmony v6.0 基准） | 架构类型 | 审计节点 | 总耗时 | 名义成本 | `find_definition` 命中 | 命中位置 | **排序名次** |
| --- | --- | ---: | ---: | ---: | ---: | --- | :---: |
| **`#146 ecmascript/regexp`** | `ENGINE_SUBDIR` | `22 / 22` | `11.0 min` | `$0.127` | `80.0%` | `ecmascript/regexp/regexp_parser.cpp:955` | **#1** |
| **`#141 multimedia_audio_framework`** | `SA_IPC` + 非对称锁 | `30 / 844` | `10.6 min` | `$0.142` | **`90.9%`** | `services/audio_service/server/src/audio_service.cpp:1420` | **#2** |
| **`#154 ecmascript/containers`** | `ENGINE_SUBDIR` | `40 / 55` | `13.4 min` | `$0.183` | — | `ecmascript/containers/containers_vector.cpp:673` | **#3**（Live 命中） |
| **`#151 Sensors_medical_sensor`**（`69f182c`） | `SA_IPC` + Native SDK | `25 / 25` | **`5.7 min`** | **`$0.063`** | **`100.0%`** | `interfaces/native/src/medical_native_impl.cpp:73` | **#6** |

---

## 快速开始

### 1. 安装环境

```bash
git clone https://github.com/jatopos/ArkHound.git
cd ArkHound

python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

# 仅 CLI 核心（main 分支）
pip install -e .
# 含 Web 实战控制台（feat/web-ui 分支）
pip install -e ".[web]"
```

### 2. 配置模型与源码基线

```bash
cp config.example.yaml config.yaml
```

在工作目录创建 `.env`（已被 `.gitignore` 严格忽略，切勿提交到仓库）：

```env
# Anthropic 协议兼容模型（如 GLM-5.3-Flash / Claude）
GLM_API_KEY="your-api-key"
# 或 OpenAI 协议兼容模型（如 DeepSeek / OpenAI / vLLM）
# DEEPSEEK_API_KEY="sk-..."

# 可选：竞赛平台会话配置
HARMONY_CTF_BASE_URL="https://thuctf.tsinghua.edu.cn/harmonyctf/"
HARMONY_CTF_COOKIE_JAR="~/.cache/harmony_ctf_platform/agent.cookies"
```

在 `config.yaml` 中指定 `ohos_source_root` 与 `sepolicy_root`（也可启动 Web 控制台后在「代码仓资产」与「系统设置」中直接可视化配置并自动解析）。

### 3. 启动 Web 实战控制台（推荐）

```bash
cd frontend && pnpm install && pnpm build && cd ..
arkhound -c config.yaml ui --host 127.0.0.1 --port 8765
```

浏览器打开 `http://127.0.0.1:8765` 即可使用全部可视化模块与全局总控对话。

### 4. 运行单元测试

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## CLI 命令参考

```bash
# 1) 零 Token 静态勘界（Boundary Atlas）
arkhound -c config.yaml map --repo account_os_account

# 2) PR-Delta 增量差分（无 .git 时自动按需补齐历史缓存）
arkhound -c config.yaml pr-delta --repo account_os_account --base OpenHarmony-7.0-Release --head HEAD

# 3) 白盒审计主循环（0day 深度模式 / onsite 高速模式 / 支持续挖 +10）
arkhound -c config.yaml audit --repo account_os_account --mode onsite --max-nodes 30 --concurrency 2
arkhound -c config.yaml audit --repo account_os_account --mode onsite --target-new-findings 10 --reexplore-covered

# 4) 竞赛平台状态查询与单题/整场编排（默认人工核验；加 --live 开启自动提交与冷却续跑）
arkhound -c config.yaml platform whoami
arkhound -c config.yaml platform games
arkhound -c config.yaml compete --game-id 2 --challenge-id 141 --repo multimedia_audio_framework --max-nodes 30 --concurrency 2
arkhound -c config.yaml compete-all --game-id 2 --max-nodes 40 --concurrency 2 --live

# 5) 独立运行 Chrono-Bisect 追溯漏洞引入 Commit（Level 2）
arkhound -c config.yaml bisect \
  --repo multimedia_audio_framework \
  --file-path services/audio_service/server/src/audio_service.cpp \
  --line 1420 \
  --predicate "Unlocked increment of non-atomic stream counter racing with locked decrement"

# 6) 跨仓能力链、每仓 Top-3 优选、PII 脱敏打包与单文件 HTML 看板
arkhound -c config.yaml portfolio --max-per-repo 3
arkhound -c config.yaml sanitize -o ./exports
arkhound -c config.yaml stats --benchmark ./nday_ground_truth.json -o ./stats_report.md --html ./dashboard.html

# 7) 启动交互式 Web 实战控制台
arkhound -c config.yaml ui --host 127.0.0.1 --port 8765
```

---

## 项目结构

```text
ArkHound/
├── docs/assets/
│   ├── arkhound_icon.svg               # 品牌几何图标
│   ├── arkhound_hero.svg               # ArkTrace 概念主视觉图
│   └── arkhound_concept.svg            # 四层工程架构蓝图
├── arkhound/
│   ├── cli.py                          # 统一命令行入口（map / audit / compete / compete-all / bisect / ui / stats）
│   ├── config.py                       # 强类型配置、多 Tier 路由、.env 与共享 .git 缓存解析
│   ├── infra/
│   │   ├── trust_slam/                 # 零 Token 五层边界地形图（SELinux / IPC / IDL / Native Sink / Engine / Git-Heat）
│   │   ├── git_archaeology/
│   │   │   ├── sem_bisect.py           # O(log k) Chrono-Bisect 语义二分与双向基线/上游溯源
│   │   │   ├── git_hydrator.py         # 全量 tar.gz 源码按需/手动 .git 历史缓存补齐
│   │   │   └── advisory_mirror.py      # 本地安全公告索引与防撞洞门禁
│   │   ├── l2_l3_explorer.py           # L2 / L3 无限轮次渐进探索引擎（每轮 +5）
│   │   └── skills/                     # OpenHarmony 领域蒸馏审计卡片
│   ├── harness/
│   │   ├── model_router.py             # 梯级模型路由（Anthropic/OpenAI 原生工具、滚动缓存、思考控制、429 节流）
│   │   ├── runner.py                   # 轻羁并行工具执行循环、JSON 恢复与 JSONL 轨迹落盘
│   │   ├── tools.py                    # 只读 C++ 勘查工具箱（含类内内联符号直达预览）
│   │   └── patterns/audit_patterns.py  # 批筛 / 深审 / 隔离法庭证伪 / 语义二分 / CWE / 修复建议模板（简体中文输出）
│   ├── controller/
│   │   ├── state_db.py                 # SQLite WAL 双轨账本（surface_nodes + evidence_ledger + findings + telemetry）
│   │   ├── observer.py                 # 基线行号确定性门禁与截断 JSON 抢救
│   │   ├── scheduler.py                # 异步持续调度池、同源冷却衰减与排除已知点二次深挖
│   │   ├── competition_mode.py         # 限时多轨编排、精准重排、懒加载 L2 与冷却续跑
│   │   ├── variant_hunter.py           # 有界孪生/同类变体扩展
│   │   ├── impact_graph.py             # 跨仓能力链与每仓 Top-3 组合优化
│   │   └── watchdog.py                 # 进程异常自愈守护
│   ├── adapters/
│   │   ├── platform_client.py          # 竞赛后端客户端（Cookie、X25519+AES-GCM、风控/锁题护栏）
│   │   └── report_packager.py          # 中文报告生成与 PII 零泄露脱敏打包
│   ├── web/
│   │   ├── server.py                   # FastAPI 主服务（工作区、漏洞、跨任务聚合、源码片段、配置管理）
│   │   ├── combat_routes.py            # 实战控制台 API（任务调度、#编号、L1/L2/L3 递进、代码仓管理、.git 补齐、汉化）
│   │   ├── global_chat.py              # 全局总控对话引擎（14 个内置工具 + 多会话持久化 + SSE 流式执行）
│   │   ├── main_session.py             # 单任务作战室主会话（SSE 思考流 + StateDB/源码只读工具）
│   │   ├── finding_i18n.py             # 历史英文漏洞自动中文翻译与工作区持久化缓存
│   │   └── ops_store.py                # 控制台任务元数据、归档、审批与活动流持久化
│   └── eval/                           # 基准评测器与单文件 HTML 看板
├── frontend/                           # React 19 + TypeScript + Tailwind v4 实战控制台前端
├── tests/                              # 16 项端到端自动化单元测试套件
├── config.example.yaml                 # 配置模板
└── pyproject.toml
```

---

## 合规与安全声明

ArkHound 定位于**授权场景下的 OpenHarmony 白盒源码安全审计、静态信任边界测绘、Git 历史语义溯源、防误报证伪与防御性补丁研究**。框架不包含自动化漏洞利用载荷生成或面向未授权目标的攻击执行组件，请严格在授权的开源代码安全审查、学术研究与合规赛事范围内使用。

---

## 参考项目

- https://github.com/RuoJi6/ARTEX
- https://github.com/oritera/Cairn
- https://github.com/Rabbit0007/Rabbit
- https://github.com/microsoft/FreeHand
- https://github.com/N1nEmAn/sapper-v2
- https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash
- https://github.com/Yean-Sec/StrikeAgent_Coder-Flash
- https://github.com/can1357/oh-my-pi
