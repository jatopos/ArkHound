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
  <a href="#方舟猎迹arktrace架构体系">核心理念</a> ·
  <a href="#系统架构蓝图">架构蓝图</a> ·
  <a href="#方舟实战控制台">实战控制台</a> ·
  <a href="#消融实验与实测数据">实测数据</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#cli-命令参考">CLI 参考</a> ·
  <a href="#参考项目">参考项目</a>
</p>

<p>
  <img src="docs/assets/arkhound_hero.svg" alt="ArkHound ArkTrace Concept Banner" width="100%">
</p>

</div>

---

## 为什么构建 ArkHound？

在面对千万行级 OpenHarmony C/C++ 系统源码（SystemAbility IPC 服务、IDL 接口、原生多媒体/网络驱动、方舟虚拟机运行时）时，通用对话式代码审计工具容易撞上三道硬墙：

1. **盲目撒网与上下文失真**：让模型直接面对海量目录，既会在无关样板代码上耗尽 Token，也会因早期片面摘要混入长上下文而污染后续判断。
2. **定位飘移与“自证其罪”**：同一条会话既找洞又验收，容易产生行号幻觉、忽略上层鉴权或锁保护，把正常防御路径误判为高危漏洞。
3. **只止步于代码行，难以完成历史断代与工程交付**：高强度审计不仅需要精准定位触发行（L1），还要求回溯首次引入缺陷的历史提交（L2）、归因根本漏洞类型（L3）、防撞洞校验与零隐私泄露交付。

为此，ArkHound 构建了一套面向操作系统级白盒源码审计的原创工程体系——**方舟猎迹（ArkTrace）**。

---

## 方舟猎迹（ArkTrace）架构体系

**ArkTrace** 将一次完整的操作系统源码狩猎解耦为五个独立协同的原语：

### 1. 边界地形图（Boundary Atlas · 零 Token 静态勘界）
> 模块：[arkhound/infra/trust_slam/](arkhound/infra/trust_slam)

操作系统源码是由权限边界、IPC 入口、内存汇点与运行时引擎构成的确定性地形。ArkHound 在调用模型前先以 **0 Token** 完成五层静态勘界：
- **SELinux 与 SA 画像**：解析 `sepolicy/*.te`（含 `typeattribute` 递归展开）、`service_contexts` 与 `sa_profile/*.json`，标定 `normal_hap` / `shell` 可直达的系统服务。
- **IPC Stub / IDL RPC / C 派发表**：支持 `OnRemoteRequest`、OpenHarmony 6.0/7.0 `.idl` 与 C 派发表，执行 **Stub → Service 1-Hop 跨文件鉴权解析**，定位鉴权前 `MessageParcel::Read*` 反序列化面与同 Stub 权限落差。
- **原生内存汇点与非对称锁检测**：静态捕获跨函数非对称加锁（自动排除 `std::atomic`）、未判空 `new (std::nothrow)` / `malloc` 解引用、`OHOS::sptr` 手动 `delete`、临时 `.c_str()` 悬垂指针、异步裸 `this` 及 DSoftBus/媒体解析面。
- **运行时引擎函数对齐窗**：按函数边界切分引擎代码并合并重叠信号，避免重复审计；配合 `--no-renames` 浅克隆安全 Git 热度统计（耗时由 `>120s` 降至 `0.14s`）与 PR-Delta 增量差分。

### 2. 双轨事实账本（Split-Rail Ledger · 覆面轨 × 证据轨）
> 模块：[arkhound/controller/state_db.py](arkhound/controller/state_db.py) · [scheduler.py](arkhound/controller/scheduler.py) · [observer.py](arkhound/controller/observer.py)

基于 SQLite WAL 在存储层将状态物理拆分为互不污染的两条轨道：
- **覆面轨（`surface_nodes`）**：只记录入口勘探进度、风险高程与断点状态；前沿调度对同文件重复入口施加 **同源冷却衰减（`-6.0 × file_seen`）** 保证覆盖广度，任务结束后支持一键 **继续探索 L1 (+10)**（全覆盖后自动排除已知点二次深挖）。
- **证据轨（`evidence_ledger` & `findings`）**：只追加保存经 **基线锚点门禁（Observer）** 强校验后的真实 `file:line` 观测与漏洞实体（自动拒绝越界路径、校准注释/空行偏移，并在输出截断时抢救完整 JSON 片段）。

### 3. 轻羁猎犬内核（Light-Rein Kernel · 梯级算力路由）
> 模块：[arkhound/harness/](arkhound/harness)

**不写一行仓库特化硬编码规则**，以极简系统约束配合高信息密度只读工具释放前沿模型的跨函数推理能力：
- **三阶梯级路由**：零成本静态勘界 → **Tier 1 零工具 5 合 1 批筛**（快速排除样板安全封装）→ **Tier 2 深度跨函数追踪**（仅聚焦高危边界）。
- **双协议原生并行工具 + 滚动缓存**：原生支持 **Anthropic Messages** 与 **OpenAI-Compatible** 协议，单轮并行 3–6 次源码查证；自动维护模块前缀与多轮滚动 KV 缓存，支持 `thinking: auto | enabled | disabled | hybrid` 精细控制与 `429/503/529` 自适应退避。
- **直达式 C++ 只读勘查工具箱**：`find_definition` 支持模板限定符与头文件类内内联成员函数解析，一步返回 ≤16 行带行号函数体预览（命中率 `30% → 80%–100%`）；配套 `read_lines`、`search_code`、`find_callers`、`find_files`、`git_blame_line` 与自控 `prune_context`。

### 4. 隔离法庭证伪（Cold-Bench Adjudication · 疑罪从无）
> 模块：[arkhound/harness/patterns/audit_patterns.py](arkhound/harness/patterns/audit_patterns.py) · [competition_mode.py](arkhound/controller/competition_mode.py)

任何初审候选都不能“自己证明自己”：
- 过滤低置信度草稿后，送入 **零历史对话上下文的 Tier-3 隔离证伪席（Cold-Bench）**，默认以“推翻误报”为第一目标交叉检验隐藏判空、锁保护与外部调用可达性，只保留无法证伪的 `SURVIVED` 真缺陷。
- 精准重排器结合 **软文件重复衰减（`-0.03 × rep`）**、**服务端优先于 `/client/` 客户端代理**、**主边界优先于回退节点** 与 **±3 行跨波去重** 输出高信噪比排序。

### 5. 时空断代与按需历史补齐（Chrono-Bisect & Lazy `.git` Hydration）
> 模块：[arkhound/infra/git_archaeology/](arkhound/infra/git_archaeology) · [l2_l3_explorer.py](arkhound/infra/l2_l3_explorer.py) · [adapters/](arkhound/adapters)

- **时空断代（Chrono-Bisect）**：按需以 $O(\log k)$ 语义二分沿文件重命名链与函数符号锚点锁定首次引入缺陷的 Commit（L2），自动配对 PR Merge 与作者提交，并支持无限轮次每轮 `+5` 的 L2/L3 渐进探索。
- **全量 `tar.gz` 源码按需/手动 `.git` 历史补齐**：针对不含 `.git` 的官方全量源码压缩包，触发 L2 溯源或 PR-Delta 时自动以 `git clone --no-checkout` 将单仓完整历史拉取至共享 `.arkhound_git_cache/<repo>`（不改动原源码目录），亦支持界面或对话一键手动补齐。
- **中文原生交付与防撞洞**：新产出与历史漏洞自动输出/缓存专业简体中文分析，配套 `AdvisoryMirror` 官方公告查重、`TrustChainAnalyzer` 跨仓能力链分析、`PortfolioOptimizer` 优选与 `PIISanitizer` 零泄露脱敏打包。

---

## 系统架构蓝图

<div align="center">
  <img src="docs/assets/arkhound_concept.svg" alt="ArkHound v0.9.1 ArkTrace Architecture Blueprint" width="100%">
</div>

---

## 方舟实战控制台

`feat/web-ui` 分支内置 **FastAPI + React 19 + Tailwind** 实战控制台，提供 7 个核心模块（`main` 分支保持纯无前端 CLI 核心）：

- **战情总览**：运行中任务、累计存活漏洞、节点覆盖率与花费统计，实时同步竞赛排名、解题矩阵、积分走势与赛场播报。
- **全局总控对话（侧边栏「对话」）**：内置 **14 个控制台原生工具**，一句话完成态势盘点、发起/停止/继续/归档/删除任意 `#编号` 任务、跨任务查漏洞、跑反证与 L2/L3 探索、直读本地源码、切换源码路径与补齐 `.git`、调整模型与预算；支持多会话置顶/重命名/删除、SSE 实时思考与工具执行卡片、完整 GFM Markdown 渲染及一键跳转作战室。
- **任务中心与专属作战室**：全站统一 `#1..#N` 任务编号；单任务作战室提供实时思考主会话、分拆式作战进度与战报提交（L1 → L2 → L3 递进交付、无限 `+5` L2/L3 探索、`+10` 续挖）、攻击面节点浏览与轨迹回放。
- **赛题作战**：接入平台实时赛题列表、人工提交与自动提交（冷却完自动续跑）及人工审批闸门。
- **代码仓资产**：支持 OpenHarmony v6.0 / v7.0 多路径配置自由切换、全量 `tar.gz` 自动解析子仓、手动增删仓库与一键补齐 `.git` 历史。
- **漏洞与交付**：支持「全部任务汇总」与按 `#编号` 倒序切换任务、历史英文漏洞自动中文翻译与原文对照、重新反证、公告查重、触发溯源、导出中文报告与 PII 脱敏 ZIP 包。
- **系统设置**：支持统一总配置（一模三用）与分 Tier 独立配置、自动探测可用模型、连通性实测及本地 `.env`（`0600`）凭证管理。

---

## 消融实验与实测数据

ArkHound 坚持 **“所有架构改动均经受控 A/B 对比，负向或零收益立即回退”** 的工程纪律：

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
git checkout feat/web-ui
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

在 `config.yaml` 中指定 `ohos_source_root` 与 `sepolicy_root`（也可启动控制台后在「代码仓资产」与「系统设置」中可视化配置并自动解析）。

### 3. 启动 Web 实战控制台（`feat/web-ui`）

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

# 7) 启动交互式 Web 实战控制台（feat/web-ui）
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
│   ├── cli.py                          # 统一命令行入口
│   ├── config.py                       # 强类型配置、多 Tier 路由、.env 与共享 .git 缓存解析
│   ├── infra/
│   │   ├── trust_slam/                 # 五层零 Token 边界地形图（SELinux / IPC / IDL / Sink / Engine / Git-Heat）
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
│   │   └── patterns/audit_patterns.py  # 批筛 / 深审 / 隔离法庭证伪 / 语义二分 / CWE / 修复建议模板
│   ├── controller/
│   │   ├── state_db.py                 # SQLite WAL 双轨账本（覆面轨 + 证据轨）
│   │   ├── observer.py                 # 基线锚点确定性门禁与截断 JSON 抢救
│   │   ├── scheduler.py                # 异步持续调度池、同源冷却衰减与二次深挖
│   │   ├── competition_mode.py         # 限时多轨编排、精准重排、懒加载 L2 与冷却续跑
│   │   ├── variant_hunter.py           # 有界孪生/同类变体扩展
│   │   ├── impact_graph.py             # 跨仓能力链与每仓 Top-3 组合优化
│   │   └── watchdog.py                 # 进程异常自愈守护
│   ├── adapters/
│   │   ├── platform_client.py          # 竞赛后端客户端（Cookie、X25519+AES-GCM、风控/锁题护栏）
│   │   └── report_packager.py          # 中文报告生成与 PII 零泄露脱敏打包
│   ├── web/                            # FastAPI 实战控制台后端（全局总控对话 / 主会话 / 任务调度 / 汉化）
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
