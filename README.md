<div align="center">

<p>
  <img src="docs/assets/arkhound_icon.svg" alt="ArkHound Icon" width="116" height="116">
</p>

# ArkHound

**面向 OpenHarmony C/C++ 系统源码的自主白盒安全审计、提交级断代与实战控制台**

*OHOS Surface Dissection · Baseline-Anchored Compute Funnel · Semantic Git Bisect · Tarball `.git` Hydration*

<p>
  <a href="https://github.com/jatopos/ArkHound"><img src="https://img.shields.io/badge/version-v0.9.1-14b8a6?style=flat-square" alt="Version"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://gitcode.com/openharmony"><img src="https://img.shields.io/badge/OpenHarmony-v6.0%20%7C%20v7.0-0ea5e9?style=flat-square" alt="OpenHarmony"></a>
  <img src="https://img.shields.io/badge/tools-Anthropic%20%26%20OpenAI%20Native-f59e0b?style=flat-square" alt="Native Tools">
  <img src="https://img.shields.io/badge/tests-16%2F16%20passing-10b981?style=flat-square" alt="Tests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="License"></a>
</p>

<p>
  <a href="#核心工程架构">核心架构</a> ·
  <a href="#系统架构蓝图">架构蓝图</a> ·
  <a href="#实战控制台">实战控制台</a> ·
  <a href="#消融实验与实测数据">实测数据</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#cli-命令参考">CLI 参考</a> ·
  <a href="#参考项目">参考项目</a>
</p>

<p>
  <img src="docs/assets/arkhound_hero.svg" alt="ArkHound OpenHarmony White-Box Auditing Banner" width="100%">
</p>

</div>

---

## 为什么构建 ArkHound？

OpenHarmony 系统仓包含数百万行 C/C++ 原生代码，跨越 SELinux 策略、SystemAbility IPC 服务端、`.idl` 远程接口、原生并发锁/内存管理及方舟虚拟机（ArkTS Runtime）。对这类操作系统级代码仓做白盒安全审计，核心挑战集中在四个工程痛点：

1. **权限边界跨层分散**：一个系统接口是否可由低权限应用（`normal_hap` / `shell`）直达，同时取决于 `sepolicy/*.te` 属性继承、`sa_profile` 注册与 `Stub → ServiceImpl` 跨文件鉴权逻辑，单看局部代码极易误判暴露面。
2. **C++ 跨文件语义与成本失衡**：客户端代理（`/client/`）与安全样板封装占比极高，直接全量送审不仅成本陡增，还会把真正的服务端无锁竞态、反序列化越界与野指针淹没在噪声里。
3. **版本基线漂移与行号幻觉**：高强度审计要求精确对齐发布基线（如 `OpenHarmony v6.0 / v7.0`）的真实 `file:line`，任何行号偏移、跨仓路径错误或漏看隐式锁/判空保护都会直接导致报告失效。
4. **从代码行（L1）到引入提交（L2）的断层**：找到触发行只是起点，实战交付还需在数千次历史提交中锁定首次引入缺陷的 Commit（L2）、处理不含 `.git` 的官方全量 `tar.gz` 源码包、核对根因类型（L3）并做官方公告防撞洞与隐私脱敏。

**ArkHound** 围绕操作系统原生白盒审计的全链路痛点，构建了一套从 **静态解剖 → 算力漏斗 → 基线校准 → 提交断代 → 控制台交付** 的完整工程体系。

---

## 核心工程架构

### 1. 鸿蒙信任面解剖（OHOS Surface Dissector · 零 Token 静态测绘）
> 模块：[arkhound/infra/trust_slam/](arkhound/infra/trust_slam)

在消耗任何模型 Token 之前，先对目标 OpenHarmony 仓库执行五层确定性静态解剖，把千万行代码压缩为可排序、带权限上下文的高价值审计入口：
- **SELinux 与 SA 可达性解析**：解析 `sepolicy/*.te`（支持 `typeattribute` 递归展开）、`service_contexts` 与 `sa_profile/*.json`，精确标定 `normal_hap` / `shell` 可直达的系统服务。
- **IPC Stub / `.idl` / C 派发表单跳鉴权分析**：覆盖 `OnRemoteRequest`、OpenHarmony 6.0/7.0 `.idl` 与 C 函数派发表，沿 `Stub → ServiceImpl` 执行单跳跨文件鉴权解析，识别鉴权前的 `MessageParcel::Read*` 反序列化面以及同 Stub 内的权限落差（Privilege Delta）。
- **原生 C++ 内存与并发缺陷指纹**：静态提取跨函数非对称加锁（**Lock-Delta**，自动排除 `std::atomic`）、未判空 `new (std::nothrow)` / `malloc` 解引用、`OHOS::sptr` 手动 `delete`、临时 `.c_str()` 悬垂指针、异步裸 `this` 捕获及 DSoftBus / 媒体解析高危汇点。
- **方舟虚拟机函数对齐切窗**：面向 `arkcompiler_ets_runtime` 等引擎子目录按完整 C++ 函数边界切分并合并重叠信号，消除跨函数截断盲区。
- **浅克隆安全 Git 热度与 PR 增量差分**：使用 `git log --no-renames` 在 `blob:none` 浅克隆上将变更热度计算从 `>120s` 压缩至 `0.14s`，同时支持按 `base..head` 提取 PR 差分审计面。

### 2. 基线锚定与梯级算力漏斗（Baseline-Anchored Compute Funnel）
> 模块：[arkhound/harness/](arkhound/harness) · [arkhound/controller/scheduler.py](arkhound/controller/scheduler.py) · [observer.py](arkhound/controller/observer.py)

面向大规模 C++ 仓库的算力经济学与坐标确定性设计，零仓库特化硬编码规则：
- **三级梯级算力漏斗**：
  - **Stage 0（0 Token）**：静态解剖与优先级排序，同文件调度冷却衰减（`-6.0 × file_seen`）防止单个大文件饿死其余模块；任务完成后支持一键 **续挖 L1 (+10)**（全覆盖后自动排除已知点二次深挖）。
  - **Tier 1（零工具 5 合 1 批筛）**：快速过滤短薄、安全的样板 IPC 包装，仅将可疑节点升级。
  - **Tier 2（原生并行跨函数深审）**：原生兼容 **Anthropic Messages** 与 **OpenAI-Compatible** 协议，单轮并行 3–6 次源码查证；自动维护按模块分组的滚动 KV 缓存，支持 `thinking: auto | enabled | disabled | hybrid` 精细控制与 `429/503/529` 自适应退避。
- **C++ 符号直达预览工具箱**：面向 C++ 模板限定符与头文件类内内联成员函数优化的只读工具集，`find_definition` 一步返回 ≤16 行带精确行号的函数体（实测命中率 `30% → 80%–100%`），配合 `read_lines`、`search_code`、`find_callers`、`find_files`、`git_blame_line` 与上下文压缩。
- **发布基线坐标锁定与排序校准**：
  - 所有候选结果强制通过 `Observer` 校验，确保 `file:line` 严格落于当前发布基线（`v6.0` / `v7.0`）内，自动修正空行/注释偏移、剔除越界路径并在输出截断时抢救完整结构化片段。
  - 对高危候选启动独立隔离会话专项核验 C++ 隐藏判空、锁保护与外部调用可达性，剔除伪缺陷；随后结合 **服务端优先于 `/client/` 客户端代理**、**软文件重复衰减（`-0.03 × rep`）**、**主边界优先于回退节点** 与 **±3 行跨波去重** 输出高信噪比排序。

### 3. 提交级语义断代与无 `.git` 全量包历史补齐（Commit Provenance & Tarball `.git` Hydration）
> 模块：[arkhound/infra/git_archaeology/](arkhound/infra/git_archaeology) · [l2_l3_explorer.py](arkhound/infra/l2_l3_explorer.py) · [adapters/](arkhound/adapters)

- **$O(\log k)$ 语义二分断代（Semantic Git Bisect）**：给定已确认的 L1 触发位置与缺陷语义谓词，沿文件重命名链与函数符号锚点对 Git 历史执行二分检索，锁定首次引入漏洞的 Commit（L2），自动配对 PR Merge 与作者提交，并支持无限轮次每轮 `+5` 的 L2/L3 渐进探索。
- **全量 `tar.gz` 源码零侵入 `.git` 历史补齐**：针对不含 `.git` 目录的 OpenHarmony 官方全量源码归档包，触发 L2 溯源或 PR-Delta 时自动通过 `git clone --no-checkout` 将目标单仓完整 Git 历史拉取至共享 `.arkhound_git_cache/<repo>`（不改动原源码目录），亦支持控制台与对话一键手动补齐。
- **公告防撞洞、能力串联与中文脱敏交付**：新产出与历史英文漏洞自动输出/缓存专业简体中文报告；内置 `AdvisoryMirror` 官方公告查重、`TrustChainAnalyzer` 跨仓能力链分析、`PortfolioOptimizer` 每仓优选与 `PIISanitizer` 零泄露脱敏打包。

---

## 系统架构蓝图

<div align="center">
  <img src="docs/assets/arkhound_concept.svg" alt="ArkHound v0.9.1 OpenHarmony Architecture Blueprint" width="100%">
</div>

---

## 实战控制台

`feat/web-ui` 分支内置 **FastAPI + React 19 + Tailwind** 实战控制台，提供 7 个核心模块（`main` 分支保持纯无前端 CLI 核心）：

- **战情总览**：运行中任务、累计存活漏洞、节点覆盖率与花费统计，实时同步竞赛排名、解题矩阵、积分走势与赛场播报。
- **全局总控对话（侧边栏「对话」）**：内置 **14 个控制台原生工具**，一句话完成态势盘点、发起/停止/继续/归档/删除任意 `#编号` 任务、跨任务查漏洞、跑隔离核验与 L2/L3 溯源、直读本地源码、切换源码路径与补齐 `.git`、调整模型与预算；支持多会话置顶/重命名/删除、SSE 实时思考与工具执行卡片、完整 GFM Markdown 渲染及一键跳转作战室。
- **任务中心与专属作战室**：全站统一 `#1..#N` 任务编号；单任务作战室提供实时思考主会话、分拆式作战进度与战报提交（L1 → L2 → L3 递进交付、无限 `+5` L2/L3 探索、`+10` 续挖）、攻击面节点浏览与轨迹回放。
- **赛题作战**：接入平台实时赛题列表、人工提交与自动提交（冷却完自动续跑）及人工审批闸门。
- **代码仓资产**：支持 OpenHarmony v6.0 / v7.0 多路径配置自由切换、全量 `tar.gz` 自动解析子仓、手动增删仓库与一键补齐 `.git` 历史。
- **漏洞与交付**：支持「全部任务汇总」与按 `#编号` 倒序切换任务、历史英文漏洞自动中文翻译与原文对照、重新核验、公告查重、触发溯源、导出中文报告与 PII 脱敏 ZIP 包。
- **系统设置**：支持统一总配置（一模三用）与分 Tier 独立配置、自动探测可用模型、连通性实测及本地 `.env`（`0600`）凭证管理。

---

## 消融实验与实测数据

ArkHound 坚持 **“所有架构改动均经受控 A/B 对比，负向或零收益立即回退”** 的工程纪律：

### 1. 关键架构迭代的受控 A/B 记录

| 版本 | 改动内容 | 受控对比结果 | 决策 |
| --- | --- | --- | :---: |
| `v0.5.1` | `git_heat` 增加 `--no-renames` + `GIT_TERMINAL_PROMPT=0` | `blob:none` 浅克隆耗时 **`>120s → 0.14s`（>850× 加速）** | **保留** |
| `v0.6.0` | 盲目跨文件轮询 → 零 Token **软文件重复衰减（`-0.03·rep`）** | 5 题 Top-5 召回率 **`60% (3/5) → 100% (5/5)`**，均值排名 **`5.0 → 2.6`** | **保留** |
| `v0.6.0` | 强化原生汇点锁/判空隔离核验 | `#142` 同 55 节点：耗时 **`-24.2%`**，`SURVIVED` 噪声 **`-39.0%`**，误报拦截 **`+325%`** | **保留** |
| `v0.7.0` | 提高现场轮次上限（`6/5 → 10/8`） | `#139` 耗时 `+68%`、成本 `+87%`、命中增幅 **`0`** | **已回退** |
| `v0.8.0` | 移除仓库特化检测器 | 8 场实测 `0/8` 命中且单题多花 `~90s / $0.20`；净删 `595` 行回归通用 | **已移除** |
| `v0.8.4` | 可控 `thinking="disabled"` + 现场 `<0.50` 候选过滤 | `GLM-5.3-Flash` 平均延迟 **`39.9s → 8.4s`（4.5× 提速）**，输出 Token **`-73%`** | **保留** |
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
# 1) 零 Token 鸿蒙信任面解剖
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

# 5) 独立运行语义二分追溯漏洞引入 Commit（Level 2）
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
│   ├── arkhound_hero.svg               # 主视觉概念图
│   └── arkhound_concept.svg            # 系统工程架构蓝图
├── arkhound/
│   ├── cli.py                          # 统一命令行入口
│   ├── config.py                       # 强类型配置、多 Tier 路由、.env 与共享 .git 缓存解析
│   ├── infra/
│   │   ├── trust_slam/                 # 五层零 Token 鸿蒙信任面解剖（SELinux / IPC / IDL / Sink / ArkVM / Git-Heat）
│   │   ├── git_archaeology/
│   │   │   ├── sem_bisect.py           # O(log k) 语义二分断代与双向基线/上游溯源
│   │   │   ├── git_hydrator.py         # 全量 tar.gz 源码按需/手动 .git 历史缓存补齐
│   │   │   └── advisory_mirror.py      # 本地安全公告索引与防撞洞门禁
│   │   ├── l2_l3_explorer.py           # L2 / L3 无限轮次渐进探索引擎（每轮 +5）
│   │   └── skills/                     # OpenHarmony 领域蒸馏审计卡片
│   ├── harness/
│   │   ├── model_router.py             # 梯级模型路由（Anthropic/OpenAI 原生工具、滚动缓存、思考控制、429 节流）
│   │   ├── runner.py                   # 原生并行工具执行循环、JSON 恢复与 JSONL 轨迹落盘
│   │   ├── tools.py                    # 只读 C++ 勘查工具箱（含类内内联符号直达预览）
│   │   └── patterns/audit_patterns.py  # 批筛 / 深审 / 隔离核验 / 语义二分 / CWE / 修复建议模板
│   ├── controller/
│   │   ├── state_db.py                 # SQLite WAL 持久化状态库（节点进度、基线观测、漏洞与遥测）
│   │   ├── observer.py                 # 发布基线坐标门禁与截断 JSON 抢救
│   │   ├── scheduler.py                # 异步持续调度池、同文件冷却衰减与二次深挖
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

ArkHound 定位于**授权场景下的 OpenHarmony 白盒源码安全审计、静态权限边界分析、Git 历史语义断代、误报过滤与防御性补丁研究**。框架不包含自动化漏洞利用载荷生成或面向未授权目标的攻击执行组件，请严格在授权的开源代码安全审查、学术研究与合规赛事范围内使用。

---

## 参考项目

- https://github.com/RuoJi6/ARTEX
- https://github.com/oritera/Cairn
- https://github.com/Rabbit0007/Rabbit
- https://github.com/microsoft/FreeHand
- https://github.com/N1nEmAn/sapper-v2
- https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash
- https://github.com/Yean-Sec/StrikeAgent_Coder-Flash
- https://github.com/Ernket/CodeScan-Artex
- https://github.com/can1357/oh-my-pi
