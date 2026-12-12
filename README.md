# ArkHound

**ArkHound** 是一套面向 OpenHarmony C/C++ 系统源码的**控制论驱动白盒安全审计、四层信任边界静态制图与 Git 语义考古 Agent 框架**。

核心设计哲学融合了四大前沿工程思想：
- **控制论覆盖控制（CyberRadix / Active SLAM）**：以 SQLite 双账本显式分离“攻击面覆盖前沿（∀）”与“不可变原始证据库（∃）”，杜绝黑板膨胀与摘要失真。
- **极简非侵入 Harness（FreeHand / Less Than Nothing）**：短指令、只读 C++ 符号导航工具（`find_definition` / `find_callers`）、自管理上下文压缩（`prune_context`）、1 轮 JSON 畸形自修复与实时 `[METER]` 预算反馈。
- **不确定性动态分层经济（VOI-Router / sapper-v2）**：Tier 0 确定性剪枝 + 仓级 KV Prefix Cache 亲和调度 + Tier 1/2/3 动态升档 + 零策略 Watchdog 容错守护。
- **冷启动独立证伪（CodeScan-Artex）**：对候选缺陷拉起零上下文锚定偏见的独立审查会话，主动证伪优先，压低误报并避免盲目试错。

---

## 核心架构

```text
Layer 4: Zero-Strategy Watchdog, Competition Mode & Compliance Adapters
         ├── controller/watchdog.py          进程崩溃自动拉起与断点续传
         ├── controller/competition_mode.py  现场限时多 Track (L1 -> L2 -> L3) 编排器
         ├── adapters/platform_client.py     trackId 状态机、格式校验与 10 次提交硬限流
         └── adapters/report_packager.py     report.md + ai_audit.log 导出与 PII 脱敏门禁

Layer 3: Cybernetic Control Plane (SQLite WAL Dual-Ledger)
         ├── controller/state_db.py          surface_nodes (∀) + evidence_ledger (∃) + findings + llm_telemetry
         ├── controller/observer.py          原始 file:line 基线强校验，阻断幻觉行号入库
         ├── controller/scheduler.py         按 (repo, module_group) 聚类调度，最大化 KV Cache 命中率
         └── controller/impact_graph.py      跨仓原语能力链搜索 (TrustChainAnalyzer) + 每仓 Top-3 名额优化

Layer 2: Minimal-Intrusion Worker Harness & VOI-Router
         ├── harness/model_router.py         OpenAI-Compat / Anthropic (Prompt Cache) / Gemini 多 Key 轮换与 Meter 计量
         ├── harness/runner.py               FreeHand 极简循环 + 自管理上下文 + JSON 自动修复 + JSONL 全量轨迹落盘
         ├── harness/tools.py                只读沙箱源码工具（含 C++ find_definition / find_callers 符号导航）
         └── harness/patterns/               Triage / DeepAudit / Cold-Start Falsifier / SemBisect / CWE / PatchAdvisor

Layer 1: Orthogonal OpenHarmony Static Infrastructure (Zero-Token)
         ├── infra/trust_slam/               SELinux typeattribute 展开 + Stub->Service 1-Hop 鉴权追踪 + DSoftBus/Media + PR-Delta
         ├── infra/git_archaeology/          SemBisect-Blame O(log k) 语义二分（支持改名追踪、符号锚定与外部暴露点回溯）
         └── infra/skills/                   鸿蒙 SA/IPC、DSoftBus/Media 与根因 CWE 蒸馏微卡片
```

---

## 关键创新模块

1. **`OH-TrustSLAM` 四层信任边界静态制图（0 Token）**
   - 解析 `sepolicy/*.te`（含 `typeattribute` / `type` 属性展开）+ `service_contexts` + `sa_profile/*.json` + `*_stub.cpp`；
   - **Stub → Service 1-Hop 跨文件鉴权解析**：自动追踪 `*Stub::HandleFoo` 委托调用的 `*Service::Foo` 鉴权状态，大幅压低“Stub 无鉴权但 Service 有鉴权”导致的误报，同时精准捕获 **鉴权前 `MessageParcel::Read*` 反序列化面** 与 **同 Stub 权限落差（Privilege Delta）**；
   - 同步支持 `communication_dsoftbus` 网络解析面与 `multimedia_*` 编解码算术溢出面，并提供 `pr-delta` 增量 CI 差分模式（同样覆盖 1-Hop Service 变更）。
2. **`SemBisect-Blame` 语义二分代码考古（双向复用）**
   - 结合 `git log --follow --name-status`、`git blame -w -M -C -C` 与 `-L`，自动跨过文件重命名与纯格式提交；
   - 以函数符号锚定历史快照（抗行号大范围漂移），通过 $O(\log k)$ 语义二分定位 **漏洞引入 Commit（Level 2）**，并在 `lo==0` 时自动检索外部暴露点；
   - 正向复用至 `release_tag..upstream_ref` 区间，自动拦截社区已修复的 Nday。
3. **`VOI-Router` 动态升档 + 仓级 KV Prefix Cache 亲和调度**
   - 按 `(repo, module_group)` 分桶派单，将公共模块上下文固定为不可变 KV Cache 前缀，结合 Anthropic `cache_control` / OpenAI 兼容缓存计量压降 Token 费用。
4. **独立冷启动证伪 + 跨仓原语组合与每仓 Top-3 优化**
   - 所有候选缺陷强制经过无历史上下文偏见的 Tier-3 独立证伪器（`SURVIVED` / `KILLED_FP` / `NEEDS_CONTEXT`）；
   - `TrustChainAnalyzer` 在能力转移图上搜索跨仓多跳组合路径；`PortfolioOptimizer` 自动过滤上游已修复项，按 `severity × confidence` 选出每仓最优 Top-3 报告。
5. **零依赖单文件 HTML 战情报告 + 自动化消融测试**
   - `arkhound stats --html report.html` 一键从 SQLite 生成暗色路演可视化看板（覆盖率进度条、四级模型成本与 KV Cache 命中率、Top-3 组合与跨仓能力链）。

---

## 快速开始

### 1. 安装依赖

```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

pip install -e .
```

### 2. 配置模型与源码路径

```bash
cp config.example.yaml config.yaml
# 按需在 .env 或环境中配置模型密钥与平台 Cookie Jar：
# export DEEPSEEK_API_KEY="sk-..."
# export ANTHROPIC_API_KEY="sk-ant-..."
# export HARMONY_CTF_BASE_URL="https://thuctf.tsinghua.edu.cn/harmonyctf/"
# export HARMONY_CTF_COOKIE_JAR="$HOME/.cache/harmony_ctf_platform/agent.cookies"
```

### 3. 常用命令

```bash
# 1) 零 Token 运行 OH-TrustSLAM 静态制图（含 SELinux 属性展开与 1-Hop Service 鉴权解析）
arkhound -c config.yaml map --repo account_os_account

# 2) 运行 PR-Delta 增量信任边界差分扫描（CI 安全治理模式）
arkhound -c config.yaml pr-delta --repo account_os_account --base OpenHarmony-7.0-Release --head HEAD

# 3) 运行控制论审计主循环（VOI-Router + 独立证伪 + 语义二分 + 社区防撞洞 + 修复建议）
arkhound -c config.yaml audit --repo account_os_account --max-nodes 30 --bisect --check-upstream --remediation

# 4) 平台鉴权与赛题查询（官方 Cookie Jar 协议，默认 ~/.cache/harmony_ctf_platform/agent.cookies）
arkhound -c config.yaml platform config
arkhound -c config.yaml platform login --username <user>   # 从 HARMONY_CTF_PASSWORD 或交互输入读取密码
arkhound -c config.yaml platform whoami
arkhound -c config.yaml platform games
arkhound -c config.yaml platform details 2
arkhound -c config.yaml platform challenge 2 133

# 5) 现场限时多 Track 编排（默认 dry-run 安全演练；确认就绪后加 --live 正式提交）
arkhound -c config.yaml compete --game-id 2 --challenge-id 133 --repo account_os_account --max-nodes 25

# 6) 单独运行 O(log k) SemBisect-Blame 追溯漏洞引入 Commit
arkhound -c config.yaml bisect \
  --repo account_os_account \
  --file-path services/accountmgr/src/osaccount/os_account_stub.cpp \
  --line 128 \
  --predicate "Parcel length read before VerifyCallingPermission without upper bound check"

# 7) 分析跨仓能力链与每仓 Top-3 最优提交组合
arkhound -c config.yaml portfolio --max-per-repo 3

# 8) 导出经 PII 脱敏校验的 report.md 与 ai_audit.log
arkhound -c config.yaml sanitize -o ./exports

# 9) 生成覆盖率、四级模型成本、Nday 消融报告与单文件 HTML 路演面板
arkhound -c config.yaml stats --benchmark ./nday_ground_truth.json -o ./stats_report.md --html ./dashboard.html
```

### 4. 运行自动化单元测试

```bash
python -m unittest discover -s tests -v
```

---

## 安全与使用边界说明

本项目定位于**授权场景下的 OpenHarmony 白盒源码安全审计、静态信任边界分析、Git 历史溯源、防误报证伪与防御性补丁治理研究**。框架不包含自动化漏洞利用载荷生成或面向未授权目标的攻击执行组件，请严格在授权的开源代码审查、安全研究与合规竞赛范围内使用。
