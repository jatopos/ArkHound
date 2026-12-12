# ArkHound

**ArkHound** 是一套面向 OpenHarmony C/C++ 系统源码的**控制论驱动白盒安全审计、四层信任边界静态制图与 Git 语义考古 Agent 框架**。

核心设计哲学融合了四大前沿工程思想：
- **控制论覆盖控制（CyberRadix / Active SLAM）**：以 SQLite 双账本显式分离“攻击面覆盖前沿（∀）”与“不可变原始证据库（∃）”，杜绝黑板膨胀与摘要失真。
- **极简非侵入 Harness（FreeHand / Less Than Nothing）**：短指令、只读沙箱源码检索工具、自管理上下文压缩（`prune_context`）与实时 `[METER]` 预算反馈。
- **不确定性动态分层经济（VOI-Router / sapper-v2）**：Tier 0 确定性剪枝 + 仓级 KV Prefix Cache 亲和调度 + Tier 1/2/3 动态升档 + 零策略 Watchdog 容错守护。
- **冷启动独立证伪（CodeScan-Artex）**：对候选缺陷拉起零上下文锚定偏见的独立审查会话，主动证伪优先，压低误报并避免盲目试错。

---

## 核心架构

```text
Layer 4: Zero-Strategy Watchdog & Compliance Adapters
         ├── controller/watchdog.py        进程崩溃自动拉起与断点续传
         ├── adapters/platform_client.py   trackId 状态机、格式校验与 10 次提交硬限流
         └── adapters/report_packager.py   report.md + ai_audit.log 导出与 PII 脱敏门禁

Layer 3: Cybernetic Control Plane (SQLite WAL Dual-Ledger)
         ├── controller/state_db.py        surface_nodes (∀) + evidence_ledger (∃) + findings + llm_telemetry
         ├── controller/observer.py        原始 file:line 基线强校验，阻断幻觉行号入库
         └── controller/scheduler.py       按 (repo, module_group) 聚类调度，最大化 KV Cache 命中率

Layer 2: Minimal-Intrusion Worker Harness & VOI-Router
         ├── harness/model_router.py       OpenAI-Compat / Anthropic (Prompt Cache) / Gemini 多 Key 轮换与 Meter 计量
         ├── harness/runner.py             FreeHand 风格极简循环 + 自管理上下文 + JSONL 全量轨迹落盘
         ├── harness/tools.py              严格限制在仓根内的只读源码检索与渐进式 Skill 读取工具
         └── harness/patterns/             Triage / DeepAudit / Cold-Start Falsifier / SemBisect / CWE / PatchAdvisor

Layer 1: Orthogonal OpenHarmony Static Infrastructure (Zero-Token)
         ├── infra/trust_slam/             OH-TrustSLAM 四层信任边界制图（SELinux + SA + IPC Stub + DSoftBus + Media + PR-Delta）
         ├── infra/git_archaeology/        SemBisect-Blame O(log k) 语义二分引入 Commit 考古 + 上游已修复防撞洞
         └── infra/skills/                 鸿蒙 SA/IPC、DSoftBus/Media 与根因 CWE 蒸馏微卡片
```

---

## 关键创新模块

1. **`OH-TrustSLAM` 四层信任边界静态制图（0 Token）**
   - 自动关联 `sepolicy/*.te` + `service_contexts` + `sa_profile/*.json` + `*_stub.cpp`；
   - 基于语句行序识别 **鉴权前反序列化区（Pre-Auth `MessageParcel::Read*`）** 与 **同 Stub 权限落差（Privilege Delta）**；
   - 同步支持 `communication_dsoftbus` 网络/协议解析面与 `multimedia_*` 编解码算术溢出面，并提供 `pr-delta` 增量 CI 差分模式。
2. **`SemBisect-Blame` 语义二分代码考古（双向复用）**
   - 结合 `git blame -w -M -C -C` 与 `git log --follow --no-merges -L`，自动过滤纯格式/注释提交；
   - 以 $O(\log k)$ 语义二分定位真正的 **漏洞引入 Commit（Level 2）**；
   - 正向复用至 `release_tag..upstream_ref` 区间，自动预警社区已修复的 Nday。
3. **`VOI-Router` 动态升档 + 仓级 KV Prefix Cache 亲和调度**
   - 按 `(repo, module_group)` 分桶派单，固定模块公共上下文作为不可变 KV Cache 前缀，结合 Anthropic `cache_control` / OpenAI 兼容缓存计量大幅压降 Token 费用。
4. **独立冷启动证伪 + 防风控与合规脱敏**
   - 强制所有候选缺陷经过无历史上下文偏见的 Tier-3 独立证伪器（`SURVIVED` / `KILLED_FP` / `NEEDS_CONTEXT`）；
   - 导出报告前通过确定性 `PIISanitizer` 清洗宿主机路径、邮箱、手机号、API 密钥及配置黑名单，保障匿名合规。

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
# 按需导出环境变量，例如：
# export DEEPSEEK_API_KEY="sk-..."
# export ANTHROPIC_API_KEY="sk-ant-..."
```

### 3. 常用命令

```bash
# 1) 零 Token 运行 OH-TrustSLAM 静态制图（单仓或全部 10 仓）
arkhound -c config.yaml map --repo account_os_account

# 2) 运行 PR-Delta 增量信任边界差分扫描（CI 安全治理模式）
arkhound -c config.yaml pr-delta --repo account_os_account --base OpenHarmony-7.0-Release --head HEAD

# 3) 运行控制论审计主循环（VOI-Router + 独立证伪 + 语义二分 + 防御修复建议）
arkhound -c config.yaml audit --repo account_os_account --max-nodes 30 --bisect --check-upstream --remediation

# 4) 单独运行 O(log k) SemBisect-Blame 追溯漏洞引入 Commit
arkhound -c config.yaml bisect \
  --repo account_os_account \
  --file-path services/accountmgr/src/osaccount/os_account_stub.cpp \
  --line 128 \
  --predicate "Parcel length read before VerifyCallingPermission without upper bound check"

# 5) 导出经 PII 脱敏校验的 report.md 与 ai_audit.log
arkhound -c config.yaml sanitize -o ./exports

# 6) 生成覆盖率、四级模型成本与历史 Nday 消融报告
arkhound -c config.yaml stats --benchmark ./nday_ground_truth.json -o ./stats_report.md
```

---

## 安全与使用边界说明

本项目定位于**授权场景下的 OpenHarmony 白盒源码安全审计、静态信任边界分析、Git 历史溯源、防误报证伪与防御性补丁治理研究**。框架不包含自动化漏洞利用载荷生成或面向未授权目标的攻击执行组件，请严格在授权的开源代码审查、安全研究与合规竞赛范围内使用。
