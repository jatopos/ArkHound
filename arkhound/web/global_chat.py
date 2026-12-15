"""Global Agent Commander Chat (全局总控对话) for ArkHound Combat Console.

Inspired by modern operator-centric security agent consoles, this module provides
persistent multi-session chat threads stored outside `runs/` (in `.arkhound_chats/`)
powered by a bounded multi-turn native tool-calling loop that controls EVERY aspect
of ArkHound through the in-process FastAPI ASGI app + local repo read-only tools:
- System overview, readiness diagnostics, model routing & budget settings
- Full task lifecycle (list with #seq_no, create 0day/Nday/map/bisect, stop, continue +10, archive, delete)
- Cross-task findings search, detail inspection, refalsify, advisory check, L2/L3 exploration, Chinese translation
- Repository assets, subdirectory listing, source-root profile switching, C/C++ code reading & grep
- Live contest scoreboard, challenge readiness, approval gate & direct submission
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterator

import httpx

from arkhound.config import AppConfig
from arkhound.controller.state_db import StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.runner import extract_tool_calls
from arkhound.harness.tools import RepoReadOnlyTools

if TYPE_CHECKING:
    from fastapi import FastAPI
    from arkhound.web.server import ObservatoryRuntime

SAFE_CHAT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
FINDING_ID_RE = re.compile(r"\bFND-[0-9a-fA-F]{6,16}\b")
TASK_ID_RE = re.compile(r"\bTSK-[0-9a-fA-F]{4,12}\b")
SEQ_REF_RE = re.compile(r"^#?(\d{1,5})$")

GLOBAL_COMMANDER_SYSTEM_PROMPT = """你是 **ArkHound 全局总控 Agent（Global Commander）**，拥有对当前 ArkHound OpenHarmony 漏洞审计与实战控制台的**全权观测与调度能力**。

你可以通过工具直接完成用户关于本 Agent 的一切操作，包括：
1. **全局态势与健康诊断**：查看总览统计、运行中任务、模型连通性、源码/SELinux/平台 Cookie 就绪状态。
2. **任务全生命周期管理**：按 `#编号` 或 `TSK-...` 查看、创建并启动（0day 挖掘 / Nday 赛题作战 / TrustSLAM 测绘 / SemBisect 溯源）、停止、继续探索 L1 (+10)、归档/恢复、删除任务。
3. **漏洞库与交付处置**：跨任务或按单个任务检索漏洞、查看详情与源码片段、触发重新反证、官方公告查重、SemBisect 溯源、探索 L2/L3 (+5) 候选、一键汉化历史漏洞。
4. **代码仓与源码资产管理**：查看与切换 OpenHarmony 本地源码路径（v6.0 / v7.0）、增删代码仓、列举子目录、直接阅读或搜索本地 C/C++ 源码。
5. **赛题作战与审批提交**：查看赛场实时排行榜与未解题列表、管理人工审批闸门、按用户明确指令提交候选。
6. **系统设置与模型配置**：查看或调整预算/并发/模型路由配置并测试连通性。

行为准则：
- 默认使用**简洁、清晰、结构化的简体中文**回复（若用户用英文则用英文）。
- 凡涉及任务、漏洞、赛题、仓库或配置状态，**必须先调用对应工具获取实时真实数据**，严禁凭空编造编号、路径或结果。
- 提及任务时尽量带上 `#编号`（如 `#17`）与 `TSK-...`；提及漏洞时带上 `FND-...` 与 `file:line`，方便界面生成一键跳转卡片。
- 对于常规查询、启动审计/测绘/反证/探索/翻译、停止或归档任务，当用户意图明确时直接执行并汇报结果。
- 对于**不可逆删除任务**或**向外部竞赛平台实时提交（`live=true` / `submit_candidate` / `approve`）**，仅当用户在当前指令中**明确要求执行**时才调用；若指令含糊，先列明将要操作的目标并请用户确认。
- 多个互相独立的查询工具可在同一轮并行调用以提高响应速度。"""

GLOBAL_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_system_overview",
            "description": "获取控制台总览数据：运行中任务数、存活漏洞总数、节点覆盖率、花费、待审批数、环境就绪状态（API Key/源码/SELinux/Cookie）和当前模型配置。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_tasks",
            "description": "列出所有作战任务，包含 #seq_no 编号、task_id、标题、类型、仓库、状态、覆盖进度、存活数和费用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "description": "可选过滤：ALL / running / completed / stopped / failed",
                    },
                    "include_archived": {
                        "type": "boolean",
                        "description": "是否包含已归档任务（默认 false）",
                    },
                    "limit": {"type": "integer", "description": "最多返回条数（默认 30）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_and_start_task",
            "description": "创建并立即启动一个新的 ArkHound 作战任务（支持 0day 挖掘 audit、Nday 单题 compete、全量 Nday compete_all、攻击面测绘 map、PR 增量 pr_delta、语义二分 bisect）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["audit", "compete", "compete_all", "map", "pr_delta", "bisect"],
                        "description": "任务类型：audit(0day 挖掘)、compete(Nday 赛题)、compete_all(全量赛题)、map(仅测绘)、pr_delta(增量差分)、bisect(L2 溯源)",
                    },
                    "repo": {"type": "string", "description": "目标代码仓名（如 sensors_medical_sensor、arkcompiler_ets_runtime）"},
                    "subdir": {"type": "string", "description": "可选子目录（留空则审计整仓）"},
                    "title": {"type": "string", "description": "可选任务标题"},
                    "game_id": {"type": "integer", "description": "Nday 赛题所属赛事 ID（如 2）"},
                    "challenge_id": {"type": "integer", "description": "Nday 赛题 ID（如 151）"},
                    "live": {"type": "boolean", "description": "Nday 模式是否自动提交（false=人工提交，true=自动提交，默认 false）"},
                    "max_nodes": {"type": "integer", "description": "最大审计节点数（默认 30）"},
                    "concurrency": {"type": "integer", "description": "并发 Worker 数（默认 2）"},
                    "ws_id": {"type": "string", "description": "可选复用已有工作区 ID（用于 bisect）"},
                    "file_path": {"type": "string", "description": "bisect 专用：相对文件路径"},
                    "line": {"type": "integer", "description": "bisect 专用：触发行号"},
                    "predicate": {"type": "string", "description": "bisect 专用：漏洞根因谓词"},
                },
                "required": ["kind"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "control_task",
            "description": "对指定任务执行管理操作：stop(停止运行)、continue(继续探索新 L1 候选)、archive(归档)、unarchive(取消归档)、delete(永久删除)。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_ref": {
                        "type": "string",
                        "description": "任务标识：支持 #编号（如 '#17' 或 '17'）、task_id（如 'TSK-410465'）或 ws_id",
                    },
                    "action": {
                        "type": "string",
                        "enum": ["stop", "continue", "archive", "unarchive", "delete"],
                    },
                    "target_new_findings": {
                        "type": "integer",
                        "description": "仅 action=continue 时生效，目标新增 L1 候选数（默认 10）",
                    },
                },
                "required": ["task_ref", "action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_task",
            "description": "查看某个任务的实时作战进度、各阶段状态、可提交候选列表（含 L1/L2/L3 与探索轮次）、平台提交记录和最新摘要日志。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_ref": {
                        "type": "string",
                        "description": "任务标识：#编号（如 '#17'）、task_id 或 ws_id",
                    },
                },
                "required": ["task_ref"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_findings",
            "description": "检索漏洞库（可按单个任务 #编号 或跨全部任务 '__ALL__' 检索），支持按仓库、反证结论与关键词过滤，返回中文标题与 L1/L2/L3 摘要。",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_ref": {
                        "type": "string",
                        "description": "任务标识（#编号 / task_id / ws_id），留空或填 '__ALL__' 表示跨所有任务检索",
                    },
                    "repo": {"type": "string", "description": "可选按仓库名过滤"},
                    "verdict": {
                        "type": "string",
                        "description": "过滤结论：SURVIVED（默认）/ ALL / KILLED_FP / PENDING",
                    },
                    "q": {"type": "string", "description": "可选关键词（文件名、CWE、标题）"},
                    "limit": {"type": "integer", "description": "最多返回条数（默认 20）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_finding",
            "description": "查看单条漏洞的完整详情（含中文翻译、根因分析、冷启动反证结论、修复建议与周边源码上下文）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string", "description": "漏洞 ID（如 FND-e3f2f84e1202）"},
                    "task_ref": {"type": "string", "description": "可选任务标识，留空会自动跨工作区定位"},
                },
                "required": ["finding_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "operate_finding",
            "description": "对单条漏洞或任务执行处置动作：refalsify(重新冷启动反证)、advisory_check(官方公告查重)、bisect(启动 SemBisect L2 溯源)、explore_l2(探索 +5 个 L2 候选)、explore_l3(探索 +5 个 L3 候选)、translate_zh(翻译为简体中文)。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["refalsify", "advisory_check", "bisect", "explore_l2", "explore_l3", "translate_zh"],
                    },
                    "finding_id": {"type": "string", "description": "目标漏洞 ID（translate_zh 可省略以翻译整任务）"},
                    "task_ref": {"type": "string", "description": "可选任务标识（#编号 / task_id / ws_id）"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_repos_and_profiles",
            "description": "列出当前激活的 OpenHarmony 源码路径、所有已保存版本配置（如 v6.0 / v7.0）及全部代码仓资产状态。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_repos",
            "description": "管理代码仓与源码路径：列举某仓库子目录(list_subdirs)、添加/移除代码仓(add_repo/remove_repo)、切换源码根目录(switch_source_root)、手动补齐 .git 历史(hydrate_git)。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list_subdirs", "add_repo", "remove_repo", "switch_source_root", "hydrate_git"],
                    },
                    "repo": {"type": "string", "description": "仓库名（list_subdirs / add_repo / remove_repo / hydrate_git 必填）"},
                    "rel_path": {"type": "string", "description": "add_repo 可选相对路径"},
                    "archetype": {"type": "string", "description": "add_repo 可选原型（SA_IPC / ENGINE_SUBDIR / NATIVE_SINK / DSOFTBUS_NET）"},
                    "ohos_source_root": {"type": "string", "description": "switch_source_root 必填：本地源码根目录绝对路径"},
                    "label": {"type": "string", "description": "switch_source_root 可选配置名称"},
                    "remote_url": {"type": "string", "description": "hydrate_git 可选：自定义 Git 远端地址"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_repo_source",
            "description": "直接读取或检索本地 OpenHarmony 代码仓的真实 C/C++ 源码（read_lines / search_code / find_files）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "代码仓名（如 arkcompiler_ets_runtime）"},
                    "op": {"type": "string", "enum": ["read_lines", "search_code", "find_files"]},
                    "file_path": {"type": "string", "description": "read_lines 必填：仓内相对路径"},
                    "start_line": {"type": "integer", "description": "read_lines 起始行号"},
                    "end_line": {"type": "integer", "description": "read_lines 结束行号"},
                    "query": {"type": "string", "description": "search_code 必填：检索符号或文本"},
                    "pattern": {"type": "string", "description": "find_files 必填：glob 文件名模式（如 *stub*.cpp）"},
                    "subdir": {"type": "string", "description": "可选限定子目录"},
                },
                "required": ["repo", "op"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_contest_status",
            "description": "获取赛场实时概况：当前赛事、我方排名/得分、排行榜前十、各题解题状态及与本地代码仓的匹配关系。",
            "parameters": {
                "type": "object",
                "properties": {
                    "game_id": {"type": "integer", "description": "可选赛事 ID，留空使用默认赛事"},
                    "refresh": {"type": "boolean", "description": "是否强制刷新平台实时数据（默认 false）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_submissions_and_approvals",
            "description": "查看或操作平台提交与人工审批闸门：list_approvals / list_submissions / enqueue_approval / approve / reject / submit_candidate。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "list_approvals",
                            "list_submissions",
                            "enqueue_approval",
                            "approve",
                            "reject",
                            "submit_candidate",
                        ],
                    },
                    "approval_id": {"type": "string", "description": "approve / reject 必填"},
                    "task_ref": {"type": "string", "description": "可选任务标识"},
                    "finding_id": {"type": "string", "description": "enqueue_approval / submit_candidate 必填"},
                    "game_id": {"type": "integer", "description": "赛事 ID"},
                    "challenge_id": {"type": "integer", "description": "赛题 ID"},
                    "level": {"type": "integer", "description": "提交层级 1 / 2 / 3"},
                    "answer": {"type": "string", "description": "提交答案（L1=path:line, L2=commit, L3=CWE-xxx）"},
                    "track_id": {"type": "string", "description": "可选 Track ID（L2/L3 常用）"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_settings",
            "description": "查看或修改系统设置（VOI-Router 模型配置、并发数、预算上限）或测试模型连通性（不暴露明文 API Key）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["get", "test_model", "update"],
                    },
                    "tier": {"type": "integer", "description": "test_model 或 update 可选层级 1/2/3（update 留空则统一应用到三层）"},
                    "model": {"type": "string", "description": "update 可选：新模型名称"},
                    "max_concurrency": {"type": "integer", "description": "update 可选：最大并发 Worker 数"},
                    "max_total_usd": {"type": "number", "description": "update 可选：预算上限（美元）"},
                    "max_worker_turns": {"type": "integer", "description": "update 可选：单 Worker 最大回合数"},
                },
                "required": ["action"],
            },
        },
    },
]


class GlobalChatStore:
    """Persistent file-backed multi-conversation store under `<workspace>/.arkhound_chats/`."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.base_dir / "index.json"
        self.telemetry_db_path = self.base_dir / "global_chat_telemetry.db"

    def _read_index(self) -> dict[str, dict[str, Any]]:
        if not self.index_path.is_file():
            return {}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): v for k, v in data.items() if isinstance(v, dict)}
        except Exception:
            pass
        return {}

    def _write_index(self, idx: dict[str, dict[str, Any]]) -> None:
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(idx, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.index_path)

    def _msg_path(self, chat_id: str) -> Path:
        if not SAFE_CHAT_ID_RE.match(chat_id):
            raise ValueError(f"Invalid chat_id: {chat_id}")
        return self.base_dir / f"{chat_id}.jsonl"

    def list_chats(self) -> list[dict[str, Any]]:
        idx = self._read_index()
        items = list(idx.values())
        items.sort(
            key=lambda c: (0 if c.get("pinned") else 1, -float(c.get("updated_at") or c.get("created_at") or 0.0))
        )
        return items

    def create_chat(self, title: str | None = None) -> dict[str, Any]:
        now = time.time()
        chat_id = f"CHT-{uuid.uuid4().hex[:8]}"
        rec = {
            "chat_id": chat_id,
            "title": (title or "").strip() or "新对话",
            "auto_titled": not bool((title or "").strip()),
            "pinned": False,
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
            "preview": "",
        }
        idx = self._read_index()
        idx[chat_id] = rec
        self._write_index(idx)
        return rec

    def get_chat(self, chat_id: str) -> dict[str, Any] | None:
        return self._read_index().get(chat_id)

    def update_chat(self, chat_id: str, *, title: str | None = None, pinned: bool | None = None) -> dict[str, Any] | None:
        idx = self._read_index()
        rec = idx.get(chat_id)
        if not rec:
            return None
        if title is not None and title.strip():
            rec["title"] = title.strip()[:80]
            rec["auto_titled"] = False
        if pinned is not None:
            rec["pinned"] = bool(pinned)
        rec["updated_at"] = time.time()
        self._write_index(idx)
        return rec

    def delete_chat(self, chat_id: str) -> bool:
        idx = self._read_index()
        existed = chat_id in idx
        if existed:
            del idx[chat_id]
            self._write_index(idx)
        p = self._msg_path(chat_id)
        if p.is_file():
            p.unlink()
        return existed

    def read_messages(self, chat_id: str) -> list[dict[str, Any]]:
        p = self._msg_path(chat_id)
        if not p.is_file():
            return []
        out: list[dict[str, Any]] = []
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    out.append(obj)
            except ValueError:
                continue
        return out

    def append_message(self, chat_id: str, msg: dict[str, Any]) -> None:
        p = self._msg_path(chat_id)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(msg, ensure_ascii=False) + "\n")
        idx = self._read_index()
        rec = idx.get(chat_id)
        if rec:
            rec["updated_at"] = time.time()
            rec["message_count"] = int(rec.get("message_count") or 0) + 1
            content = str(msg.get("content") or "").strip().replace("\n", " ")
            if content:
                rec["preview"] = content[:90]
            if msg.get("role") == "user" and rec.get("auto_titled", True) and content:
                rec["title"] = content[:28] + ("…" if len(content) > 28 else "")
                rec["auto_titled"] = False
            self._write_index(idx)

    def clear_messages(self, chat_id: str) -> bool:
        idx = self._read_index()
        rec = idx.get(chat_id)
        if not rec:
            return False
        p = self._msg_path(chat_id)
        if p.is_file():
            p.unlink()
        rec["message_count"] = 0
        rec["preview"] = ""
        rec["updated_at"] = time.time()
        self._write_index(idx)
        return True


def _compact_json(obj: Any, limit: int = 7000) -> str:
    txt = json.dumps(obj, ensure_ascii=False, indent=2)
    if len(txt) > limit:
        return txt[:limit] + "\n... [truncated]"
    return txt


async def _resolve_task_ref(client: httpx.AsyncClient, task_ref: str) -> dict[str, Any] | None:
    """Resolve '#17', '17', 'TSK-410465', or ws_id to a task record from /api/tasks."""
    ref = (task_ref or "").strip()
    if not ref:
        return None
    resp = await client.get("/api/tasks")
    if resp.status_code != 200:
        return None
    tasks = resp.json().get("tasks") or []
    m_seq = SEQ_REF_RE.match(ref)
    if m_seq:
        want_no = int(m_seq.group(1))
        for tk in tasks:
            if int(tk.get("seq_no") or 0) == want_no:
                return tk
    ref_low = ref.lower()
    for tk in tasks:
        if str(tk.get("task_id") or "").lower() == ref_low or str(tk.get("ws_id") or "").lower() == ref_low:
            return tk
    for tk in tasks:
        if ref_low in str(tk.get("ws_id") or "").lower() or ref_low in str(tk.get("title") or "").lower():
            return tk
    return None


async def _resolve_finding_ws(client: httpx.AsyncClient, finding_id: str, task_ref: str | None = None) -> str | None:
    if task_ref:
        tk = await _resolve_task_ref(client, task_ref)
        if tk:
            return str(tk["ws_id"])
        if task_ref != "__ALL__":
            return task_ref
    resp = await client.get("/api/findings", params={"ws": "__ALL__", "verdict": "ALL", "q": finding_id})
    if resp.status_code == 200:
        for f in resp.json().get("findings") or []:
            if f.get("finding_id") == finding_id and f.get("ws_id"):
                return str(f["ws_id"])
    return None


async def _execute_global_tool(
    app: FastAPI,
    runtime: ObservatoryRuntime,
    cfg: AppConfig,
    tool_name: str,
    args: dict[str, Any],
) -> tuple[str, list[dict[str, Any]]]:
    """Execute one Global Commander tool against in-process ASGI APIs or local source repos.

    Returns (result_text, ui_actions) where `ui_actions` are structured UI jump/refresh hints.
    """
    ui_actions: list[dict[str, Any]] = []
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://arkhound.local", timeout=180.0) as client:
        if tool_name == "get_system_overview":
            r_dash, r_health = await asyncio.gather(client.get("/api/dashboard"), client.get("/api/health"))
            dash = r_dash.json() if r_dash.status_code == 200 else {"error": r_dash.text}
            health = r_health.json() if r_health.status_code == 200 else {}
            summary = {
                "version": health.get("version"),
                "release_tag": health.get("release_tag"),
                "stats": dash.get("stats"),
                "readiness": dash.get("readiness"),
                "models": health.get("models"),
                "running_tasks": [
                    {
                        "task_id": t.get("task_id"),
                        "title": t.get("title"),
                        "repo": t.get("repo"),
                        "covered": (t.get("metrics") or {}).get("covered"),
                        "nodes": (t.get("metrics") or {}).get("nodes"),
                        "survived": (t.get("metrics") or {}).get("survived"),
                    }
                    for t in (dash.get("running_tasks") or [])[:10]
                ],
                "pending_approvals_count": len(dash.get("pending_approvals") or []),
            }
            return _compact_json(summary), ui_actions

        if tool_name == "list_tasks":
            r = await client.get("/api/tasks")
            if r.status_code != 200:
                return f"Failed to list tasks: {r.text}", ui_actions
            status_f = str(args.get("status") or "ALL").lower()
            inc_arch = bool(args.get("include_archived", False))
            limit = max(1, min(int(args.get("limit") or 30), 100))
            out = []
            for tk in r.json().get("tasks") or []:
                is_arch = bool(tk.get("archived") or tk.get("origin") == "archive")
                if not inc_arch and is_arch:
                    continue
                if status_f != "all" and str(tk.get("status") or "").lower() != status_f:
                    continue
                m = tk.get("metrics") or {}
                out.append(
                    {
                        "seq_no": tk.get("seq_no"),
                        "task_id": tk.get("task_id"),
                        "ws_id": tk.get("ws_id"),
                        "title": tk.get("title"),
                        "kind": tk.get("kind"),
                        "repo": tk.get("repo"),
                        "status": tk.get("status"),
                        "archived": is_arch,
                        "progress": f"{m.get('covered', 0)}/{m.get('nodes', 0)}",
                        "survived": m.get("survived", 0),
                        "findings": m.get("findings", 0),
                        "cost_usd": m.get("total_cost_usd", 0.0),
                    }
                )
            return _compact_json({"total": len(out), "tasks": out[:limit]}), ui_actions

        if tool_name == "create_and_start_task":
            payload: dict[str, Any] = {
                "kind": str(args.get("kind") or "audit"),
                "repo": str(args.get("repo") or ""),
                "title": str(args.get("title") or ""),
                "max_nodes": int(args.get("max_nodes") or 30),
                "concurrency": int(args.get("concurrency") or 2),
                "live": bool(args.get("live", False)),
            }
            if args.get("subdir"):
                payload["subdir"] = str(args["subdir"])
            if args.get("game_id") is not None:
                payload["game_id"] = int(args["game_id"])
            if args.get("challenge_id") is not None:
                payload["challenge_id"] = int(args["challenge_id"])
            if args.get("ws_id"):
                payload["ws_id"] = str(args["ws_id"])
            if args.get("file_path"):
                payload["file_path"] = str(args["file_path"])
            if args.get("line") is not None:
                payload["line"] = int(args["line"])
            if args.get("predicate"):
                payload["predicate"] = str(args["predicate"])
            if payload["kind"] == "audit":
                payload["mode"] = "0day"
            else:
                payload["mode"] = "onsite"

            r = await client.post("/api/tasks", json=payload)
            if r.status_code != 200:
                return f"Failed to create task ({r.status_code}): {r.text}", ui_actions
            created = r.json()
            # Resolve seq_no
            tk_full = await _resolve_task_ref(client, created.get("task_id") or "")
            seq_no = tk_full.get("seq_no") if tk_full else None
            ui_actions.append(
                {
                    "type": "open_task",
                    "label": f"打开任务 #{seq_no} 作战室" if seq_no else f"打开 {created.get('task_id')}",
                    "task_id": created.get("task_id"),
                    "ws_id": created.get("ws_id"),
                    "seq_no": seq_no,
                }
            )
            ui_actions.append({"type": "refresh"})
            return _compact_json({"created": True, "seq_no": seq_no, **created}), ui_actions

        if tool_name == "control_task":
            tk = await _resolve_task_ref(client, str(args.get("task_ref") or ""))
            if not tk:
                return f"未找到任务 '{args.get('task_ref')}'，请先调用 list_tasks 核对编号或 task_id。", ui_actions
            tid = str(tk["task_id"])
            action = str(args.get("action") or "")
            if action == "stop":
                r = await client.post(f"/api/tasks/{tid}/stop")
            elif action == "continue":
                n_new = max(1, min(int(args.get("target_new_findings") or 10), 50))
                r = await client.post(
                    f"/api/tasks/{tid}/continue",
                    json={"target_new_findings": n_new, "max_nodes": max(30, n_new * 3), "reexplore_covered": True},
                )
            elif action in ("archive", "unarchive"):
                r = await client.post(f"/api/tasks/{tid}/archive", json={"archived": action == "archive"})
            elif action == "delete":
                r = await client.delete(f"/api/tasks/{tid}", params={"delete_workspace": "true"})
            else:
                return f"不支持的任务操作: {action}", ui_actions

            ui_actions.append({"type": "refresh"})
            if action in ("continue", "stop") and r.status_code == 200:
                ui_actions.append(
                    {
                        "type": "open_task",
                        "label": f"进入任务 #{tk.get('seq_no')} 作战室",
                        "task_id": tid,
                        "ws_id": tk.get("ws_id"),
                        "seq_no": tk.get("seq_no"),
                    }
                )
            return _compact_json(
                {
                    "ok": r.status_code == 200,
                    "seq_no": tk.get("seq_no"),
                    "task_id": tid,
                    "action": action,
                    "result": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text,
                }
            ), ui_actions

        if tool_name == "inspect_task":
            tk = await _resolve_task_ref(client, str(args.get("task_ref") or ""))
            if not tk:
                return f"未找到任务 '{args.get('task_ref')}'。", ui_actions
            r = await client.get("/api/tasks/mission", params={"ws": tk["ws_id"], "task_id": tk["task_id"]})
            if r.status_code != 200:
                return f"读取任务详情失败: {r.text}", ui_actions
            data = r.json()
            cands = [
                {
                    "rank": c.get("rank"),
                    "finding_id": c.get("finding_id"),
                    "title": c.get("title"),
                    "l1": c.get("l1"),
                    "l2": c.get("l2"),
                    "l3": c.get("l3"),
                    "confidence": c.get("confidence"),
                    "l1_solved": c.get("l1_solved"),
                    "l2_solved": c.get("l2_solved"),
                    "l3_solved": c.get("l3_solved"),
                }
                for c in (data.get("submittable_candidates") or [])[:15]
            ]
            ui_actions.append(
                {
                    "type": "open_task",
                    "label": f"进入任务 #{tk.get('seq_no')} 作战室",
                    "task_id": tk.get("task_id"),
                    "ws_id": tk.get("ws_id"),
                    "seq_no": tk.get("seq_no"),
                }
            )
            return _compact_json(
                {
                    "seq_no": tk.get("seq_no"),
                    "task_id": tk.get("task_id"),
                    "ws_id": tk.get("ws_id"),
                    "title": tk.get("title"),
                    "status": data.get("status"),
                    "stages": data.get("stages"),
                    "submittable_candidates": cands,
                    "submissions_count": len(data.get("submissions") or []),
                    "recent_logs": ((data.get("raw_log_stats") or {}).get("clean_lines") or [])[-12:],
                }
            ), ui_actions

        if tool_name == "search_findings":
            task_ref = str(args.get("task_ref") or "").strip()
            ws_param = "__ALL__"
            if task_ref and task_ref != "__ALL__":
                tk = await _resolve_task_ref(client, task_ref)
                if not tk:
                    return f"未找到任务 '{task_ref}'。", ui_actions
                ws_param = str(tk["ws_id"])
            params: dict[str, Any] = {
                "ws": ws_param,
                "verdict": str(args.get("verdict") or "SURVIVED"),
                "sort": "onsite",
            }
            if args.get("repo"):
                params["repo"] = str(args["repo"])
            if args.get("q"):
                params["q"] = str(args["q"])
            r = await client.get("/api/findings", params=params)
            if r.status_code != 200:
                return f"检索漏洞失败: {r.text}", ui_actions
            limit = max(1, min(int(args.get("limit") or 20), 40))
            rows = []
            for f in (r.json().get("findings") or [])[:limit]:
                zh = f.get("zh_translation") or {}
                rows.append(
                    {
                        "finding_id": f.get("finding_id"),
                        "ws_id": f.get("ws_id"),
                        "repo": f.get("repo"),
                        "l1": f"{f.get('file_path')}:{f.get('trigger_line')}",
                        "l2": f.get("intro_commit"),
                        "l3": f.get("cwe_id"),
                        "severity": f.get("severity_est"),
                        "confidence": f.get("confidence"),
                        "verdict": f.get("falsify_verdict"),
                        "title": zh.get("title") or f.get("title"),
                    }
                )
            return _compact_json({"scope": ws_param, "total": r.json().get("total"), "findings": rows}), ui_actions

        if tool_name == "inspect_finding":
            fid = str(args.get("finding_id") or "").strip()
            target_ws = await _resolve_finding_ws(client, fid, args.get("task_ref"))
            if not target_ws:
                return f"未找到漏洞 '{fid}'。", ui_actions
            r = await client.get(f"/api/findings/{fid}", params={"ws": target_ws})
            if r.status_code != 200:
                return f"读取漏洞详情失败: {r.text}", ui_actions
            d = r.json()
            f = d.get("finding") or {}
            zh = f.get("zh_translation") or {}
            snippet = d.get("source_snippet")
            code_preview = ""
            if snippet and snippet.get("lines"):
                code_preview = "\n".join(
                    f"{'>>' if ln.get('is_trigger') else '  '} {ln['num']:>5}: {ln['text']}"
                    for ln in snippet["lines"][:30]
                )
            ui_actions.append(
                {
                    "type": "open_finding",
                    "label": f"查看 {fid}",
                    "ws_id": target_ws,
                    "finding_id": fid,
                }
            )
            return _compact_json(
                {
                    "ws_id": target_ws,
                    "finding_id": fid,
                    "repo": f.get("repo"),
                    "l1": f"{f.get('file_path')}:{f.get('trigger_line')}",
                    "l2": f.get("intro_commit"),
                    "l3": f.get("cwe_id"),
                    "severity": f.get("severity_est"),
                    "confidence": f.get("confidence"),
                    "verdict": f.get("falsify_verdict"),
                    "title": zh.get("title") or f.get("title"),
                    "root_cause": zh.get("root_cause") or f.get("root_cause"),
                    "falsify_reason": zh.get("falsify_reason") or f.get("falsify_reason"),
                    "remediation": zh.get("remediation") or f.get("remediation"),
                    "source_snippet": code_preview,
                }
            ), ui_actions

        if tool_name == "operate_finding":
            action = str(args.get("action") or "")
            fid = str(args.get("finding_id") or "").strip()
            task_ref = str(args.get("task_ref") or "").strip() or None
            if action == "translate_zh":
                target_ws = await _resolve_finding_ws(client, fid, task_ref) if fid else None
                if not target_ws and task_ref:
                    tk = await _resolve_task_ref(client, task_ref)
                    target_ws = str(tk["ws_id"]) if tk else None
                if not target_ws:
                    return "请提供 task_ref（任务 #编号）或 finding_id 以便执行中文翻译。", ui_actions
                body: dict[str, Any] = {"ws_id": target_ws, "max_items": 20}
                if fid:
                    body["finding_ids"] = [fid]
                r = await client.post("/api/findings/translate-zh", json=body)
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions

            if not fid:
                return f"执行 {action} 必须提供 finding_id。", ui_actions
            target_ws = await _resolve_finding_ws(client, fid, task_ref)
            if not target_ws:
                return f"未找到漏洞 '{fid}'。", ui_actions

            if action == "refalsify":
                r = await client.post(f"/api/findings/{fid}/refalsify", params={"ws": target_ws})
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "advisory_check":
                r = await client.post(f"/api/findings/{fid}/advisory-check", params={"ws": target_ws})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action in ("explore_l2", "explore_l3"):
                lv = 2 if action == "explore_l2" else 3
                r = await client.post(
                    "/api/tasks/explore-level",
                    json={"ws_id": target_ws, "finding_id": fid, "level": lv, "count": 5},
                )
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "bisect":
                rd = await client.get(f"/api/findings/{fid}", params={"ws": target_ws})
                if rd.status_code != 200:
                    return f"读取漏洞失败: {rd.text}", ui_actions
                f = rd.json().get("finding") or {}
                rb = await client.post(
                    "/api/tasks",
                    json={
                        "kind": "bisect",
                        "repo": f.get("repo") or "",
                        "file_path": f.get("file_path"),
                        "line": f.get("trigger_line"),
                        "predicate": f.get("root_predicate") or str(f.get("root_cause") or "")[:180],
                        "ws_id": target_ws,
                        "title": f"SemBisect L2 · {Path(str(f.get('file_path') or '')).name}:{f.get('trigger_line')}",
                    },
                )
                ui_actions.append({"type": "refresh"})
                return _compact_json(rb.json() if rb.status_code == 200 else {"error": rb.text}), ui_actions
            return f"未知动作: {action}", ui_actions

        if tool_name == "list_repos_and_profiles":
            r = await client.get("/api/repos")
            return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions

        if tool_name == "manage_repos":
            action = str(args.get("action") or "")
            if action == "list_subdirs":
                repo = str(args.get("repo") or "").strip()
                r = await client.get(f"/api/repos/{repo}/subdirs")
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action in ("add_repo", "remove_repo"):
                payload = {
                    "action": "add" if action == "add_repo" else "remove",
                    "name": str(args.get("repo") or "").strip(),
                    "rel_path": args.get("rel_path"),
                    "archetype": str(args.get("archetype") or "SA_IPC"),
                }
                r = await client.post("/api/repos/manage", json=payload)
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "switch_source_root":
                root_path = str(args.get("ohos_source_root") or "").strip()
                r = await client.post(
                    "/api/repos/source-root",
                    json={"ohos_source_root": root_path, "label": args.get("label")},
                )
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "hydrate_git":
                repo = str(args.get("repo") or "").strip()
                r = await client.post(
                    "/api/repos/hydrate-git",
                    json={"repo": repo, "remote_url": args.get("remote_url")},
                )
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            return f"未知仓库操作: {action}", ui_actions

        if tool_name == "inspect_repo_source":
            repo = str(args.get("repo") or "").strip()
            op = str(args.get("op") or "read_lines")
            repo_root = cfg.resolve_repo_path(repo)
            if not repo_root.is_dir():
                return f"本地代码仓 '{repo}' 未找到（解析路径不存在）。", ui_actions
            tools = RepoReadOnlyTools(repo_root)
            t_args = {k: v for k, v in args.items() if k not in ("repo", "op") and v is not None}
            out = await asyncio.to_thread(tools.dispatch, op, t_args)
            return out[:7000], ui_actions

        if tool_name == "get_contest_status":
            params_c: dict[str, Any] = {"top": 15, "refresh": bool(args.get("refresh", False))}
            if args.get("game_id") is not None:
                params_c["game_id"] = int(args["game_id"])
            r = await client.get("/api/contest/live-overview", params=params_c)
            if r.status_code != 200:
                return f"读取赛场状态失败: {r.text}", ui_actions
            d = r.json()
            summary = {
                "authenticated": d.get("authenticated"),
                "game_id": d.get("game_id"),
                "game_title": d.get("game_title"),
                "my_team": d.get("my_team"),
                "track_summary": d.get("track_summary"),
                "top_leaderboard": (d.get("leaderboard") or [])[:10],
                "challenges": [
                    {
                        "id": c.get("id"),
                        "title": c.get("title"),
                        "solved_count": c.get("solved_count"),
                        "my_solved": c.get("my_solved"),
                        "local_repo": c.get("local_repo"),
                        "local_source_ready": c.get("local_source_ready"),
                        "tracks_solved": f"{c.get('tracks_solved', 0)}/{c.get('tracks_total', 0)}",
                        "cooldown_active": c.get("cooldown_active"),
                    }
                    for c in (d.get("challenges") or [])
                ],
                "error": d.get("error"),
            }
            return _compact_json(summary), ui_actions

        if tool_name == "manage_submissions_and_approvals":
            action = str(args.get("action") or "")
            if action == "list_approvals":
                r = await client.get("/api/approvals", params={"status": "ALL"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "list_submissions":
                ws_f = None
                if args.get("task_ref"):
                    tk = await _resolve_task_ref(client, str(args["task_ref"]))
                    ws_f = str(tk["ws_id"]) if tk else None
                r = await client.get("/api/submissions", params={"ws": ws_f, "limit": 30} if ws_f else {"limit": 30})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "enqueue_approval":
                fid = str(args.get("finding_id") or "")
                target_ws = await _resolve_finding_ws(client, fid, args.get("task_ref"))
                if not target_ws:
                    return f"未找到漏洞 '{fid}'。", ui_actions
                r = await client.post(
                    "/api/approvals",
                    json={
                        "ws_id": target_ws,
                        "finding_id": fid,
                        "game_id": int(args.get("game_id") or cfg.platform.game_id or 2),
                        "challenge_id": int(args.get("challenge_id") or 0),
                        "level": int(args.get("level") or 1),
                        "answer": str(args.get("answer") or ""),
                        "track_id": args.get("track_id"),
                    },
                )
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action in ("approve", "reject"):
                aid = str(args.get("approval_id") or "")
                if action == "approve":
                    r = await client.post(f"/api/approvals/{aid}/approve", json={"dry_run": False})
                else:
                    r = await client.post(f"/api/approvals/{aid}/reject")
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "submit_candidate":
                fid = str(args.get("finding_id") or "")
                target_ws = await _resolve_finding_ws(client, fid, args.get("task_ref"))
                if not target_ws:
                    return f"未找到漏洞 '{fid}'。", ui_actions
                r = await client.post(
                    "/api/tasks/submit-candidate",
                    json={
                        "ws_id": target_ws,
                        "finding_id": fid,
                        "game_id": int(args.get("game_id") or cfg.platform.game_id or 2),
                        "challenge_id": int(args.get("challenge_id") or 0),
                        "level": int(args.get("level") or 1),
                        "answer": args.get("answer"),
                        "track_id": args.get("track_id"),
                    },
                )
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            return f"未知审批/提交操作: {action}", ui_actions

        if tool_name == "manage_settings":
            action = str(args.get("action") or "get")
            if action == "get":
                r = await client.get("/api/settings")
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "test_model":
                tier_no = int(args.get("tier") or 2)
                r = await client.post("/api/settings/test-model", json={"tier": tier_no})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            if action == "update":
                cur_r = await client.get("/api/settings")
                if cur_r.status_code != 200:
                    return f"无法读取当前设置: {cur_r.text}", ui_actions
                cur = cur_r.json()
                models_out: dict[str, Any] = {}
                target_tier = args.get("tier")
                for tk in ("tier1", "tier2", "tier3"):
                    tc = dict(cur["models"][tk])
                    # Strip read-only response-only fields before PUT
                    tc.pop("api_key_configured", None)
                    tc.pop("configured_env_names", None)
                    if args.get("model") and (target_tier is None or f"tier{target_tier}" == tk):
                        tc["model"] = str(args["model"]).strip()
                    models_out[tk] = tc
                budget = dict(cur["budget"])
                if args.get("max_concurrency") is not None:
                    budget["max_concurrency"] = int(args["max_concurrency"])
                if args.get("max_total_usd") is not None:
                    budget["max_total_usd"] = float(args["max_total_usd"])
                if args.get("max_worker_turns") is not None:
                    budget["max_worker_turns"] = int(args["max_worker_turns"])
                put_payload = {
                    "workspace_root": cur["workspace_root"],
                    "ohos_source_root": cur["ohos_source_root"],
                    "sepolicy_root": cur["sepolicy_root"],
                    "release_tag": cur["release_tag"],
                    "upstream_ref": cur["upstream_ref"],
                    "models": models_out,
                    "budget": budget,
                    "platform": {k: v for k, v in cur["platform"].items() if k != "cookie_jar_exists"},
                    "sanitizer": cur["sanitizer"],
                    "repos": cur.get("repos") or [],
                    "env_updates": {},
                }
                r = await client.put("/api/settings", json=put_payload)
                ui_actions.append({"type": "refresh"})
                return _compact_json(r.json() if r.status_code == 200 else {"error": r.text}), ui_actions
            return f"未知设置操作: {action}", ui_actions

    return f"Unknown tool: {tool_name}", ui_actions


async def run_global_chat_turn_stream(
    app: FastAPI,
    runtime: ObservatoryRuntime,
    cfg: AppConfig,
    store: GlobalChatStore,
    *,
    chat_id: str,
    user_message: str,
    tier: int = 2,
    model: str | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Stream real-time thinking, tool execution, UI actions, and final answer for Global Commander Chat."""
    # Resolve explicit model override cleanly (prefer matching configured tier, else override tier2 model)
    effective_cfg = cfg
    effective_tier = tier
    want_model = (model or "").strip()
    if want_model:
        matched_tier = None
        for t_no in (2, 3, 1):
            if cfg.get_tier_config(t_no).model == want_model:
                matched_tier = t_no
                break
        if matched_tier is not None:
            effective_tier = matched_tier
        else:
            effective_tier = 2
            effective_cfg = dataclasses.replace(
                cfg,
                tier2=dataclasses.replace(cfg.tier2, model=want_model),
            )

    prior_msgs = store.read_messages(chat_id)
    user_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "user",
        "content": user_message.strip(),
    }
    store.append_message(chat_id, user_rec)

    llm_messages: list[dict[str, Any]] = []
    for m in prior_msgs[-12:]:
        role = m.get("role")
        content = str(m.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            llm_messages.append({"role": role, "content": content[:6000]})
    llm_messages.append({"role": "user", "content": user_rec["content"]})

    state_db = StateDB(store.telemetry_db_path)
    router = VOIModelRouter(effective_cfg, state_db)
    t0 = time.perf_counter()
    tool_trace: list[dict[str, Any]] = []
    thinking_steps: list[dict[str, Any]] = []
    collected_actions: list[dict[str, Any]] = []
    total_cost = 0.0
    total_in = 0
    total_cached = 0
    total_out = 0
    tier_cfg = effective_cfg.get_tier_config(effective_tier)
    model_name = tier_cfg.model
    final_text = ""

    yield {
        "type": "start",
        "chat_id": chat_id,
        "user_message": user_rec,
        "model": model_name,
    }

    try:
        max_turns = 8
        for turn in range(1, max_turns + 1):
            is_last = turn == max_turns
            yield {
                "type": "turn",
                "turn": turn,
                "max_turns": max_turns,
                "status": "整理最终结论..." if is_last else "分析指令并决定调用工具...",
            }

            kwargs: dict[str, Any] = {
                "tier": effective_tier,
                "system_prompt": GLOBAL_COMMANDER_SYSTEM_PROMPT,
                "cached_prefix": "",
                "messages": llm_messages,
                "worker_session": f"global-chat-{chat_id}",
                "pattern": "global_commander",
                "repo": "console",
                "tools": None if (is_last and tier_cfg.provider != "anthropic") else GLOBAL_TOOL_SCHEMAS,
            }
            if is_last and tier_cfg.provider == "anthropic" and tool_trace:
                kwargs["tool_choice"] = "none"

            resp = await router.complete(**kwargs)
            model_name = resp.model_name
            total_cost += resp.cost_usd
            total_in += resp.input_tokens
            total_cached += resp.cached_tokens
            total_out += resp.output_tokens
            final_text = resp.text or ""

            if not is_last and resp.tool_calls:
                batch = resp.tool_calls[:6]
                if final_text.strip():
                    thought = final_text.strip()
                    thinking_steps.append({"turn": turn, "text": thought, "cost_usd": round(resp.cost_usd, 5)})
                    yield {"type": "thinking", "turn": turn, "text": thought, "cost_usd": round(resp.cost_usd, 5)}

                llm_messages.append(
                    {
                        "role": "assistant",
                        "content": resp.text or "",
                        "tool_calls": [tc["raw"] for tc in batch],
                    }
                )
                for tc in batch:
                    yield {"type": "tool_start", "turn": turn, "tool": tc["name"], "args": tc["args"]}

                results = await asyncio.gather(
                    *(_execute_global_tool(app, runtime, cfg, tc["name"], tc["args"]) for tc in batch)
                )
                for tc, (out_str, acts) in zip(batch, results, strict=True):
                    preview = out_str[:320]
                    tool_trace.append({"tool": tc["name"], "args": tc["args"], "preview": preview})
                    collected_actions.extend(acts)
                    yield {
                        "type": "tool_done",
                        "turn": turn,
                        "tool": tc["name"],
                        "args": tc["args"],
                        "preview": preview,
                        "actions": acts,
                    }
                    llm_messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "name": tc["name"],
                            "content": out_str[:10000],
                        }
                    )
                continue

            if not is_last:
                parsed_calls = extract_tool_calls(final_text)
                if parsed_calls:
                    llm_messages.append({"role": "assistant", "content": final_text})
                    batch_txt = parsed_calls[:6]
                    for t_name, t_args in batch_txt:
                        yield {"type": "tool_start", "turn": turn, "tool": t_name, "args": t_args}
                    results = await asyncio.gather(
                        *(_execute_global_tool(app, runtime, cfg, n, a) for n, a in batch_txt)
                    )
                    obs_chunks = []
                    for (t_name, t_args), (out_str, acts) in zip(batch_txt, results, strict=True):
                        preview = out_str[:320]
                        tool_trace.append({"tool": t_name, "args": t_args, "preview": preview})
                        collected_actions.extend(acts)
                        yield {
                            "type": "tool_done",
                            "turn": turn,
                            "tool": t_name,
                            "args": t_args,
                            "preview": preview,
                            "actions": acts,
                        }
                        obs_chunks.append(f"[TOOL_RESULT {t_name}]\n{out_str[:8000]}")
                    llm_messages.append({"role": "user", "content": "\n\n".join(obs_chunks)})
                    continue

            break
    finally:
        await router.aclose()
        state_db.close()

    # Deduplicate UI actions (keeping order)
    dedup_actions: list[dict[str, Any]] = []
    seen_act_keys: set[str] = set()
    for a in collected_actions:
        key = json.dumps(a, sort_keys=True, ensure_ascii=False)
        if key not in seen_act_keys:
            seen_act_keys.add(key)
            dedup_actions.append(a)

    finding_refs = list(dict.fromkeys(FINDING_ID_RE.findall(final_text)))
    task_refs = list(dict.fromkeys(TASK_ID_RE.findall(final_text)))
    assistant_rec = {
        "msg_id": f"MSG-{uuid.uuid4().hex[:8]}",
        "ts": time.time(),
        "role": "assistant",
        "content": final_text.strip() or "（模型未返回正文）",
        "tool_calls": tool_trace,
        "thinking_steps": thinking_steps,
        "ui_actions": dedup_actions,
        "finding_refs": finding_refs,
        "task_refs": task_refs,
        "model": model_name,
        "cost_usd": round(total_cost, 5),
        "latency_ms": int((time.perf_counter() - t0) * 1000),
        "tokens": {"input": total_in, "cached": total_cached, "output": total_out},
    }
    store.append_message(chat_id, assistant_rec)
    chat_meta = store.get_chat(chat_id)
    yield {
        "type": "done",
        "chat": chat_meta,
        "user_message": user_rec,
        "assistant_message": assistant_rec,
        "ui_actions": dedup_actions,
    }
