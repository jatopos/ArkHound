import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Eraser,
  FolderGit2,
  Loader2,
  MessageSquare,
  MoreHorizontal,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Send,
  ShieldCheck,
  Sparkles,
  Square,
  Swords,
  Trash2,
  Wrench,
} from 'lucide-react';
import { api, fmtAgo, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type {
  DashboardData,
  GlobalChatMessage,
  GlobalChatSession,
  GlobalChatUiAction,
  HealthInfo,
} from '../types';
import { MarkdownContent } from './MarkdownContent';

interface Props {
  health: HealthInfo | null;
  dashboard: DashboardData | null;
  onOpenTask: (wsId: string, taskId?: string) => void;
  onOpenFinding: (wsId: string, findingId: string) => void;
  onRefresh: () => void;
}

interface LiveToolStep {
  id: string;
  turn: number;
  tool: string;
  args: Record<string, unknown>;
  status: 'running' | 'done';
  preview?: string;
}

const TOOL_LABELS_ZH: Record<string, string> = {
  get_system_overview: '读取系统总览',
  list_tasks: '列出作战任务',
  create_and_start_task: '创建并启动任务',
  control_task: '调度控制任务',
  inspect_task: '检查任务进度与战报',
  search_findings: '检索漏洞库',
  inspect_finding: '查看漏洞与源码详情',
  operate_finding: '执行漏洞处置',
  list_repos_and_profiles: '读取代码仓与版本配置',
  manage_repos: '管理代码仓资产',
  inspect_repo_source: '读取本地源码',
  get_contest_status: '同步赛场实时战况',
  manage_submissions_and_approvals: '管理提交与审批闸门',
  manage_settings: '查看/调整系统设置',
};

function toolDisplayName(name: string, isZh: boolean): string {
  if (!isZh) return name;
  return TOOL_LABELS_ZH[name] || name;
}

export function ChatView({ health, dashboard, onOpenTask, onOpenFinding, onRefresh }: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';

  const [chats, setChats] = useState<GlobalChatSession[]>([]);
  const [activeChatId, setActiveChatId] = useState<string>('');
  const [messages, setMessages] = useState<GlobalChatMessage[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingMsgs, setLoadingMsgs] = useState(false);

  const availableModels = useMemo(() => {
    const ordered = [
      health?.models?.tier2?.model,
      health?.models?.tier3?.model,
      health?.models?.tier1?.model,
      dashboard?.readiness?.model,
    ].filter((m): m is string => Boolean(m && m.trim()));
    return Array.from(new Set(ordered.length > 0 ? ordered : ['GLM-5.3-Flash']));
  }, [health, dashboard]);

  const [draft, setDraft] = useState('');
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [streaming, setStreaming] = useState(false);

  useEffect(() => {
    if (!selectedModel || !availableModels.includes(selectedModel)) {
      setSelectedModel(availableModels[0] || 'GLM-5.3-Flash');
    }
  }, [availableModels, selectedModel]);
  const [liveStatus, setLiveStatus] = useState('');
  const [liveThinking, setLiveThinking] = useState<Array<{ turn: number; text: string }>>([]);
  const [liveTools, setLiveTools] = useState<LiveToolStep[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameVal, setRenameVal] = useState('');
  const [menuState, setMenuState] = useState<{ chatId: string; top: number; left: number } | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const endRef = useRef<HTMLDivElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!menuState) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuState(null);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuState(null);
    };
    const onScroll = () => setMenuState(null);
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, [menuState]);

  const loadChatList = async (ensureOne = true) => {
    setLoadingList(true);
    try {
      const res = await api.chats();
      let list = res.chats || [];
      if (list.length === 0 && ensureOne) {
        const created = await api.createChat();
        list = [created.chat];
      }
      setChats(list);
      setActiveChatId((prev) => {
        if (prev && list.some((c) => c.chat_id === prev)) return prev;
        return list[0]?.chat_id || '';
      });
    } catch {
      // ignore
    } finally {
      setLoadingList(false);
    }
  };

  useEffect(() => {
    void loadChatList(true);
  }, []);

  useEffect(() => {
    if (!activeChatId) {
      setMessages([]);
      return;
    }
    setLoadingMsgs(true);
    setErrorMsg(null);
    api
      .getChat(activeChatId)
      .then((res) => setMessages(res.messages || []))
      .catch(() => setMessages([]))
      .finally(() => setLoadingMsgs(false));
  }, [activeChatId]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages.length, liveThinking.length, liveTools.length, streaming]);

  const activeChat = useMemo(
    () => chats.find((c) => c.chat_id === activeChatId) || null,
    [chats, activeChatId]
  );

  const pinnedChats = useMemo(() => chats.filter((c) => c.pinned), [chats]);
  const regularChats = useMemo(() => chats.filter((c) => !c.pinned), [chats]);

  const handleNewChat = async () => {
    try {
      const res = await api.createChat();
      setChats((prev) => [res.chat, ...prev]);
      setActiveChatId(res.chat.chat_id);
      setMessages([]);
      setErrorMsg(null);
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleTogglePin = async (c: GlobalChatSession) => {
    try {
      const res = await api.updateChat(c.chat_id, { pinned: !c.pinned });
      setChats((prev) =>
        prev
          .map((x) => (x.chat_id === c.chat_id ? res.chat : x))
          .sort((a, b) => (a.pinned ? 0 : 1) - (b.pinned ? 0 : 1) || b.updated_at - a.updated_at)
      );
    } catch {
      // ignore
    }
  };

  const handleRenameCommit = async (chatId: string) => {
    const t = renameVal.trim();
    setRenamingId(null);
    if (!t) return;
    try {
      const res = await api.updateChat(chatId, { title: t });
      setChats((prev) => prev.map((x) => (x.chat_id === chatId ? res.chat : x)));
    } catch {
      // ignore
    }
  };

  const handleDeleteChat = async (chatId: string) => {
    try {
      await api.deleteChat(chatId);
      const remaining = chats.filter((c) => c.chat_id !== chatId);
      if (remaining.length === 0) {
        const created = await api.createChat();
        setChats([created.chat]);
        setActiveChatId(created.chat.chat_id);
        setMessages([]);
      } else {
        setChats(remaining);
        if (activeChatId === chatId) {
          setActiveChatId(remaining[0].chat_id);
        }
      }
    } catch {
      // ignore
    }
  };

  const handleClearChat = async () => {
    if (!activeChatId || streaming) return;
    try {
      await api.clearChat(activeChatId);
      setMessages([]);
      setChats((prev) =>
        prev.map((c) => (c.chat_id === activeChatId ? { ...c, message_count: 0, preview: '' } : c))
      );
    } catch {
      // ignore
    }
  };

  const handleStopStream = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setStreaming(false);
    setLiveStatus('');
  };

  const sendMessage = async (textOverride?: string) => {
    const text = (textOverride ?? draft).trim();
    if (!text || streaming) return;

    let targetChatId = activeChatId;
    if (!targetChatId) {
      const created = await api.createChat();
      setChats((prev) => [created.chat, ...prev]);
      targetChatId = created.chat.chat_id;
      setActiveChatId(targetChatId);
    }

    setDraft('');
    setErrorMsg(null);
    setStreaming(true);
    setLiveStatus(isZh ? '正在连接全局总控 Agent...' : 'Connecting to Global Commander...');
    setLiveThinking([]);
    setLiveTools([]);

    const tempUserId = `TMP-${Date.now()}`;
    setMessages((prev) => [
      ...prev,
      {
        msg_id: tempUserId,
        ts: Date.now() / 1000,
        role: 'user',
        content: text,
      },
    ]);

    const controller = new AbortController();
    abortRef.current = controller;
    let shouldRefreshApp = false;

    try {
      const resp = await fetch(`/api/chats/${encodeURIComponent(targetChatId)}/stream`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, model: selectedModel || undefined }),
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const chunks = buffer.split('\n\n');
        buffer = chunks.pop() || '';

        for (const chunk of chunks) {
          const line = chunk.trim();
          if (!line.startsWith('data:')) continue;
          const payloadStr = line.slice(5).trim();
          if (!payloadStr) continue;
          let ev: Record<string, unknown>;
          try {
            ev = JSON.parse(payloadStr);
          } catch {
            continue;
          }

          if (ev.type === 'start') {
            const um = ev.user_message as GlobalChatMessage | undefined;
            if (um) {
              setMessages((prev) => prev.map((m) => (m.msg_id === tempUserId ? um : m)));
            }
          } else if (ev.type === 'turn') {
            setLiveStatus(
              `Turn ${ev.turn}/${ev.max_turns} · ${String(ev.status || (isZh ? '推理中...' : 'Reasoning...'))}`
            );
          } else if (ev.type === 'thinking') {
            setLiveThinking((prev) => [
              ...prev,
              { turn: Number(ev.turn || 1), text: String(ev.text || '') },
            ]);
          } else if (ev.type === 'tool_start') {
            const tname = String(ev.tool || '');
            setLiveStatus(
              isZh ? `正在执行：${toolDisplayName(tname, true)}...` : `Running ${tname}...`
            );
            setLiveTools((prev) => [
              ...prev,
              {
                id: `${ev.turn}-${tname}-${prev.length}`,
                turn: Number(ev.turn || 1),
                tool: tname,
                args: (ev.args as Record<string, unknown>) || {},
                status: 'running',
              },
            ]);
          } else if (ev.type === 'tool_done') {
            const tname = String(ev.tool || '');
            const acts = (ev.actions as GlobalChatUiAction[]) || [];
            if (acts.some((a) => a.type === 'refresh')) {
              shouldRefreshApp = true;
            }
            setLiveTools((prev) => {
              const next = [...prev];
              for (let i = next.length - 1; i >= 0; i -= 1) {
                if (next[i].tool === tname && next[i].status === 'running') {
                  next[i] = { ...next[i], status: 'done', preview: String(ev.preview || '') };
                  break;
                }
              }
              return next;
            });
          } else if (ev.type === 'done') {
            const am = ev.assistant_message as GlobalChatMessage | undefined;
            const updatedChat = ev.chat as GlobalChatSession | undefined;
            const acts = (ev.ui_actions as GlobalChatUiAction[]) || [];
            if (acts.some((a) => a.type === 'refresh')) {
              shouldRefreshApp = true;
            }
            if (am) {
              setMessages((prev) => [...prev, am]);
            }
            if (updatedChat) {
              setChats((prev) =>
                prev
                  .map((c) => (c.chat_id === updatedChat.chat_id ? updatedChat : c))
                  .sort(
                    (a, b) =>
                      (a.pinned ? 0 : 1) - (b.pinned ? 0 : 1) || b.updated_at - a.updated_at
                  )
              );
            }
          } else if (ev.type === 'error') {
            setErrorMsg(String(ev.error || 'Unknown error'));
          }
        }
      }

      if (shouldRefreshApp) {
        onRefresh();
      }
    } catch (err) {
      if ((err as Error).name !== 'AbortError') {
        setErrorMsg(String(err));
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
      setLiveStatus('');
      setLiveThinking([]);
      setLiveTools([]);
    }
  };

  const quickCommands = isZh
    ? [
        {
          icon: <ShieldCheck className="h-3.5 w-3.5 text-[#147a57]" />,
          title: '全局态势盘点',
          prompt: '帮我汇总当前所有任务状态、环境就绪情况以及最新高优先级存活漏洞 Top 5',
        },
        {
          icon: <Swords className="h-3.5 w-3.5 text-[#0f665d]" />,
          title: '赛场实况与出击建议',
          prompt: '查看当前赛场实时排名和还有余分的题目，推荐我下一步优先打哪一道题',
        },
        {
          icon: <Sparkles className="h-3.5 w-3.5 text-[#1d4f8a]" />,
          title: '一键发起审计任务',
          prompt: '帮我发起一个 arkcompiler_ets_runtime 的 0day 深度挖掘任务，子目录选 ecmascript/containers',
        },
        {
          icon: <FolderGit2 className="h-3.5 w-3.5 text-[#a36114]" />,
          title: '代码仓与版本管理',
          prompt: '列出当前已配置的代码仓资产和本地源码版本配置，检查有没有缺失仓库',
        },
      ]
    : [
        {
          icon: <ShieldCheck className="h-3.5 w-3.5 text-[#147a57]" />,
          title: 'Global Operations Brief',
          prompt: 'Summarize all active/recent tasks, environment readiness, and top 5 survived findings.',
        },
        {
          icon: <Swords className="h-3.5 w-3.5 text-[#0f665d]" />,
          title: 'Live Contest Strategy',
          prompt: 'Check live contest standings and unsolved challenges, and recommend the best next target.',
        },
        {
          icon: <Sparkles className="h-3.5 w-3.5 text-[#1d4f8a]" />,
          title: 'Launch Audit Task',
          prompt: 'Start a 0day audit task on arkcompiler_ets_runtime subdir ecmascript/containers.',
        },
        {
          icon: <FolderGit2 className="h-3.5 w-3.5 text-[#a36114]" />,
          title: 'Repo & Profile Check',
          prompt: 'List all configured repositories and local source profiles, flagging any missing repos.',
        },
      ];

  const renderChatRow = (c: GlobalChatSession) => {
    const isSel = c.chat_id === activeChatId;
    const isRenaming = renamingId === c.chat_id;
    return (
      <div
        key={c.chat_id}
        className={`group relative rounded-lg px-2.5 py-2 transition ${
          isSel
            ? 'bg-white border border-[#c4d2ce] shadow-2xs'
            : 'border border-transparent hover:bg-[#e9efed]'
        }`}
      >
        {isRenaming ? (
          <div className="flex items-center gap-1">
            <input
              autoFocus
              value={renameVal}
              onChange={(e) => setRenameVal(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void handleRenameCommit(c.chat_id);
                if (e.key === 'Escape') setRenamingId(null);
              }}
              onBlur={() => void handleRenameCommit(c.chat_id)}
              className="w-full rounded border border-[#121b1a] bg-white px-1.5 py-0.5 text-xs text-[#121b1a]"
            />
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setActiveChatId(c.chat_id)}
            className="w-full text-left pr-8"
          >
            <div className="flex items-center gap-1.5">
              {c.pinned && <Pin className="h-2.5 w-2.5 shrink-0 text-[#0f665d]" />}
              <span className="truncate text-xs font-semibold text-[#121b1a]">{c.title}</span>
            </div>
            <div className="mt-0.5 flex items-center justify-between gap-1 text-[10.5px] text-[#7b8e8a]">
              <span className="truncate">{c.preview || (isZh ? '暂无消息' : 'Empty thread')}</span>
              <span className="shrink-0 font-mono text-[9.5px]">{fmtAgo(c.updated_at)}</span>
            </div>
          </button>
        )}

        {!isRenaming && (
          <button
            type="button"
            aria-label={isZh ? '更多操作' : 'More actions'}
            onClick={(e) => {
              e.stopPropagation();
              if (menuState?.chatId === c.chat_id) {
                setMenuState(null);
                return;
              }
              const rect = e.currentTarget.getBoundingClientRect();
              const menuH = 128;
              const menuW = 148;
              const top =
                rect.bottom + 6 + menuH > window.innerHeight
                  ? Math.max(8, rect.top - menuH - 6)
                  : rect.bottom + 4;
              const left = Math.min(window.innerWidth - menuW - 8, Math.max(8, rect.right - menuW));
              setMenuState({ chatId: c.chat_id, top, left });
            }}
            className={`absolute right-1.5 top-2 rounded-md p-1 transition ${
              menuState?.chatId === c.chat_id
                ? 'bg-[#d5dfdc] text-[#121b1a] opacity-100'
                : isSel
                ? 'text-[#5f726e] opacity-80 hover:bg-[#e9efed] hover:text-[#121b1a] hover:opacity-100'
                : 'text-[#7b8e8a] opacity-40 group-hover:opacity-100 hover:bg-[#d5dfdc] hover:text-[#121b1a]'
            }`}
          >
            <MoreHorizontal className="h-4 w-4" />
          </button>
        )}
      </div>
    );
  };

  const menuTargetChat = menuState ? chats.find((x) => x.chat_id === menuState.chatId) || null : null;

  return (
    <div className="studio-card grid h-[calc(100vh-148px)] min-h-[620px] grid-cols-1 overflow-hidden lg:grid-cols-12">
      {/* Left Conversation Rail (3 cols) */}
      <div className="flex flex-col border-b border-[#d5dfdc] bg-[#f8fafa] lg:col-span-3 lg:border-b-0 lg:border-r">
        <div className="flex items-center justify-between gap-2 border-b border-[#d5dfdc] p-3">
          <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#121b1a]">
            <MessageSquare className="h-3.5 w-3.5 text-[#0f665d]" />
            {isZh ? '总控会话' : 'Sessions'}
          </span>
          <button
            type="button"
            onClick={() => void handleNewChat()}
            className="inline-flex items-center gap-1 rounded-md bg-[#121b1a] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#1b2e2c] transition"
          >
            <Plus className="h-3 w-3" />
            {isZh ? '新对话' : 'New'}
          </button>
        </div>

        <div className="flex-1 space-y-3 overflow-y-auto p-2">
          {loadingList ? (
            <div className="p-4 text-center text-xs text-[#7b8e8a]">
              {isZh ? '加载对话列表...' : 'Loading...'}
            </div>
          ) : (
            <>
              {pinnedChats.length > 0 && (
                <div className="space-y-1">
                  <div className="px-2 text-[10px] font-semibold uppercase tracking-wide text-[#7b8e8a]">
                    {isZh ? '置顶对话' : 'Pinned'}
                  </div>
                  {pinnedChats.map(renderChatRow)}
                </div>
              )}
              <div className="space-y-1">
                {pinnedChats.length > 0 && (
                  <div className="px-2 text-[10px] font-semibold uppercase tracking-wide text-[#7b8e8a]">
                    {isZh ? '近期对话' : 'Recent'}
                  </div>
                )}
                {regularChats.map(renderChatRow)}
              </div>
            </>
          )}
        </div>

        {/* Live Agent Runtime Strip */}
        <div className="border-t border-[#d5dfdc] bg-[#f2f5f4] px-3 py-2.5 font-mono text-[10.5px] text-[#495b58] space-y-1">
          <div className="flex items-center justify-between">
            <span>{isZh ? '运行中任务' : 'Running'}</span>
            <span
              className={`font-bold ${
                (dashboard?.stats.running_tasks || 0) > 0 ? 'text-[#147a57]' : 'text-[#121b1a]'
              }`}
            >
              {dashboard?.stats.running_tasks || 0} / {dashboard?.stats.total_campaigns || 0}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>{isZh ? '累计存活漏洞' : 'Survived'}</span>
            <span className="font-bold text-[#147a57]">{dashboard?.stats.total_survived || 0}</span>
          </div>
          <div className="flex items-center justify-between">
            <span>{isZh ? '当前主模型' : 'Model'}</span>
            <span className="truncate max-w-[120px] font-semibold text-[#121b1a]">
              {dashboard?.readiness.model || 'GLM-5.3-Flash'}
            </span>
          </div>
        </div>
      </div>

      {/* Right Main Commander Conversation Pane (9 cols) */}
      <div className="flex min-h-0 flex-col bg-white lg:col-span-9">
        {/* Chat Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <img
              src="/arkhound_icon.svg?v=1.0.0-celadon"
              alt="ArkHound"
              className="h-7 w-7 shrink-0 rounded-md border border-[#c4d2ce]"
            />
            <div className="min-w-0">
              <div className="truncate text-xs font-bold text-[#121b1a]">
                {activeChat?.title || (isZh ? 'ArkHound 全局总控对话' : 'ArkHound Global Commander')}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-[#5f726e]">
                {(isZh
                  ? ['任务调度', '漏洞处置', '源码检索', '赛题提交', '系统配置']
                  : ['Tasks', 'Findings', 'Source Code', 'Contest', 'Settings']
                ).map((cap) => (
                  <span key={cap} className="rounded bg-[#e9efed] px-1.5 py-0.25 text-[#495b58]">
                    {cap}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={streaming || messages.length === 0}
            onClick={() => void handleClearChat()}
            className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2.5 py-1 text-[11px] font-medium text-[#495b58] hover:border-[#121b1a] hover:text-[#121b1a] disabled:opacity-45"
          >
            <Eraser className="h-3 w-3" />
            {isZh ? '清空记录' : 'Clear'}
          </button>
        </div>

        {/* Message Stream */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          {loadingMsgs ? (
            <div className="flex h-full items-center justify-center text-xs text-[#7b8e8a]">
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              {isZh ? '正在读取历史会话...' : 'Loading messages...'}
            </div>
          ) : messages.length === 0 && !streaming ? (
            <div className="mx-auto flex h-full max-w-2xl flex-col items-center justify-center space-y-5 py-6">
              <div className="text-center space-y-1.5">
                <img
                  src="/arkhound_icon.svg?v=1.0.0-celadon"
                  alt="ArkHound"
                  className="mx-auto h-12 w-12 rounded-xl border border-[#c4d2ce] shadow-xs"
                />
                <h3 className="font-editorial text-lg font-bold text-[#121b1a]">
                  {isZh ? 'ArkHound 全局总控 Agent' : 'ArkHound Global Commander'}
                </h3>
                <p className="text-xs text-[#5f726e]">
                  {isZh
                    ? '直接用自然语言指挥整个控制台：发起/停止/继续任何编号任务、查漏洞、跑反证与 L2/L3 探索、读源码、看排行榜或改模型配置。'
                    : 'Control every part of ArkHound in natural language: tasks, findings, refalsify, L2/L3 exploration, source code, contest ops, and settings.'}
                </p>
              </div>

              <div className="grid w-full grid-cols-1 gap-2.5 sm:grid-cols-2">
                {quickCommands.map((qc) => (
                  <button
                    key={qc.title}
                    type="button"
                    onClick={() => void sendMessage(qc.prompt)}
                    className="rounded-lg border border-[#d5dfdc] bg-[#f8fafa] p-3 text-left transition hover:border-[#121b1a] hover:bg-white"
                  >
                    <div className="flex items-center gap-1.5 text-xs font-bold text-[#121b1a]">
                      {qc.icon}
                      <span>{qc.title}</span>
                    </div>
                    <div className="mt-1 line-clamp-2 text-[11.5px] leading-snug text-[#495b58]">
                      {qc.prompt}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <>
              {messages.map((m) => {
                const isUser = m.role === 'user';
                const tools = m.tool_calls || [];
                const thoughts = m.thinking_steps || [];
                const actions = (m.ui_actions || []).filter(
                  (a) => a.type === 'open_task' || a.type === 'open_finding'
                );
                const hasTrace = tools.length > 0 || thoughts.length > 0;
                const traceOpen = Boolean(expandedTraces[m.msg_id]);

                if (isUser) {
                  return (
                    <div key={m.msg_id} className="flex justify-end">
                      <div className="max-w-[82%] rounded-xl rounded-tr-xs bg-[#121b1a] px-4 py-2.5 text-[13px] leading-relaxed text-[#f8fafa] whitespace-pre-wrap">
                        {m.content}
                      </div>
                    </div>
                  );
                }

                return (
                  <div key={m.msg_id} className="flex items-start gap-2.5">
                    <img
                      src="/arkhound_icon.svg?v=1.0.0-celadon"
                      alt="ArkHound"
                      className="mt-0.5 h-7 w-7 shrink-0 rounded-md border border-[#c4d2ce]"
                    />
                    <div className="min-w-0 flex-1 space-y-2">
                      {/* Collapsible Execution Trace */}
                      {hasTrace && (
                        <div className="rounded-lg border border-[#d5dfdc] bg-[#f8fafa] overflow-hidden">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedTraces((prev) => ({ ...prev, [m.msg_id]: !prev[m.msg_id] }))
                            }
                            className="flex w-full items-center justify-between px-3 py-1.5 text-[11px] font-medium text-[#495b58] hover:bg-[#edf2f0]"
                          >
                            <span className="inline-flex items-center gap-1.5">
                              {traceOpen ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                              <Wrench className="h-3 w-3 text-[#1d4f8a]" />
                              {isZh
                                ? `已调用 ${tools.length} 个控制工具${thoughts.length > 0 ? ` · ${thoughts.length} 步思考` : ''}`
                                : `Executed ${tools.length} tool(s)`}
                            </span>
                            <span className="font-mono text-[10px] text-[#7b8e8a]">
                              {tools.map((tc) => toolDisplayName(tc.tool, isZh)).slice(0, 3).join(' · ')}
                              {tools.length > 3 ? ` +${tools.length - 3}` : ''}
                            </span>
                          </button>

                          {traceOpen && (
                            <div className="border-t border-[#d5dfdc] bg-white p-2.5 space-y-2 text-[11px]">
                              {thoughts.map((th, idx) => (
                                <div
                                  key={`th-${idx}`}
                                  className="rounded border border-[#e9efed] bg-[#f8fafa] px-2.5 py-1.5 text-[#495b58]"
                                >
                                  <div className="font-mono text-[10px] font-semibold text-[#7b8e8a]">
                                    思考 #{th.turn || idx + 1}
                                  </div>
                                  <div className="mt-0.5 whitespace-pre-wrap">{th.text}</div>
                                </div>
                              ))}
                              {tools.map((tc, idx) => (
                                <div
                                  key={`tc-${idx}`}
                                  className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-2.5 py-1.5 space-y-1"
                                >
                                  <div className="flex items-center justify-between gap-2 font-mono text-[10.5px]">
                                    <span className="font-bold text-[#1d4f8a]">
                                      {toolDisplayName(tc.tool, isZh)} ({tc.tool})
                                    </span>
                                    <span className="truncate max-w-[280px] text-[#5f726e]">
                                      {JSON.stringify(tc.args)}
                                    </span>
                                  </div>
                                  {tc.preview && (
                                    <pre className="max-h-28 overflow-auto rounded bg-white p-1.5 font-mono text-[10px] text-[#374744] whitespace-pre-wrap">
                                      {tc.preview}
                                    </pre>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {/* Main Answer Body */}
                      <div className="rounded-xl rounded-tl-xs border border-[#d5dfdc] bg-white px-4 py-3 shadow-2xs">
                        <MarkdownContent content={m.content} />

                        {/* Interactive Action Chips */}
                        {actions.length > 0 && (
                          <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-[#e9efed] pt-2.5">
                            {actions.map((act, idx) => {
                              if (act.type === 'open_task' && act.ws_id) {
                                return (
                                  <button
                                    key={idx}
                                    type="button"
                                    onClick={() => onOpenTask(act.ws_id!, act.task_id)}
                                    className="inline-flex items-center gap-1 rounded-md border border-[#121b1a] bg-[#121b1a] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#1b2e2c]"
                                  >
                                    {act.label || `打开任务 ${act.task_id}`}
                                    <ArrowUpRight className="h-3 w-3" />
                                  </button>
                                );
                              }
                              if (act.type === 'open_finding' && act.ws_id && act.finding_id) {
                                return (
                                  <button
                                    key={idx}
                                    type="button"
                                    onClick={() => onOpenFinding(act.ws_id!, act.finding_id!)}
                                    className="inline-flex items-center gap-1 rounded-md border border-[#b3cdee] bg-[#e6eff9] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#1d4f8a] hover:bg-[#dce9f7]"
                                  >
                                    {act.label || act.finding_id}
                                    <ArrowUpRight className="h-3 w-3" />
                                  </button>
                                );
                              }
                              return null;
                            })}
                          </div>
                        )}
                      </div>

                      {/* Subtle Meta Footer */}
                      {(m.model || m.cost_usd !== undefined) && (
                        <div className="flex flex-wrap items-center gap-2 px-1 font-mono text-[10px] text-[#7b8e8a]">
                          {m.model && <span>{m.model}</span>}
                          {m.latency_ms ? <span>· {(m.latency_ms / 1000).toFixed(1)}s</span> : null}
                          {m.cost_usd !== undefined ? <span>· {fmtUsd(m.cost_usd)}</span> : null}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}

              {/* Live Streaming Execution Card */}
              {streaming && (
                <div className="flex items-start gap-2.5">
                  <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[#0f665d] text-white">
                    <Loader2 className="h-4 w-4 animate-spin" />
                  </div>
                  <div className="min-w-0 flex-1 rounded-xl border border-[#9ed2cb] bg-[#e2f2f0]/65 p-3.5 space-y-2.5">
                    <div className="flex items-center justify-between text-xs font-semibold text-[#0f665d]">
                      <span className="inline-flex items-center gap-1.5">
                        <Sparkles className="h-3.5 w-3.5" />
                        {liveStatus || (isZh ? '全局总控 Agent 思考中...' : 'Thinking...')}
                      </span>
                    </div>

                    {liveThinking.length > 0 && (
                      <div className="space-y-1">
                        {liveThinking.map((th, idx) => (
                          <div
                            key={idx}
                            className="rounded border border-[#d4e4f5] bg-white/85 px-2.5 py-1.5 text-[11.5px] text-[#334155] whitespace-pre-wrap"
                          >
                            {th.text}
                          </div>
                        ))}
                      </div>
                    )}

                    {liveTools.length > 0 && (
                      <div className="space-y-1">
                        {liveTools.map((lt) => (
                          <div
                            key={lt.id}
                            className="flex items-center justify-between gap-2 rounded border border-[#d4e4f5] bg-white px-2.5 py-1.5 font-mono text-[11px]"
                          >
                            <span className="inline-flex items-center gap-1.5 text-[#121b1a]">
                              {lt.status === 'running' ? (
                                <Loader2 className="h-3 w-3 animate-spin text-[#1d4f8a]" />
                              ) : (
                                <Check className="h-3 w-3 text-[#147a57]" />
                              )}
                              <span className="font-semibold">{toolDisplayName(lt.tool, isZh)}</span>
                            </span>
                            <span className="truncate max-w-[300px] text-[10px] text-[#5f726e]">
                              {JSON.stringify(lt.args)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {errorMsg && (
                <div className="rounded-lg border border-[#edb9b3] bg-[#fceae8] px-3.5 py-2 text-xs text-[#a42f22]">
                  {errorMsg}
                </div>
              )}
              <div ref={endRef} />
            </>
          )}
        </div>

        {/* Bottom Composer */}
        <div className="border-t border-[#d5dfdc] bg-[#f8fafa] p-3">
          <div className="rounded-lg border border-[#c4d2ce] bg-white p-2 focus-within:border-[#121b1a] transition">
            <textarea
              rows={2}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void sendMessage();
                }
              }}
              placeholder={
                isZh
                  ? '输入指令管理整个 ArkHound（例如：“把 #17 继续深挖 +10”、“发起 sensors_medical_sensor 的 0day 挖掘”、“查看未解赛题”）… Enter 发送'
                  : 'Command ArkHound (e.g. "continue task #17 +10", "audit sensors_medical_sensor", "show live contest")... Enter to send'
              }
              className="w-full resize-none bg-transparent px-1.5 py-1 text-xs leading-relaxed text-[#121b1a] placeholder:text-[#8fa29e] focus:outline-none"
            />
            <div className="mt-1.5 flex items-center justify-between gap-2 border-t border-[#e9efed] pt-1.5">
              <div className="flex items-center gap-2 text-[11px] text-[#5f726e]">
                <select
                  value={selectedModel}
                  onChange={(e) => setSelectedModel(e.target.value)}
                  title={isZh ? '选择对话模型' : 'Select model'}
                  className="rounded border border-[#c4d2ce] bg-[#f8fafa] px-2 py-0.5 font-mono text-[10.5px] font-medium text-[#121b1a]"
                >
                  {availableModels.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
                <span className="hidden sm:inline text-[10.5px] text-[#7b8e8a]">
                  {isZh ? 'Enter 发送 · Shift+Enter 换行' : 'Enter send · Shift+Enter newline'}
                </span>
              </div>

              {streaming ? (
                <button
                  type="button"
                  onClick={handleStopStream}
                  className="inline-flex items-center gap-1 rounded-md bg-[#c23b2b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#93271c]"
                >
                  <Square className="h-3 w-3" />
                  {isZh ? '中止' : 'Stop'}
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!draft.trim()}
                  onClick={() => void sendMessage()}
                  className="inline-flex items-center gap-1 rounded-md bg-[#121b1a] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#1b2e2c] disabled:opacity-40"
                >
                  <Send className="h-3.5 w-3.5" />
                  {isZh ? '发送' : 'Send'}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Floating Conversation Action Menu (Rename / Pin / Delete) */}
      {menuState && menuTargetChat && (
        <div
          ref={menuRef}
          style={{ top: menuState.top, left: menuState.left }}
          className="fixed z-50 w-[148px] overflow-hidden rounded-xl border border-[#d5dfdc] bg-white py-1 shadow-lg"
        >
          <button
            type="button"
            onClick={() => {
              setRenamingId(menuTargetChat.chat_id);
              setRenameVal(menuTargetChat.title);
              setMenuState(null);
            }}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs font-medium text-[#121b1a] hover:bg-[#f2f5f4] transition"
          >
            <Pencil className="h-3.5 w-3.5 text-[#495b58]" />
            <span>{isZh ? '重命名' : 'Rename'}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setMenuState(null);
              void handleTogglePin(menuTargetChat);
            }}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs font-medium text-[#121b1a] hover:bg-[#f2f5f4] transition"
          >
            {menuTargetChat.pinned ? (
              <PinOff className="h-3.5 w-3.5 text-[#495b58]" />
            ) : (
              <Pin className="h-3.5 w-3.5 text-[#495b58]" />
            )}
            <span>
              {menuTargetChat.pinned ? (isZh ? '取消置顶' : 'Unpin') : isZh ? '置顶' : 'Pin'}
            </span>
          </button>

          <div className="my-1 border-t border-[#e9efed]" />

          <button
            type="button"
            onClick={() => {
              setMenuState(null);
              void handleDeleteChat(menuTargetChat.chat_id);
            }}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs font-medium text-[#dc2626] hover:bg-[#fef2f2] transition"
          >
            <Trash2 className="h-3.5 w-3.5 text-[#dc2626]" />
            <span>{isZh ? '删除' : 'Delete'}</span>
          </button>
        </div>
      )}
    </div>
  );
}
