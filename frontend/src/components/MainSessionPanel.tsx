import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  Brain,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Compass,
  Loader2,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
} from 'lucide-react';
import { api, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { MainSessionBrief, MainSessionMessage } from '../types';
import { MarkdownContent } from './MarkdownContent';

interface Props {
  ws: string;
  taskId?: string;
  isRunning: boolean;
  onOpenFinding: (findingId: string) => void;
  onOpenNode: (nodeId: string) => void;
  onOpenMission: () => void;
}

function fmtClock(tsSec: number | undefined): string {
  if (!tsSec) return '';
  const d = new Date(tsSec * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

type LiveStep =
  | { id: string; kind: 'thinking'; turn: number; text: string }
  | { id: string; kind: 'thought'; turn: number; text: string }
  | {
      id: string;
      kind: 'tool';
      turn: number;
      tool: string;
      args: Record<string, unknown>;
      done: boolean;
      preview?: string;
      durationMs?: number;
    };

function ToolTraceAccordion({
  tools,
  thinkingSteps,
  costUsd,
  latencyMs,
  isZh,
}: {
  tools: NonNullable<MainSessionMessage['tool_calls']>;
  thinkingSteps?: MainSessionMessage['thinking_steps'];
  costUsd?: number;
  latencyMs?: number;
  isZh: boolean;
}) {
  const [open, setOpen] = useState(false);
  const thoughtCount = thinkingSteps?.length || 0;
  if (!tools.length && !thoughtCount) return null;

  return (
    <div className="mb-2.5 rounded-md border border-[#e6e2d8] bg-[#faf8f4]">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-[11px] text-[#57534e] hover:text-[#18181b]"
      >
        <span className="inline-flex items-center gap-1.5">
          {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          <Wrench className="h-3 w-3 text-[#1e40af]" />
          <span>
            {isZh
              ? `思考与执行过程（${tools.length} 次工具调用${thoughtCount ? ` · ${thoughtCount} 段推演` : ''}）`
              : `Reasoning & Tools (${tools.length} tool call(s))`}
          </span>
        </span>
        <span className="text-[10.5px] text-[#8c857b]">
          {latencyMs ? `${(latencyMs / 1000).toFixed(1)}s` : ''}
          {costUsd !== undefined ? ` · ${fmtUsd(costUsd)}` : ''}
        </span>
      </button>
      {open && (
        <div className="divide-y divide-[#ece8df] border-t border-[#e6e2d8] px-3 py-1.5 font-mono text-[10.5px]">
          {(thinkingSteps || []).map((st, idx) => (
            <div key={`th-${idx}`} className="py-1.5 text-[#57534e]">
              <div className="mb-0.5 inline-flex items-center gap-1 font-semibold text-[#9a5b13]">
                <Brain className="h-3 w-3" />
                {isZh ? `第 ${st.turn || idx + 1} 轮思考` : `Turn ${st.turn || idx + 1} Thought`}
              </div>
              <div className="whitespace-pre-wrap text-[10.5px] leading-relaxed">{st.text}</div>
            </div>
          ))}
          {tools.map((tc, i) => (
            <div key={i} className="py-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="rounded bg-[#eef2fb] px-1.5 py-0.5 font-semibold text-[#1e40af]">
                  {tc.tool}
                </span>
                <span className="truncate text-[#57534e]">{JSON.stringify(tc.args)}</span>
              </div>
              {tc.preview && (
                <pre className="mt-1 max-h-24 overflow-auto whitespace-pre-wrap rounded bg-white p-2 text-[10px] text-[#44403c] border border-[#ece8df]">
                  {tc.preview}
                </pre>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function MainSessionPanel({
  ws,
  taskId,
  isRunning,
  onOpenFinding,
  onOpenNode,
  onOpenMission,
}: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';

  const [brief, setBrief] = useState<MainSessionBrief | null>(null);
  const [messages, setMessages] = useState<MainSessionMessage[]>([]);
  const [sourceEnabled, setSourceEnabled] = useState(false);
  const [loading, setLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [liveSteps, setLiveSteps] = useState<LiveStep[]>([]);
  const [liveModel, setLiveModel] = useState<string>('');
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  const loadSession = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.taskMainSession(ws, taskId);
      setBrief(res.brief);
      setMessages(res.messages || []);
      setSourceEnabled(res.source_tools_enabled);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSession();
  }, [ws, taskId]);

  // Keep brief fresh while task is actively running without overwriting pending draft
  useEffect(() => {
    if (!isRunning) return;
    const id = window.setInterval(() => {
      api
        .taskMainSession(ws, taskId)
        .then((res) => {
          setBrief(res.brief);
          setSourceEnabled(res.source_tools_enabled);
        })
        .catch(() => {});
    }, 6000);
    return () => window.clearInterval(id);
  }, [ws, taskId, isRunning]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, sending, liveSteps.length]);

  const sendMessage = async (textOverride?: string) => {
    const text = (textOverride ?? draft).trim();
    if (!text || sending) return;
    setDraft('');
    setError(null);
    setSending(true);
    setLiveSteps([]);
    setLiveModel('');

    const optimisticUser: MainSessionMessage = {
      msg_id: `TMP-${Date.now()}`,
      ts: Date.now() / 1000,
      role: 'user',
      content: text,
    };
    setMessages((prev) => [...prev, optimisticUser]);

    try {
      const resp = await fetch('/api/tasks/main-session/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ws_id: ws,
          task_id: taskId,
          message: text,
          tier: 2,
        }),
      });
      if (!resp.ok || !resp.body) {
        throw new Error((await resp.text()) || `HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      let finished = false;

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const frames = buf.split('\n\n');
        buf = frames.pop() || '';
        for (const frame of frames) {
          const dataLine = frame
            .split('\n')
            .filter((l) => l.startsWith('data:'))
            .map((l) => l.slice(5).trim())
            .join('\n');
          if (!dataLine) continue;
          let ev: Record<string, unknown>;
          try {
            ev = JSON.parse(dataLine);
          } catch {
            continue;
          }
          const et = String(ev.type || '');
          if (et === 'start') {
            if (ev.model) setLiveModel(String(ev.model));
            if (typeof ev.source_tools_enabled === 'boolean') setSourceEnabled(ev.source_tools_enabled);
          } else if (et === 'thinking') {
            setLiveSteps((prev) => [
              ...prev,
              {
                id: `thk-${Date.now()}-${prev.length}`,
                kind: 'thinking',
                turn: Number(ev.turn || 1),
                text: String(ev.text || ''),
              },
            ]);
          } else if (et === 'thought') {
            setLiveSteps((prev) => [
              ...prev,
              {
                id: `tht-${Date.now()}-${prev.length}`,
                kind: 'thought',
                turn: Number(ev.turn || 1),
                text: String(ev.text || ''),
              },
            ]);
          } else if (et === 'tool_start') {
            setLiveSteps((prev) => [
              ...prev,
              {
                id: `tl-${Date.now()}-${prev.length}`,
                kind: 'tool',
                turn: Number(ev.turn || 1),
                tool: String(ev.tool || ''),
                args: (ev.args as Record<string, unknown>) || {},
                done: false,
              },
            ]);
          } else if (et === 'tool_result') {
            setLiveSteps((prev) => {
              const next = [...prev];
              for (let i = next.length - 1; i >= 0; i--) {
                const it = next[i];
                if (it.kind === 'tool' && !it.done && it.tool === String(ev.tool || '')) {
                  next[i] = {
                    ...it,
                    done: true,
                    preview: String(ev.preview || ''),
                    durationMs: Number(ev.duration_ms || 0),
                  };
                  return next;
                }
              }
              return [
                ...next,
                {
                  id: `tlr-${Date.now()}-${next.length}`,
                  kind: 'tool',
                  turn: Number(ev.turn || 1),
                  tool: String(ev.tool || ''),
                  args: (ev.args as Record<string, unknown>) || {},
                  done: true,
                  preview: String(ev.preview || ''),
                  durationMs: Number(ev.duration_ms || 0),
                },
              ];
            });
          } else if (et === 'error') {
            throw new Error(String(ev.error || 'Main session stream error'));
          } else if (et === 'done') {
            finished = true;
            if (ev.brief) setBrief(ev.brief as MainSessionBrief);
            if (typeof ev.source_tools_enabled === 'boolean') setSourceEnabled(ev.source_tools_enabled);
            const uMsg = ev.user_message as MainSessionMessage;
            const aMsg = ev.assistant_message as MainSessionMessage;
            setMessages((prev) => [
              ...prev.filter((m) => m.msg_id !== optimisticUser.msg_id),
              uMsg,
              aMsg,
            ]);
          }
        }
      }
      if (!finished) {
        await loadSession();
      }
    } catch (err) {
      setError(String(err));
      setMessages((prev) => prev.filter((m) => m.msg_id !== optimisticUser.msg_id));
      setDraft(text);
    } finally {
      setSending(false);
      setLiveSteps([]);
    }
  };

  const handleClear = async () => {
    if (!messages.length || sending) return;
    await api.clearMainSession(ws).catch(() => {});
    setMessages([]);
  };

  const quickPrompts = isZh
    ? [
        '总结本任务目前所有存活漏洞，按真实可利用性和提交优先级排序',
        '帮我核查置信度最高的那个漏洞：查看源码上下文和上游调用链鉴权',
        '检查已拦截的误报（KILLED_FP）里有没有值得复查的潜在误杀',
        '分析当前未审队列里哪几个入口最值得优先深挖',
      ]
    : [
        'Summarize all SURVIVED findings in this task ranked by exploitability',
        'Verify the top finding directly in source and inspect upstream auth checks',
        'Review KILLED_FP findings to see if any real bug was falsely rejected',
        'Identify the highest-value unvisited surface entries to audit next',
      ];

  return (
    <div className="studio-card flex h-[660px] flex-col overflow-hidden">
      {/* Top Coordinator Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#18181b]">
            <Compass className="h-4 w-4 text-[#b83b24]" />
            {isZh ? '任务主会话 · 主控审计官' : 'Task Main Session · Coordinator'}
          </span>
          <span
            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${
              sourceEnabled
                ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                : 'border-[#dcd7cb] bg-white text-[#78716c]'
            }`}
          >
            <Code2 className="h-3 w-3" />
            {sourceEnabled
              ? isZh
                ? '已挂载源码只读工具'
                : 'Source Tools Mounted'
              : isZh
              ? '仅账本模式'
              : 'StateDB Only'}
          </span>
          {brief && (
            <span className="font-mono text-[11px] text-[#78716c]">
              {brief.covered_nodes}/{brief.total_nodes} {isZh ? '已审' : 'audited'} ·{' '}
              <strong className="text-[#157a54]">{brief.survived_count} SURVIVED</strong> · {brief.worker_count}{' '}
              Workers · {fmtUsd(brief.total_cost_usd)}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            onClick={loadSession}
            disabled={loading}
            className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2 py-1 text-[11px] font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            {isZh ? '刷新态势' : 'Refresh'}
          </button>
          {messages.length > 0 && (
            <button
              onClick={handleClear}
              disabled={sending}
              className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2 py-1 text-[11px] font-medium text-[#78716c] hover:border-[#b83b24] hover:text-[#b83b24]"
            >
              <Trash2 className="h-3 w-3" />
              {isZh ? '清空对话' : 'Clear'}
            </button>
          )}
        </div>
      </div>

      {/* Scrollable Conversation Thread */}
      <div className="flex-1 space-y-4 overflow-y-auto bg-[#f9f7f2] px-5 py-4">
        {/* Live Zero-Token Coordinator Opening Brief */}
        {brief && (
          <div className="rounded-lg border border-[#e2ddd3] bg-white p-4 shadow-2xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold text-[#18181b]">
                <Sparkles className="h-3.5 w-3.5 text-[#1e40af]" />
                <span>
                  {isZh
                    ? `主控态势简报 · ${brief.primary_repo || brief.ws_id}`
                    : `Coordinator Brief · ${brief.primary_repo || brief.ws_id}`}
                </span>
              </div>
              <button
                onClick={onOpenMission}
                className="inline-flex items-center gap-1 font-mono text-[10.5px] font-medium text-[#1e40af] hover:underline"
              >
                {isZh ? '查看 4 阶段战报' : 'Open Mission Monitor'} <ArrowRight className="h-3 w-3" />
              </button>
            </div>

            <p className="mt-2 text-xs leading-relaxed text-[#44403c]">
              {isZh
                ? `本任务共测绘 ${brief.total_nodes} 个攻击面入口（其中 ${brief.pre_auth_nodes} 处鉴权前热点），已由 ${brief.worker_count} 个子 Worker 覆盖 ${brief.covered_nodes} 个入口；当前证伪存活 ${brief.survived_count} 条、拦截误报 ${brief.killed_count} 条、待复核 ${brief.pending_count} 条。你可以直接在此主会话中向主控审计官追问任意漏洞细节、核查源码调用链或规划下一步挖掘重点。`
                : `Mapped ${brief.total_nodes} surface entries (${brief.pre_auth_nodes} pre-auth), covered ${brief.covered_nodes} via ${brief.worker_count} sub-workers: ${brief.survived_count} SURVIVED, ${brief.killed_count} KILLED_FP, ${brief.pending_count} pending. Ask the Coordinator below to verify findings in source, trace callers, or plan the next audit wave.`}
            </p>

            {/* Clickable Top Findings Chips */}
            {brief.top_findings.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t border-[#ece8df] pt-2.5">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#78716c]">
                  {isZh ? '核心战果速览（点击直达复核）' : 'Key Findings (Click to Inspect)'}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {brief.top_findings.map((f) => {
                    const shortFile = f.file_path.replace(/\\/g, '/').split('/').slice(-1)[0];
                    const isSurv = f.falsify_verdict === 'SURVIVED';
                    return (
                      <button
                        key={f.finding_id}
                        onClick={() => onOpenFinding(f.finding_id)}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] transition ${
                          isSurv
                            ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49] hover:border-[#157a54]'
                            : 'border-[#dcd7cb] bg-[#faf8f4] text-[#57534e] hover:border-[#18181b]'
                        }`}
                      >
                        {isSurv && <ShieldCheck className="h-3 w-3 shrink-0" />}
                        <span className="font-bold">{f.cwe_id || 'CWE-?'}</span>
                        <span className="max-w-[180px] truncate">
                          {shortFile}:{f.trigger_line}
                        </span>
                        <span className="opacity-70">({(f.confidence * 100).toFixed(0)}%)</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Top Unvisited Hotspots if no findings yet */}
            {brief.top_findings.length === 0 && brief.top_unvisited.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t border-[#ece8df] pt-2.5">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#78716c]">
                  {isZh ? '高优先级待审热点' : 'Top Priority Unvisited Hotspots'}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {brief.top_unvisited.slice(0, 4).map((n) => (
                    <button
                      key={n.node_id}
                      onClick={() => onOpenNode(n.node_id)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-[#faf8f4] px-2 py-1 font-mono text-[11px] text-[#18181b] hover:border-[#18181b]"
                    >
                      <span className="font-bold text-[#1e40af]">P{n.priority_score.toFixed(0)}</span>
                      <span className="max-w-[190px] truncate">{n.symbol}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Quick Starter Prompts (shown when chat is empty) */}
        {messages.length === 0 && (
          <div className="space-y-2">
            <div className="font-mono text-[10.5px] text-[#8c857b]">
              {isZh ? '快捷指挥指令：' : 'Quick Coordinator Prompts:'}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {quickPrompts.map((qp) => (
                <button
                  key={qp}
                  type="button"
                  disabled={sending}
                  onClick={() => sendMessage(qp)}
                  className="flex items-center justify-between gap-2 rounded-lg border border-[#e2ddd3] bg-white px-3.5 py-2.5 text-left text-xs text-[#292524] transition hover:border-[#18181b] hover:bg-[#faf8f4]"
                >
                  <span className="leading-snug">{qp}</span>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#8c857b]" />
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Conversation Messages */}
        {messages.map((m) => {
          const isUser = m.role === 'user';
          return (
            <div key={m.msg_id} className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}>
              <div
                className={`max-w-[88%] rounded-lg border px-4 py-3 text-xs leading-relaxed shadow-2xs ${
                  isUser
                    ? 'border-[#d6d0c4] bg-[#ece8df] text-[#18181b]'
                    : 'border-[#e2ddd3] bg-white text-[#18181b]'
                }`}
              >
                <div className="mb-1.5 flex items-center justify-between gap-3 font-mono text-[10px] text-[#78716c]">
                  <span className="inline-flex items-center gap-1 font-semibold">
                    {isUser ? (
                      <>
                        <MessageSquare className="h-3 w-3" /> {isZh ? '指挥员' : 'Operator'}
                      </>
                    ) : (
                      <>
                        <Compass className="h-3 w-3 text-[#b83b24]" />
                        {isZh ? '主控审计官' : 'Coordinator'}
                        {m.model ? ` · ${m.model}` : ''}
                      </>
                    )}
                  </span>
                  <span>
                    {fmtClock(m.ts)}
                    {!isUser && m.cost_usd !== undefined ? ` · ${fmtUsd(m.cost_usd)}` : ''}
                  </span>
                </div>

                {!isUser && ((m.tool_calls && m.tool_calls.length > 0) || (m.thinking_steps && m.thinking_steps.length > 0)) && (
                  <ToolTraceAccordion
                    tools={m.tool_calls || []}
                    thinkingSteps={m.thinking_steps}
                    costUsd={m.cost_usd}
                    latencyMs={m.latency_ms}
                    isZh={isZh}
                  />
                )}

                {isUser ? (
                  <div className="whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-[#1c1917]">
                    {m.content}
                  </div>
                ) : (
                  <MarkdownContent content={m.content} className="text-[12.5px]" />
                )}

                {!isUser && m.finding_refs && m.finding_refs.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-[#ece8df] pt-2">
                    {m.finding_refs.map((fid) => (
                      <button
                        key={fid}
                        onClick={() => onOpenFinding(fid)}
                        className="inline-flex items-center gap-1 rounded border border-[#c7d4f2] bg-[#eef2fb] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#1e40af] hover:border-[#1e40af]"
                      >
                        {fid} <ArrowRight className="h-2.5 w-2.5" />
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          );
        })}

        {sending && (
          <div className="flex justify-start">
            <div className="w-full max-w-[88%] rounded-lg border border-[#dfd9cc] bg-white p-3.5 text-xs shadow-2xs space-y-2.5">
              <div className="flex items-center justify-between gap-2 border-b border-[#ece8df] pb-2">
                <span className="inline-flex items-center gap-2 font-semibold text-[#18181b]">
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#b83b24]" />
                  {isZh ? '实时思考与执行过程' : 'Live Reasoning & Execution'}
                  {liveModel && (
                    <span className="rounded bg-[#f4f2ec] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#57534e]">
                      {liveModel}
                    </span>
                  )}
                </span>
                <span className="font-mono text-[10px] text-[#8c857b]">
                  {isZh ? `已记录 ${liveSteps.length} 步` : `${liveSteps.length} step(s)`}
                </span>
              </div>

              {liveSteps.length === 0 ? (
                <div className="font-mono text-[11px] text-[#78716c]">
                  {isZh ? '正在建立上下文快照并唤醒主控审计官...' : 'Building context snapshot...'}
                </div>
              ) : (
                <div className="space-y-1.5 font-mono text-[11px]">
                  {liveSteps.map((st) => {
                    if (st.kind === 'thinking') {
                      return (
                        <div key={st.id} className="flex items-center gap-2 text-[#78716c]">
                          <Brain className="h-3.5 w-3.5 shrink-0 text-[#9a5b13]" />
                          <span>{st.text}</span>
                        </div>
                      );
                    }
                    if (st.kind === 'thought') {
                      return (
                        <div
                          key={st.id}
                          className="rounded border border-[#ecd5a7] bg-[#fffcf5] px-2.5 py-1.5 text-[11px] text-[#57534e] whitespace-pre-wrap"
                        >
                          <div className="mb-0.5 text-[10px] font-bold text-[#9a5b13]">
                            {isZh ? `第 ${st.turn} 轮推演` : `Turn ${st.turn} Reasoning`}
                          </div>
                          {st.text}
                        </div>
                      );
                    }
                    return (
                      <div
                        key={st.id}
                        className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1.5 space-y-1"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5">
                            {st.done ? (
                              <CheckCircle2 className="h-3.5 w-3.5 text-[#157a54]" />
                            ) : (
                              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#1e40af]" />
                            )}
                            <span className="rounded bg-[#eef2fb] px-1.5 py-0.5 font-semibold text-[#1e40af]">
                              {st.tool}
                            </span>
                            <span className="max-w-[360px] truncate text-[#57534e]">
                              {JSON.stringify(st.args)}
                            </span>
                          </span>
                          {st.done && st.durationMs !== undefined && (
                            <span className="text-[10px] text-[#8c857b]">{st.durationMs}ms</span>
                          )}
                        </div>
                        {st.done && st.preview && (
                          <pre className="max-h-20 overflow-auto whitespace-pre-wrap rounded bg-white p-1.5 text-[10px] text-[#44403c] border border-[#ece8df]">
                            {st.preview}
                          </pre>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-md border border-[#ecc3b8] bg-[#fbece8] px-3 py-2 font-mono text-[11px] text-[#a6341f]">
            {error}
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Bottom Message Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage();
        }}
        className="border-t border-[#e2ddd3] bg-white p-3"
      >
        <div className="flex items-end gap-2">
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                sendMessage();
              }
            }}
            rows={2}
            disabled={sending}
            placeholder={
              isZh
                ? '向本任务主会话下达指令或追问（Enter 发送，Shift+Enter 换行）...'
                : 'Message this task Coordinator (Enter to send, Shift+Enter for newline)...'
            }
            className="flex-1 resize-none rounded-md border border-[#d6d0c4] bg-[#faf8f4] px-3 py-2 text-xs text-[#18181b] placeholder:text-[#a8a29e] outline-none focus:border-[#18181b] focus:bg-white disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={sending || !draft.trim()}
            className="inline-flex h-[54px] items-center gap-1.5 rounded-md bg-[#18181b] px-4 text-xs font-semibold text-[#faf8f4] transition hover:bg-[#2c2a27] disabled:opacity-45"
          >
            <Send className="h-3.5 w-3.5" />
            <span>{isZh ? '发送' : 'Send'}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
