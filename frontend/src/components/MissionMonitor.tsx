import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Map as MapIcon,
  Radio,
  RefreshCw,
  Send,
  ShieldCheck,
  ShieldX,
  Terminal,
} from 'lucide-react';
import { api, fmtDuration, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { TaskMissionData, TaskMissionEvent } from '../types';
import { SubmissionRecordsList } from './SubmissionRecordsList';

interface Props {
  ws: string;
  taskId?: string;
  isRunning: boolean;
  liveLogs: string[];
  onOpenFinding: (findingId: string) => void;
  onOpenNode: (nodeId: string) => void;
  onOpenSession: (sessionId: string) => void;
}

type EventFilter = 'all' | 'findings' | 'delivery' | 'workers';

function fmtClock(tsSec: number | undefined): string {
  if (!tsSec) return '--:--:--';
  const d = new Date(tsSec * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function humanPattern(pattern: string, isZh: boolean): { label: string; cls: string } {
  const p = pattern.toLowerCase();
  if (p.includes('falsif')) {
    return {
      label: isZh ? 'Tier-3 冷启动证伪' : 'Tier-3 Falsifier',
      cls: 'border-[#ecc3b8] bg-[#fdf5f3] text-[#a6341f]',
    };
  }
  if (p.includes('bisect')) {
    return {
      label: isZh ? 'SemBisect 溯源' : 'SemBisect L2',
      cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]',
    };
  }
  if (p.includes('triage') || p.includes('batch')) {
    return {
      label: isZh ? 'Tier-1 批筛' : 'Tier-1 Triage',
      cls: 'border-[#dcd7cb] bg-[#f4f2ec] text-[#57534e]',
    };
  }
  return {
    label: isZh ? 'Tier-2 深度审计' : 'Tier-2 Deep Audit',
    cls: 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]',
  };
}

function StageStatusDot({ status }: { status: string }) {
  if (status === 'active') {
    return <span className="h-2 w-2 rounded-full bg-[#157a54] animate-pulse" />;
  }
  if (status === 'done') {
    return <CheckCircle2 className="h-3.5 w-3.5 text-[#157a54]" />;
  }
  if (status === 'warn') {
    return <AlertTriangle className="h-3.5 w-3.5 text-[#9a5b13]" />;
  }
  return <span className="h-2 w-2 rounded-full bg-[#d6d0c4]" />;
}

export function MissionMonitor({
  ws,
  taskId,
  isRunning,
  liveLogs,
  onOpenFinding,
  onOpenNode,
  onOpenSession,
}: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';

  const [mission, setMission] = useState<TaskMissionData | null>(null);
  const [loading, setLoading] = useState(false);
  const [viewMode, setViewMode] = useState<'timeline' | 'raw'>('timeline');
  const [evFilter, setEvFilter] = useState<EventFilter>('all');
  const [hideHttpx, setHideHttpx] = useState(true);
  const logEndRef = useRef<HTMLDivElement>(null);

  const loadMission = async () => {
    setLoading(true);
    try {
      const res = await api.taskMission(ws, taskId);
      setMission(res);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMission();
  }, [ws, taskId, isRunning]);

  // Auto-poll structured mission state every 3.5s while task is actively running
  useEffect(() => {
    if (!isRunning) return;
    const id = window.setInterval(() => {
      api
        .taskMission(ws, taskId)
        .then((res) => setMission(res))
        .catch(() => {});
    }, 3500);
    return () => window.clearInterval(id);
  }, [ws, taskId, isRunning]);

  useEffect(() => {
    if (viewMode === 'raw') {
      logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [liveLogs, viewMode]);

  const filteredEvents = useMemo(() => {
    const list = mission?.events || [];
    if (evFilter === 'all') return list;
    if (evFilter === 'findings') {
      return list.filter((e) => e.kind.startsWith('finding_'));
    }
    if (evFilter === 'delivery') {
      return list.filter((e) => e.kind === 'submission' || e.kind === 'error' || e.kind === 'mapping');
    }
    return list.filter((e) => e.kind === 'worker');
  }, [mission?.events, evFilter]);

  const displayedRawLogs = useMemo(() => {
    const source = liveLogs.length > 0 ? liveLogs : mission?.raw_log_stats.clean_lines || [];
    if (!hideHttpx) return source;
    return source.filter(
      (ln) => !ln.includes('httpx: HTTP Request:') && !ln.includes('httpcore:')
    );
  }, [liveLogs, mission?.raw_log_stats.clean_lines, hideHttpx]);

  const hiddenNoiseCount = useMemo(() => {
    if (liveLogs.length > 0) {
      return liveLogs.filter((ln) => ln.includes('httpx: HTTP Request:') || ln.includes('httpcore:')).length;
    }
    return mission?.raw_log_stats.noisy_httpx_filtered || 0;
  }, [liveLogs, mission?.raw_log_stats.noisy_httpx_filtered]);

  if (!mission && loading) {
    return (
      <div className="studio-card p-10 text-center font-mono text-xs text-[#78716c]">
        {isZh ? '正在汇总任务作战进度与实时战报...' : 'Loading structured mission telemetry...'}
      </div>
    );
  }

  const st = mission?.stages;
  const auditTarget = Math.max(1, st?.auditing.target_nodes || st?.mapping.total_nodes || 1);
  const auditPct = Math.min(100, Math.round(((st?.auditing.covered_nodes || 0) / auditTarget) * 100));
  const workers = mission?.workers || [];
  const submissions = mission?.submissions || [];
  const activeWorkers = workers.filter((w) => w.active);
  const displayWorkers = activeWorkers.length > 0 ? activeWorkers : workers.slice(0, 4);

  const renderEventIcon = (ev: TaskMissionEvent) => {
    switch (ev.kind) {
      case 'finding_survived':
        return <ShieldCheck className="h-4 w-4 text-[#157a54]" />;
      case 'finding_killed':
        return <ShieldX className="h-4 w-4 text-[#8c857b]" />;
      case 'finding_candidate':
        return <AlertTriangle className="h-4 w-4 text-[#9a5b13]" />;
      case 'submission':
        return ev.severity === 'warn' ? (
          <AlertTriangle className="h-4 w-4 text-[#9a5b13]" />
        ) : (
          <Send className="h-4 w-4 text-[#1e40af]" />
        );
      case 'mapping':
        return <MapIcon className="h-4 w-4 text-[#1e40af]" />;
      case 'error':
        return <AlertTriangle className="h-4 w-4 text-[#b83b24]" />;
      default:
        return <Cpu className="h-4 w-4 text-[#78716c]" />;
    }
  };

  const eventRailColor = (ev: TaskMissionEvent) => {
    if (ev.kind === 'finding_survived') return 'border-l-[#157a54] bg-[#f8fcfa]';
    if (ev.kind === 'error') return 'border-l-[#b83b24] bg-[#fdf5f3]';
    if (ev.severity === 'warn') return 'border-l-[#d97706] bg-[#fffcf5]';
    if (ev.kind === 'mapping') return 'border-l-[#1e40af] bg-white';
    return 'border-l-[#e2ddd3] bg-white';
  };

  return (
    <div className="space-y-4">
      {/* 1. Four-Stage Combat Pipeline Stepper */}
      {st && (
        <div className="studio-card grid grid-cols-1 divide-y divide-[#e2ddd3] sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          {/* Stage 1: Mapping */}
          <div className="p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-[#78716c]">
              <span>01 · {isZh ? '静态测绘' : 'TrustSLAM Map'}</span>
              <StageStatusDot status={st.mapping.status} />
            </div>
            <div className="mt-1.5 flex items-baseline gap-1.5">
              <span className="font-mono text-xl font-bold text-[#18181b]">{st.mapping.total_nodes}</span>
              <span className="text-xs text-[#78716c]">{isZh ? '个入口' : 'entries'}</span>
            </div>
            <div className="mt-1 font-mono text-[11px] text-[#1e40af]">
              {isZh ? `鉴权前高危 ${st.mapping.pre_auth_nodes} 处` : `${st.mapping.pre_auth_nodes} pre-auth`}
            </div>
          </div>

          {/* Stage 2: Deep Audit */}
          <div className="p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-[#78716c]">
              <span>02 · {isZh ? '并发深审' : 'Tier-2 Audit'}</span>
              <StageStatusDot status={st.auditing.status} />
            </div>
            <div className="mt-1.5 flex items-baseline gap-1.5">
              <span className="font-mono text-xl font-bold text-[#18181b]">{st.auditing.covered_nodes}</span>
              <span className="font-mono text-xs text-[#78716c]">/ {st.auditing.target_nodes}</span>
              <span className="ml-auto font-mono text-xs font-semibold text-[#9a5b13]">
                {fmtUsd(st.auditing.total_cost_usd)}
              </span>
            </div>
            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#ece8df]">
              <div className="h-full bg-[#1e40af] transition-all" style={{ width: `${auditPct}%` }} />
            </div>
            <div className="mt-1 font-mono text-[10.5px] text-[#78716c]">
              {st.auditing.total_calls} LLM calls · {fmtDuration(st.auditing.wall_time_s)}
            </div>
          </div>

          {/* Stage 3: Falsifier */}
          <div className="p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-[#78716c]">
              <span>03 · {isZh ? '冷启动证伪' : 'Falsifier Gate'}</span>
              <StageStatusDot status={st.falsifying.status} />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="font-mono text-xl font-bold text-[#157a54]">{st.falsifying.survived}</span>
              <span className="text-xs text-[#157a54]">{isZh ? '存活' : 'survived'}</span>
              <span className="font-mono text-xs text-[#8c857b]">
                / {st.falsifying.killed_fp} {isZh ? '拦截' : 'killed'}
              </span>
            </div>
            <div className="mt-1 font-mono text-[11px] text-[#78716c]">
              {st.falsifying.pending > 0
                ? isZh
                  ? `${st.falsifying.pending} 条待复核`
                  : `${st.falsifying.pending} pending review`
                : isZh
                ? '独立零上下文核验闭环'
                : 'Zero-context verification'}
            </div>
          </div>

          {/* Stage 4: Delivery & Guards */}
          <div className="p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-[#78716c]">
              <span>04 · {isZh ? '溯源与提交' : 'Bisect & Delivery'}</span>
              <StageStatusDot status={st.delivery.status} />
            </div>
            {st.delivery.blocked_reason ? (
              <>
                <div className="mt-1.5 text-sm font-bold text-[#9a5b13]">
                  {isZh ? '风控闸门拦截' : 'Guard Blocked'}
                </div>
                <div
                  className="mt-1 truncate font-mono text-[10.5px] text-[#a6341f]"
                  title={st.delivery.blocked_reason}
                >
                  {st.delivery.blocked_reason}
                </div>
              </>
            ) : (
              <>
                <div className="mt-1.5 flex items-baseline gap-2">
                  <span className="font-mono text-xl font-bold text-[#18181b]">
                    {st.delivery.hit_tracks > 0 ? st.delivery.hit_tracks : st.delivery.bisected}
                  </span>
                  <span className="text-xs text-[#78716c]">
                    {st.delivery.hit_tracks > 0
                      ? isZh
                        ? '条赛道命中'
                        : 'tracks hit'
                      : isZh
                      ? '条已溯源 L2'
                      : 'L2 bisected'}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-[#78716c]">
                  {st.delivery.submitted > 0
                    ? `${st.delivery.submitted} ${
                        st.delivery.dry_run ? (isZh ? '预演候选' : 'dry-run') : isZh ? '提交记录' : 'submitted'
                      }`
                    : isZh
                    ? '等待高置信度战果'
                    : 'Awaiting confirmed hits'}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* 2. Task Submission Ledger (shown whenever task has submission attempts/blocks/dry-runs) */}
      {submissions.length > 0 && (
        <div className="studio-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#18181b]">
              <Send className="h-3.5 w-3.5 text-[#1e40af]" />
              {isZh ? `平台提交记录 (${submissions.length})` : `Platform Submission Records (${submissions.length})`}
            </span>
            <span className="font-mono text-[10.5px] text-[#78716c]">
              {isZh ? '含自动提交、预演校验与风控拦截明细' : 'Auto-submit, dry-run & guard receipts'}
            </span>
          </div>
          <SubmissionRecordsList
            records={submissions}
            compact
            onOpenFinding={onOpenFinding}
          />
        </div>
      )}

      {/* 3. Active / Recent Workers Cards */}
      {displayWorkers.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between px-0.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#18181b]">
              <Radio className={`h-3.5 w-3.5 ${activeWorkers.length > 0 ? 'text-[#157a54] animate-pulse' : 'text-[#78716c]'}`} />
              {activeWorkers.length > 0
                ? isZh
                  ? `当前活跃 Worker (${activeWorkers.length})`
                  : `Active Workers (${activeWorkers.length})`
                : isZh
                ? `最近执行的 Worker 会话 (${workers.length})`
                : `Recent Worker Sessions (${workers.length})`}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-4">
            {displayWorkers.map((w) => {
              const pat = humanPattern(w.pattern, isZh);
              return (
                <button
                  key={w.session_id}
                  type="button"
                  onClick={() => onOpenSession(w.session_id)}
                  className={`studio-card group p-3 text-left transition hover:border-[#18181b] ${
                    w.active ? 'border-l-2 border-l-[#157a54] bg-[#f8fcfa]' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${pat.cls}`}>
                      {pat.label}
                    </span>
                    <span className="font-mono text-[10.5px] font-semibold text-[#9a5b13]">
                      {fmtUsd(w.cost_usd)}
                    </span>
                  </div>
                  <div className="mt-2 truncate font-mono text-xs font-bold text-[#18181b]" title={w.last_file || w.session_id}>
                    {w.last_file || w.repo || w.session_id}
                  </div>
                  <div className="mt-1 flex items-center justify-between font-mono text-[10.5px] text-[#78716c]">
                    <span>
                      {w.turns} {isZh ? '轮' : 'turns'} · {w.tool_calls} {isZh ? '工具' : 'tools'}
                    </span>
                    {w.last_tool && <span className="truncate max-w-[100px] text-[#1e40af]">{w.last_tool}</span>}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* 3. Main Area: Structured Mission Timeline vs Raw Debug Log */}
      <div className="studio-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
          {viewMode === 'timeline' ? (
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ['all', isZh ? '全部战报' : 'All Events'],
                  ['findings', isZh ? '漏洞与证伪' : 'Findings & Falsifier'],
                  ['delivery', isZh ? '测绘与风控提交' : 'Map & Delivery'],
                  ['workers', isZh ? 'Worker 进展' : 'Workers'],
                ] as [EventFilter, string][]
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setEvFilter(k)}
                  className={`rounded px-2.5 py-1 text-[11px] font-medium transition ${
                    evFilter === k
                      ? 'bg-[#18181b] text-white'
                      : 'border border-[#dcd7cb] bg-white text-[#57534e] hover:border-[#18181b]'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold text-[#18181b]">
                <Terminal className="h-3.5 w-3.5 text-[#57534e]" />
                {isZh ? '原始终端日志（排错用）' : 'Raw Console Output'}
              </span>
              {hiddenNoiseCount > 0 && (
                <button
                  onClick={() => setHideHttpx((v) => !v)}
                  className={`rounded border px-2 py-0.5 font-mono text-[10.5px] transition ${
                    hideHttpx
                      ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                      : 'border-[#d6d0c4] bg-white text-[#57534e]'
                  }`}
                >
                  {hideHttpx
                    ? isZh
                      ? `已隐藏 ${hiddenNoiseCount} 条 httpx 噪音`
                      : `Filtered ${hiddenNoiseCount} httpx lines`
                    : isZh
                    ? '显示全部原始行'
                    : 'Showing all lines'}
                </button>
              )}
            </div>
          )}

          <div className="flex items-center gap-2">
            <button
              onClick={loadMission}
              className="rounded border border-[#d6d0c4] bg-white p-1.5 text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
              title={isZh ? '刷新战报' : 'Refresh'}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-[#b83b24]' : ''}`} />
            </button>
            <div className="inline-flex rounded-md border border-[#d6d0c4] bg-[#ece8df] p-0.5 text-[11px]">
              <button
                onClick={() => setViewMode('timeline')}
                className={`rounded px-2.5 py-1 font-medium transition ${
                  viewMode === 'timeline' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#57534e]'
                }`}
              >
                {isZh ? '结构化战报' : 'Mission Feed'}
              </button>
              <button
                onClick={() => setViewMode('raw')}
                className={`rounded px-2.5 py-1 font-medium transition ${
                  viewMode === 'raw' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#57534e]'
                }`}
              >
                {isZh ? '原始日志' : 'Raw Log'}
              </button>
            </div>
          </div>
        </div>

        {viewMode === 'timeline' ? (
          <div className="max-h-[500px] divide-y divide-[#ece8df] overflow-y-auto">
            {filteredEvents.length === 0 ? (
              <div className="p-10 text-center text-xs text-[#78716c]">
                {isRunning
                  ? isZh
                    ? '任务已启动，正在执行静态测绘与首批入口分析，请稍候...'
                    : 'Task running — waiting for first milestones...'
                  : isZh
                  ? '当前筛选条件下暂无战报事件。'
                  : 'No mission events match this filter.'}
              </div>
            ) : (
              filteredEvents.map((ev) => {
                const clickable = Boolean(ev.finding_id || ev.session_id || ev.node_id);
                const handleClick = () => {
                  if (ev.finding_id) onOpenFinding(ev.finding_id);
                  else if (ev.session_id) onOpenSession(ev.session_id);
                  else if (ev.node_id) onOpenNode(ev.node_id);
                };

                return (
                  <div
                    key={ev.id}
                    onClick={clickable ? handleClick : undefined}
                    className={`group flex items-start gap-3 border-l-2 px-4 py-3 transition ${eventRailColor(ev)} ${
                      clickable ? 'cursor-pointer hover:bg-[#faf8f4]' : ''
                    }`}
                  >
                    <div className="mt-0.5 shrink-0">{renderEventIcon(ev)}</div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-bold text-[#18181b]">{ev.title}</span>
                        <span className="shrink-0 font-mono text-[10.5px] text-[#8c857b]">
                          {fmtClock(ev.ts)}
                        </span>
                      </div>
                      {ev.subtitle && (
                        <div className="mt-0.5 text-xs text-[#44403c]">{ev.subtitle}</div>
                      )}
                      {ev.detail && (
                        <div className="mt-1 font-mono text-[11px] text-[#78716c]">{ev.detail}</div>
                      )}
                    </div>
                    {clickable && (
                      <span className="mt-1 inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-[#78716c] group-hover:text-[#18181b]">
                        {ev.finding_id
                          ? isZh
                            ? '看战果'
                            : 'Finding'
                          : ev.session_id
                          ? isZh
                            ? '看会话'
                            : 'Trace'
                          : isZh
                          ? '看源码'
                          : 'Code'}
                        <ArrowRight className="h-3 w-3 transition-transform group-hover:translate-x-0.5" />
                      </span>
                    )}
                  </div>
                );
              })
            )}
          </div>
        ) : (
          <div className="h-[480px] overflow-auto bg-[#1b1a18] p-4 font-mono text-[11.5px] leading-relaxed text-[#ece8df]">
            {displayedRawLogs.length === 0 ? (
              <div className="text-[#8a8478]">
                {isZh ? '暂无非噪音原始日志输出。' : 'No non-noise raw console output yet.'}
              </div>
            ) : (
              displayedRawLogs.map((ln, idx) => (
                <div key={idx} className="whitespace-pre-wrap">
                  {ln}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        )}
      </div>
    </div>
  );
}
