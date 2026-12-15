import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  GitCommitHorizontal,
  Loader2,
  Map as MapIcon,
  Plus,
  Radio,
  RefreshCw,
  Send,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { api, fmtDuration, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { ExploredLevelCandidate, SubmittableCandidate, TaskMissionData, TaskMissionEvent } from '../types';
import { SubmissionRecordsList } from './SubmissionRecordsList';

interface Props {
  ws: string;
  taskId?: string;
  isRunning: boolean;
  liveLogs: string[];
  canContinue?: boolean;
  continuing?: boolean;
  onContinueExplore?: () => void;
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
  canContinue,
  continuing,
  onContinueExplore,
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
  const [targetGameId, setTargetGameId] = useState<number>(2);
  const [targetChallengeId, setTargetChallengeId] = useState<string>('');
  const [submittingKey, setSubmittingKey] = useState<string | null>(null);
  const [exploringKey, setExploringKey] = useState<string | null>(null);
  const [expandedExplore, setExpandedExplore] = useState<Record<string, boolean>>({});
  const [manualTracks, setManualTracks] = useState<Record<string, string>>({});
  const [exploreNotes, setExploreNotes] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [rowReceipts, setRowReceipts] = useState<
    Record<string, { ok: boolean; text: string; trackId?: string | null }>
  >({});
  const logEndRef = useRef<HTMLDivElement>(null);

  const loadMission = async () => {
    setLoading(true);
    try {
      const res = await api.taskMission(ws, taskId);
      setMission(res);
      if (res.task_meta?.game_id) setTargetGameId(res.task_meta.game_id);
      if (res.task_meta?.challenge_id) {
        setTargetChallengeId((prev) => prev || String(res.task_meta?.challenge_id || ''));
      }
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
  const candidates = mission?.submittable_candidates || [];
  const submissions = mission?.submissions || [];
  const activeWorkers = workers.filter((w) => w.active);
  const displayWorkers = activeWorkers.length > 0 ? activeWorkers : workers.slice(0, 4);

  const handleCopy = (key: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 1400);
  };

  const handleDirectSubmit = async (
    cand: SubmittableCandidate,
    level: 1 | 2 | 3,
    answerOverride?: string,
    btnKeyOverride?: string
  ) => {
    const cid = Number(targetChallengeId);
    if (!cid || !Number.isFinite(cid)) {
      setRowReceipts((prev) => ({
        ...prev,
        [cand.finding_id]: {
          ok: false,
          text: isZh ? '请先在右上角填写目标题目 Challenge ID' : 'Enter target Challenge ID first',
        },
      }));
      return;
    }
    const activeTrack =
      (manualTracks[cand.finding_id] || '').trim() ||
      rowReceipts[cand.finding_id]?.trackId ||
      cand.platform_track ||
      undefined;
    if (level !== 1 && !activeTrack) {
      setRowReceipts((prev) => ({
        ...prev,
        [cand.finding_id]: {
          ok: false,
          text: isZh
            ? `提交 L${level} 需要先命中 L1 获取 Track ID（或在下方手动填入 Track ID）`
            : `Submit L1 first to obtain a Track ID (or enter one below) before submitting L${level}`,
        },
      }));
      return;
    }
    const key = btnKeyOverride || `${cand.finding_id}-L${level}`;
    setSubmittingKey(key);
    let finalAnswer: string | undefined = answerOverride;
    if (finalAnswer === undefined) {
      if (level === 1) {
        finalAnswer = cand.l1;
      } else if (level === 2) {
        const pendingL2 = (cand.l2_candidates || []).find((x) => x.status === 'pending');
        finalAnswer = pendingL2?.value || cand.l2 || undefined;
        // If no L2 commit has been explored yet, auto-run Round 1 (+5) first and submit the #1 commit
        if (!finalAnswer) {
          try {
            setExpandedExplore((prev) => ({ ...prev, [cand.finding_id]: true }));
            const expRes = await api.exploreLevelCandidates({
              ws_id: ws,
              finding_id: cand.finding_id,
              level: 2,
              count: 5,
            });
            finalAnswer = expRes.added[0]?.value || expRes.all_candidates[0]?.value;
          } catch (expErr) {
            setRowReceipts((prev) => ({
              ...prev,
              [cand.finding_id]: { ok: false, text: `L2 溯源失败: ${String(expErr)}` },
            }));
            setSubmittingKey(null);
            return;
          }
        }
      } else {
        const pendingL3 = (cand.l3_candidates || []).find((x) => x.status === 'pending');
        finalAnswer = pendingL3?.value || cand.l3 || undefined;
      }
    }
    try {
      const res = await api.submitCandidateDirect({
        ws_id: ws,
        finding_id: cand.finding_id,
        game_id: targetGameId,
        challenge_id: cid,
        level,
        answer: finalAnswer,
        track_id: level === 1 ? undefined : activeTrack,
      });
      const hitOrSolved =
        res.already_solved ||
        (res.ok && (res.status_label === 'Accepted' || res.status_label === 'FlagSubmitted'));
      const levelSummary = res.track_levels
        ? Object.entries(res.track_levels)
            .sort(([a], [b]) => Number(a) - Number(b))
            .map(([lv, st]) => `L${lv}:${st}`)
            .join(' · ')
        : '';
      setRowReceipts((prev) => ({
        ...prev,
        [cand.finding_id]: {
          ok: hitOrSolved,
          text: res.already_solved
            ? isZh
              ? `L${level} 在该赛道上已由战队解出（Solved），无需重复提交`
              : `L${level} is already Solved on this track`
            : res.ok
            ? `L${level} (${finalAnswer?.slice(0, 18) || ''}): ${res.status_label}${
                res.track_id ? ` · track=${res.track_id.slice(0, 10)}` : ''
              }${levelSummary ? ` · [${levelSummary}]` : ''}`
            : `L${level}: ${res.error || res.status_label}`,
          trackId: res.track_id || prev[cand.finding_id]?.trackId || cand.platform_track,
        },
      }));
      loadMission();
    } catch (err) {
      setRowReceipts((prev) => ({
        ...prev,
        [cand.finding_id]: { ok: false, text: String(err) },
      }));
    } finally {
      setSubmittingKey(null);
    }
  };

  const handleExploreMore = async (cand: SubmittableCandidate, level: 2 | 3, count = 5) => {
    const key = `${cand.finding_id}-EXP-L${level}`;
    setExploringKey(key);
    setExpandedExplore((prev) => ({ ...prev, [cand.finding_id]: true }));
    try {
      const res = await api.exploreLevelCandidates({
        ws_id: ws,
        finding_id: cand.finding_id,
        level,
        count,
      });
      setExploreNotes((prev) => ({
        ...prev,
        [`${cand.finding_id}-L${level}`]:
          res.added.length > 0
            ? isZh
              ? `第 ${res.round} 轮新增 ${res.added.length} 个（累计 ${res.all_candidates.length} 个${
                  res.cost_usd > 0 ? ` · ${fmtUsd(res.cost_usd)}` : ''
                }）`
              : `Round ${res.round}: +${res.added.length} new (${res.all_candidates.length} total)`
            : res.note || (isZh ? '无更多新增候选' : 'No more candidates'),
      }));
      await loadMission();
    } catch (err) {
      setExploreNotes((prev) => ({
        ...prev,
        [`${cand.finding_id}-L${level}`]: String(err),
      }));
    } finally {
      setExploringKey(null);
    }
  };

  const sourceLabel = (src: string): string => {
    const mapZh: Record<string, string> = {
      sem_bisect: 'SemBisect',
      git_blame: 'Blame',
      merge_pair: 'Merge配对',
      exposure_hint: '暴露点',
      func_history: '函数历史',
      file_history: '文件历史',
      file_merge: 'PR合并',
      primary: '主判',
      adjacent: '近义',
      llm_expand: 'AI深挖',
      taxonomy: 'CWE谱系',
      manual: '手填',
    };
    return isZh ? mapZh[src] || src : src;
  };

  const statusPill = (stVal: string) => {
    if (stVal === 'accepted') {
      return (
        <span className="rounded border border-[#b7dfc8] bg-[#eef8f2] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#156a49]">
          ✓ Accepted
        </span>
      );
    }
    if (stVal === 'wrong') {
      return (
        <span className="rounded border border-[#ecc3b8] bg-[#fbece8] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#a6341f]">
          ✗ Wrong
        </span>
      );
    }
    if (stVal === 'blocked') {
      return (
        <span className="rounded border border-[#ecd5a7] bg-[#fdf4e3] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#945611]">
          Blocked
        </span>
      );
    }
    return null;
  };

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
                        st.delivery.dry_run ? (isZh ? '条待人工提交' : 'manual ready') : isZh ? '条提交记录' : 'submissions'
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

      {/* 2. Submittable Candidates List (all SURVIVED findings ranked for 1-click manual submission) */}
      {candidates.length > 0 && (
        <div className="studio-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#157a54]" />
              <span className="text-xs font-bold text-[#18181b]">
                {isZh ? `可提交候选列表 (${candidates.length})` : `Submittable Candidates (${candidates.length})`}
              </span>
              <span className="rounded border border-[#dcd7cb] bg-white px-1.5 py-0.5 font-mono text-[10px] text-[#57534e]">
                {mission?.task_meta?.auto_submit
                  ? isZh
                    ? '自动提交模式'
                    : 'Auto Submit'
                  : isZh
                  ? '人工提交模式'
                  : 'Manual Submit'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              {canContinue && onContinueExplore && (
                <button
                  type="button"
                  disabled={Boolean(continuing)}
                  onClick={onContinueExplore}
                  className="inline-flex items-center gap-1 rounded-md border border-[#1e40af] bg-[#eef2fb] px-2.5 py-1 font-sans text-[11px] font-semibold text-[#1e40af] hover:bg-[#dfe7f9] disabled:opacity-50"
                >
                  {continuing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Plus className="h-3 w-3" />}
                  {isZh ? '继续探索 L1 (+10)' : 'Explore +10 L1'}
                </button>
              )}
              <label className="inline-flex items-center gap-1 text-[#57534e]">
                <span>Game</span>
                <input
                  type="number"
                  value={targetGameId}
                  onChange={(e) => setTargetGameId(Number(e.target.value))}
                  className="w-14 rounded border border-[#d6d0c4] bg-white px-1.5 py-0.5 text-xs text-[#18181b]"
                />
              </label>
              <label className="inline-flex items-center gap-1 text-[#57534e]">
                <span>Challenge #</span>
                <input
                  type="number"
                  value={targetChallengeId}
                  onChange={(e) => setTargetChallengeId(e.target.value)}
                  placeholder="133"
                  className="w-20 rounded border border-[#d6d0c4] bg-white px-1.5 py-0.5 text-xs text-[#18181b]"
                />
              </label>
            </div>
          </div>

          <div className="divide-y divide-[#ece8df]">
            {candidates.map((c) => {
              const receipt = rowReceipts[c.finding_id];
              const activeTrack =
                (manualTracks[c.finding_id] || '').trim() || receipt?.trackId || c.platform_track;
              const l1Solved = Boolean(c.l1_solved || activeTrack);
              const l2Solved = Boolean(
                c.l2_solved || (c.l2_candidates || []).some((x) => x.status === 'accepted')
              );
              const l3Solved = Boolean(
                c.l3_solved || (c.l3_candidates || []).some((x) => x.status === 'accepted')
              );
              const busyL1 = submittingKey === `${c.finding_id}-L1`;
              const busyL2 = submittingKey === `${c.finding_id}-L2`;
              const busyL3 = submittingKey === `${c.finding_id}-L3`;
              const busyExpL2 = exploringKey === `${c.finding_id}-EXP-L2`;
              const busyExpL3 = exploringKey === `${c.finding_id}-EXP-L3`;
              const l2List: ExploredLevelCandidate[] = c.l2_candidates || [];
              const l3List: ExploredLevelCandidate[] = c.l3_candidates || [];
              const hasExplored = l2List.length > 0 || l3List.length > 0;
              const isExpanded = Boolean(expandedExplore[c.finding_id]);

              return (
                <div key={c.finding_id} className="space-y-2.5 px-4 py-3 hover:bg-[#faf8f4]/70 transition">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="inline-flex h-5 min-w-[24px] items-center justify-center rounded bg-[#18181b] px-1.5 font-mono text-[10.5px] font-bold text-white">
                        #{c.rank}
                      </span>
                      <span className="rounded border border-[#ecd5a7] bg-[#fdf4e3] px-1.5 py-0.5 font-mono text-[10.5px] font-bold text-[#945611]">
                        {c.l3 || 'CWE-?'}
                      </span>
                      <button
                        onClick={() => onOpenFinding(c.finding_id)}
                        className="truncate text-left text-xs font-bold text-[#18181b] hover:text-[#1e40af] hover:underline"
                      >
                        {c.title}
                      </button>
                      <span className="font-mono text-[10.5px] text-[#78716c]">
                        score {c.onsite_score.toFixed(2)} · conf {(c.confidence * 100).toFixed(0)}%
                      </span>
                      {c.submit_attempts > 0 && (
                        <span className="rounded bg-[#f4f2ec] px-1.5 py-0.5 font-mono text-[10px] text-[#57534e]">
                          {isZh ? `已交 ${c.submit_attempts} 次` : `${c.submit_attempts} sent`}
                        </span>
                      )}
                      {activeTrack && (
                        <span className="rounded border border-[#b7dfc8] bg-[#eef8f2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#156a49]">
                          track: {activeTrack.slice(0, 10)}
                        </span>
                      )}
                    </div>

                    {/* Progressive L1 -> L2 -> L3 Submit + Unlimited +5 L2/L3 Exploration Buttons */}
                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        disabled={Boolean(submittingKey) || !c.l1}
                        onClick={() => handleDirectSubmit(c, 1)}
                        className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold transition disabled:opacity-45 ${
                          l1Solved
                            ? 'border border-[#b7dfc8] bg-[#eef8f2] text-[#156a49] hover:bg-[#ddf1e6]'
                            : 'bg-[#18181b] text-white hover:bg-[#2c2a27]'
                        }`}
                      >
                        {busyL1 ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : l1Solved ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Send className="h-3 w-3" />
                        )}
                        {l1Solved ? (isZh ? 'L1 已命中' : 'L1 Hit') : isZh ? '提交 L1' : 'Submit L1'}
                      </button>

                      {l1Solved && (
                        <button
                          type="button"
                          disabled={Boolean(submittingKey) || l2Solved}
                          onClick={() => handleDirectSubmit(c, 2)}
                          title={
                            l2Solved
                              ? isZh
                                ? '该赛道 L2 已解出'
                                : 'Level 2 already solved on this track'
                              : isZh
                              ? '自动提交当前最优 L2 Commit（若未探索则先自动溯源第 1 轮）'
                              : 'Submit top L2 commit (auto-explores Round 1 if empty)'
                          }
                          className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold transition disabled:opacity-60 ${
                            l2Solved
                              ? 'border border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                              : 'bg-[#1e40af] text-white hover:bg-[#1e3a8a]'
                          }`}
                        >
                          {busyL2 ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : l2Solved ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Send className="h-3 w-3" />
                          )}
                          {l2Solved ? (isZh ? 'L2 已解' : 'L2 Solved') : isZh ? '提交 L2' : 'Submit L2'}
                        </button>
                      )}

                      {l1Solved && l2Solved && (
                        <button
                          type="button"
                          disabled={Boolean(submittingKey) || l3Solved || (!c.l3 && l3List.length === 0)}
                          onClick={() => handleDirectSubmit(c, 3)}
                          title={
                            l3Solved
                              ? isZh
                                ? '该赛道 L3 已解出'
                                : 'Level 3 already solved on this track'
                              : isZh
                              ? '提交当前最优 L3 CWE 分类'
                              : 'Submit top L3 CWE'
                          }
                          className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold transition disabled:opacity-60 ${
                            l3Solved
                              ? 'border border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                              : 'bg-[#157a54] text-white hover:bg-[#116343]'
                          }`}
                        >
                          {busyL3 ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : l3Solved ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Send className="h-3 w-3" />
                          )}
                          {l3Solved ? (isZh ? 'L3 已解' : 'L3 Solved') : isZh ? '提交 L3' : 'Submit L3'}
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={Boolean(exploringKey) || Boolean(c.l2_exhausted)}
                        onClick={() => handleExploreMore(c, 2, 5)}
                        title={
                          c.l2_exhausted
                            ? isZh
                              ? '该文件全部提交历史已探索完'
                              : 'All file git history explored'
                            : isZh
                            ? '每次新增 5 个不重复的候选引入 Commit（支持无限轮）'
                            : 'Explore +5 new unseen L2 commits'
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-[#1e40af] bg-[#eef2fb] px-2.5 py-1 text-[11px] font-semibold text-[#1e40af] hover:bg-[#dfe7f9] disabled:opacity-45"
                      >
                        {busyExpL2 ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          <GitCommitHorizontal className="h-3 w-3" />
                        )}
                        {l2List.length > 0
                          ? isZh
                            ? `继续探索 L2 (+5) · ${l2List.length}`
                            : `L2 +5 (${l2List.length})`
                          : isZh
                          ? '探索 L2 (+5)'
                          : 'Explore L2 (+5)'}
                      </button>

                      <button
                        type="button"
                        disabled={Boolean(exploringKey)}
                        onClick={() => handleExploreMore(c, 3, 5)}
                        title={
                          isZh
                            ? '每次新增 5 个不重复的候选 CWE（自动排除已试错项，支持无限轮）'
                            : 'Explore +5 new distinct CWE IDs'
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-[#157a54] bg-[#eef8f2] px-2.5 py-1 text-[11px] font-semibold text-[#156a49] hover:bg-[#ddf1e6] disabled:opacity-45"
                      >
                        {busyExpL3 ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          <Sparkles className="h-3 w-3" />
                        )}
                        {l3List.length > 0
                          ? isZh
                            ? `继续探索 L3 (+5) · ${l3List.length}`
                            : `L3 +5 (${l3List.length})`
                          : isZh
                          ? '探索 L3 (+5)'
                          : 'Explore L3 (+5)'}
                      </button>

                      {hasExplored && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedExplore((prev) => ({ ...prev, [c.finding_id]: !prev[c.finding_id] }))
                          }
                          className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2 py-1 text-[11px] font-medium text-[#57534e] hover:bg-[#f4f2ec]"
                        >
                          {isExpanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                          {isZh ? (isExpanded ? '收起池' : '展开池') : isExpanded ? 'Hide' : 'Pool'}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* L1 / L2 / L3 Copyable Payload Strip */}
                  <div className="grid grid-cols-1 gap-2 lg:grid-cols-12">
                    <div className="flex items-center justify-between gap-2 rounded border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1 font-mono text-[11px] lg:col-span-6">
                      <span className="truncate text-[#18181b]" title={c.l1}>
                        <strong className="mr-1.5 text-[#78716c]">L1</strong>
                        {c.l1}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(`${c.finding_id}-l1`, c.l1)}
                        className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                      >
                        {copiedKey === `${c.finding_id}-l1` ? (
                          <Check className="h-3.5 w-3.5 text-[#157a54]" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1 font-mono text-[11px] lg:col-span-4">
                      <span className="truncate text-[#57534e]" title={c.l2 || ''}>
                        <strong className="mr-1.5 text-[#78716c]">L2</strong>
                        {c.l2
                          ? c.l2.slice(0, 14)
                          : l2List.length > 0
                          ? isZh
                            ? `已探索 ${l2List.length} 个候选`
                            : `${l2List.length} explored`
                          : isZh
                          ? '点击上方「探索 L2 (+5)」'
                          : 'Click Explore L2 (+5)'}
                      </span>
                      {c.l2 && (
                        <button
                          type="button"
                          onClick={() => handleCopy(`${c.finding_id}-l2`, c.l2!)}
                          className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                        >
                          {copiedKey === `${c.finding_id}-l2` ? (
                            <Check className="h-3.5 w-3.5 text-[#157a54]" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1 font-mono text-[11px] lg:col-span-2">
                      <span className="truncate font-semibold text-[#9a5b13]">
                        <strong className="mr-1.5 text-[#78716c]">L3</strong>
                        {c.l3 || '—'}
                      </span>
                      {c.l3 && (
                        <button
                          type="button"
                          onClick={() => handleCopy(`${c.finding_id}-l3`, c.l3!)}
                          className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                        >
                          {copiedKey === `${c.finding_id}-l3` ? (
                            <Check className="h-3.5 w-3.5 text-[#157a54]" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Expanded Iterative L2 & L3 Exploration Drawer (+5 per round, unlimited) */}
                  {isExpanded && (
                    <div className="rounded-lg border border-[#dfd9cc] bg-white p-3 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#ece8df] pb-2">
                        <span className="text-[11px] font-semibold text-[#57534e]">
                          {isZh
                            ? 'L2 / L3 渐进探索池（每轮新增 5 个不重复候选，可无限续探并逐条提交）'
                            : 'Iterative L2 / L3 Pool (+5 unseen candidates per round, unlimited)'}
                        </span>
                        <label className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-[#57534e]">
                          <span>Track ID</span>
                          <input
                            type="text"
                            value={manualTracks[c.finding_id] ?? activeTrack ?? ''}
                            onChange={(e) =>
                              setManualTracks((prev) => ({ ...prev, [c.finding_id]: e.target.value }))
                            }
                            placeholder={isZh ? '提交 L1 命中后自动填入' : 'Auto-filled on L1 hit'}
                            className="w-52 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2 py-0.5 font-mono text-[10.5px] text-[#18181b]"
                          />
                        </label>
                      </div>

                      <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
                        {/* L2 Commit Pool */}
                        <div className="rounded-md border border-[#e6e2d8] bg-[#faf8f4]/60 p-2.5 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <GitCommitHorizontal className="h-3.5 w-3.5 text-[#1e40af]" />
                              <span className="text-[11.5px] font-bold text-[#18181b]">
                                {isZh
                                  ? `L2 引入 Commit（第 ${c.l2_rounds || 0} 轮 · 共 ${l2List.length} 个）`
                                  : `L2 Commits (R${c.l2_rounds || 0} · ${l2List.length})`}
                              </span>
                            </div>
                            <button
                              type="button"
                              disabled={Boolean(exploringKey) || Boolean(c.l2_exhausted)}
                              onClick={() => handleExploreMore(c, 2, 5)}
                              className="inline-flex items-center gap-1 rounded border border-[#1e40af] bg-white px-2 py-0.5 text-[10.5px] font-semibold text-[#1e40af] hover:bg-[#eef2fb] disabled:opacity-45"
                            >
                              {busyExpL2 ? (
                                <Loader2 className="h-3 w-3 animate-spin" />
                              ) : (
                                <Plus className="h-3 w-3" />
                              )}
                              {c.l2_exhausted
                                ? isZh
                                  ? '历史已探完'
                                  : 'Exhausted'
                                : isZh
                                ? '继续探索 +5'
                                : 'Explore +5'}
                            </button>
                          </div>

                          {exploreNotes[`${c.finding_id}-L2`] && (
                            <div className="font-mono text-[10.5px] text-[#1e40af]">
                              {exploreNotes[`${c.finding_id}-L2`]}
                            </div>
                          )}

                          {l2List.length === 0 ? (
                            <div className="py-4 text-center font-mono text-[11px] text-[#8c857b]">
                              {isZh ? '点击右上角「继续探索 +5」拉取前 5 个候选 Commit' : 'Click Explore +5 to fetch 5 L2 commits'}
                            </div>
                          ) : (
                            <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                              {l2List.map((item, idx) => {
                                const btnKey = `${c.finding_id}-L2-${item.value}`;
                                const isBusy = submittingKey === btnKey;
                                return (
                                  <div
                                    key={`${item.value}-${idx}`}
                                    className="rounded border border-[#e6e2d8] bg-white px-2.5 py-2 space-y-1"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                                      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px]">
                                        <span className="rounded bg-[#f4f2ec] px-1 py-0.5 text-[9.5px] font-bold text-[#57534e]">
                                          R{item.round}·#{idx + 1}
                                        </span>
                                        <span className="font-bold text-[#18181b]" title={item.value}>
                                          {item.short_sha || item.value.slice(0, 12)}
                                        </span>
                                        <button
                                          type="button"
                                          onClick={() => handleCopy(btnKey, item.value)}
                                          className="text-[#78716c] hover:text-[#18181b]"
                                        >
                                          {copiedKey === btnKey ? (
                                            <Check className="h-3 w-3 text-[#157a54]" />
                                          ) : (
                                            <Copy className="h-3 w-3" />
                                          )}
                                        </button>
                                        <span className="rounded border border-[#c7d4f2] bg-[#eef2fb] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#1e40af]">
                                          {sourceLabel(item.source)}
                                        </span>
                                        {item.author_date && (
                                          <span className="text-[10px] text-[#78716c]">{item.author_date}</span>
                                        )}
                                        {statusPill(item.status)}
                                      </div>

                                      <button
                                        type="button"
                                        disabled={Boolean(submittingKey) || item.status === 'accepted'}
                                        onClick={() => handleDirectSubmit(c, 2, item.value, btnKey)}
                                        className="inline-flex items-center gap-1 rounded bg-[#1e40af] px-2 py-0.5 text-[10.5px] font-semibold text-white hover:bg-[#1e3a8a] disabled:opacity-45"
                                      >
                                        {isBusy ? (
                                          <Loader2 className="h-2.5 w-2.5 animate-spin" />
                                        ) : (
                                          <Send className="h-2.5 w-2.5" />
                                        )}
                                        {isZh ? '提交 L2' : 'Submit'}
                                      </button>
                                    </div>
                                    {item.subject && (
                                      <div className="truncate font-mono text-[10.5px] text-[#18181b]" title={item.subject}>
                                        {item.subject}
                                      </div>
                                    )}
                                    {item.rationale && (
                                      <div className="text-[10.5px] text-[#78716c]">{item.rationale}</div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>

                        {/* L3 CWE Pool */}
                        <div className="rounded-md border border-[#e6e2d8] bg-[#faf8f4]/60 p-2.5 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <Sparkles className="h-3.5 w-3.5 text-[#157a54]" />
                              <span className="text-[11.5px] font-bold text-[#18181b]">
                                {isZh
                                  ? `L3 CWE 类型（第 ${c.l3_rounds || 0} 轮 · 共 ${l3List.length} 个）`
                                  : `L3 CWEs (R${c.l3_rounds || 0} · ${l3List.length})`}
                              </span>
                            </div>
                            <button
                              type="button"
                              disabled={Boolean(exploringKey)}
                              onClick={() => handleExploreMore(c, 3, 5)}
                              className="inline-flex items-center gap-1 rounded border border-[#157a54] bg-white px-2 py-0.5 text-[10.5px] font-semibold text-[#156a49] hover:bg-[#eef8f2] disabled:opacity-45"
                            >
                              {busyExpL3 ? (
                                <Loader2 className="h-3 w-3 animate-spin" />
                              ) : (
                                <Plus className="h-3 w-3" />
                              )}
                              {isZh ? '继续探索 +5' : 'Explore +5'}
                            </button>
                          </div>

                          {exploreNotes[`${c.finding_id}-L3`] && (
                            <div className="font-mono text-[10.5px] text-[#156a49]">
                              {exploreNotes[`${c.finding_id}-L3`]}
                            </div>
                          )}

                          {l3List.length === 0 ? (
                            <div className="py-4 text-center font-mono text-[11px] text-[#8c857b]">
                              {isZh ? '点击右上角「继续探索 +5」生成前 5 个候选 CWE' : 'Click Explore +5 to generate 5 CWEs'}
                            </div>
                          ) : (
                            <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                              {l3List.map((item, idx) => {
                                const btnKey = `${c.finding_id}-L3-${item.value}`;
                                const isBusy = submittingKey === btnKey;
                                return (
                                  <div
                                    key={`${item.value}-${idx}`}
                                    className="rounded border border-[#e6e2d8] bg-white px-2.5 py-2 space-y-1"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                                      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px]">
                                        <span className="rounded bg-[#f4f2ec] px-1 py-0.5 text-[9.5px] font-bold text-[#57534e]">
                                          R{item.round}·#{idx + 1}
                                        </span>
                                        <span className="font-bold text-[#9a5b13]">{item.value}</span>
                                        <button
                                          type="button"
                                          onClick={() => handleCopy(btnKey, item.value)}
                                          className="text-[#78716c] hover:text-[#18181b]"
                                        >
                                          {copiedKey === btnKey ? (
                                            <Check className="h-3 w-3 text-[#157a54]" />
                                          ) : (
                                            <Copy className="h-3 w-3" />
                                          )}
                                        </button>
                                        <span className="rounded border border-[#b7dfc8] bg-[#eef8f2] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#156a49]">
                                          {sourceLabel(item.source)}
                                        </span>
                                        {statusPill(item.status)}
                                      </div>

                                      <button
                                        type="button"
                                        disabled={Boolean(submittingKey) || item.status === 'accepted'}
                                        onClick={() => handleDirectSubmit(c, 3, item.value, btnKey)}
                                        className="inline-flex items-center gap-1 rounded bg-[#157a54] px-2 py-0.5 text-[10.5px] font-semibold text-white hover:bg-[#116343] disabled:opacity-45"
                                      >
                                        {isBusy ? (
                                          <Loader2 className="h-2.5 w-2.5 animate-spin" />
                                        ) : (
                                          <Send className="h-2.5 w-2.5" />
                                        )}
                                        {isZh ? '提交 L3' : 'Submit'}
                                      </button>
                                    </div>
                                    {item.name && (
                                      <div className="truncate font-mono text-[10.5px] font-medium text-[#18181b]">
                                        {item.name}
                                      </div>
                                    )}
                                    {item.rationale && (
                                      <div className="text-[10.5px] text-[#78716c]">{item.rationale}</div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {receipt && (
                    <div
                      className={`rounded border px-2.5 py-1.5 font-mono text-[11px] ${
                        receipt.ok
                          ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                          : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                      }`}
                    >
                      {receipt.text}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* 3. Task Submission Ledger (shown whenever task has submission attempts/blocks/manual receipts) */}
      {submissions.length > 0 && (
        <div className="studio-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#18181b]">
              <Send className="h-3.5 w-3.5 text-[#1e40af]" />
              {isZh ? `平台提交记录 (${submissions.length})` : `Platform Submission Records (${submissions.length})`}
            </span>
            <span className="font-mono text-[10.5px] text-[#78716c]">
              {isZh ? '含自动提交、人工提交与平台回执明细' : 'Auto, manual & platform receipts'}
            </span>
          </div>
          <SubmissionRecordsList
            records={submissions}
            compact
            onOpenFinding={onOpenFinding}
          />
        </div>
      )}

      {/* 4. Active / Recent Workers Cards */}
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
