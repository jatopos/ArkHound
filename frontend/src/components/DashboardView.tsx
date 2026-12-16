import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  CheckCircle2,
  Flame,
  GitCompare,
  Play,
  ShieldAlert,
  Square,
  Swords,
  XCircle,
} from 'lucide-react';
import { api, fmtAgo, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { DashboardData, LiveChallengeStatusRow, LiveContestOverview } from '../types';
import { LiveContestPanel } from './LiveContestPanel';

interface Props {
  dashboard: DashboardData | null;
  onQuickTask: (kind: 'audit' | 'pr_delta' | 'map') => void;
  onOpenTask: (wsId: string, taskId?: string) => void;
  onStopTask: (taskId: string) => void;
  onJumpContest: (showApprovals?: boolean) => void;
  onDeployChallenge: (ch: LiveChallengeStatusRow, gameId: number) => void;
  onGoSettings: () => void;
}

export function DashboardView({
  dashboard,
  onQuickTask,
  onOpenTask,
  onStopTask,
  onJumpContest,
  onDeployChallenge,
  onGoSettings,
}: Props) {
  const { lang, t } = useI18n();
  const isZh = lang === 'zh';

  const [selectedGameId, setSelectedGameId] = useState<number | null>(null);
  const [liveContest, setLiveContest] = useState<LiveContestOverview | null>(null);
  const [liveLoading, setLiveLoading] = useState(false);
  const [hydratingTracks, setHydratingTracks] = useState(false);
  const [feedTab, setFeedTab] = useState<'arena' | 'console'>('arena');
  const hydratedGameRef = useRef<number | null>(null);

  const loadLiveContest = useCallback(
    async (opts?: { gameId?: number | null; includeTracks?: boolean; refresh?: boolean }) => {
      const gid = opts?.gameId !== undefined ? opts.gameId : selectedGameId;
      const incTracks = Boolean(opts?.includeTracks);
      if (incTracks) setHydratingTracks(true);
      else setLiveLoading(true);
      try {
        const res = await api.contestLiveOverview({
          game_id: gid,
          include_tracks: incTracks,
          refresh: Boolean(opts?.refresh),
          top: 30,
        });
        setLiveContest(res);
        if (res.authenticated && res.game_id && selectedGameId === null) {
          setSelectedGameId(res.game_id);
        }
        return res;
      } catch {
        return null;
      } finally {
        if (incTracks) setHydratingTracks(false);
        else setLiveLoading(false);
      }
    },
    [selectedGameId]
  );

  // Initial fast fetch + one-shot lazy Track hydration per contest
  useEffect(() => {
    let cancelled = false;
    loadLiveContest({ gameId: selectedGameId, includeTracks: false, refresh: false }).then((res) => {
      if (cancelled || !res?.authenticated || !res.game_id) return;
      if (!res.tracks_hydrated && hydratedGameRef.current !== res.game_id) {
        hydratedGameRef.current = res.game_id;
        loadLiveContest({ gameId: res.game_id, includeTracks: true, refresh: false });
      }
    });
    return () => {
      cancelled = true;
    };
  }, [selectedGameId, loadLiveContest]);

  // Polite 30s live polling of scoreboard & standings (reuses cached Track overlay)
  useEffect(() => {
    const id = window.setInterval(() => {
      loadLiveContest({ gameId: selectedGameId, includeTracks: false, refresh: true });
    }, 30000);
    return () => window.clearInterval(id);
  }, [selectedGameId, loadLiveContest]);

  if (!dashboard) {
    return (
      <div className="studio-card flex h-72 items-center justify-center font-mono text-xs text-[#5f726e]">
        Loading operations dashboard...
      </div>
    );
  }

  const { stats, readiness, running_tasks, recent_workspaces, pending_approvals, activity } = dashboard;

  return (
    <div className="space-y-5">
      {/* Quick Operations Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => onQuickTask('audit')}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#121b1a] px-3.5 py-2 text-xs font-semibold text-[#f8fafa] hover:bg-[#1b2e2c] transition"
          >
            <Play className="h-3.5 w-3.5" /> {t('quickAudit')}
          </button>
          <button
            onClick={() => onQuickTask('pr_delta')}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#c4d2ce] bg-white px-3.5 py-2 text-xs font-semibold text-[#121b1a] hover:bg-[#f8fafa] transition"
          >
            <GitCompare className="h-3.5 w-3.5 text-[#1d4f8a]" /> {t('quickPrDelta')}
          </button>
          <button
            onClick={() => onJumpContest(false)}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#c4d2ce] bg-white px-3.5 py-2 text-xs font-semibold text-[#121b1a] hover:bg-[#f8fafa] transition"
          >
            <Swords className="h-3.5 w-3.5 text-[#0f665d]" /> {t('quickContest')}
          </button>
        </div>

        {/* Readiness Pills */}
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
          {(
            [
              [t('envKey'), readiness.api_key_ready],
              [t('envSource'), readiness.source_root_ready],
              [t('envSepolicy'), readiness.sepolicy_ready],
              [t('envCookie'), readiness.cookie_ready],
            ] as [string, boolean][]
          ).map(([label, ok]) => (
            <span
              key={label}
              className={`inline-flex items-center gap-1 ${ok ? 'text-[#147a57]' : 'text-[#c23b2b]'}`}
            >
              {ok ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
              {label}
            </span>
          ))}
        </div>
      </div>

      {/* Live Contest Standing, Solve Matrix & Scoreboard */}
      <LiveContestPanel
        data={liveContest}
        loading={liveLoading}
        hydratingTracks={hydratingTracks}
        selectedGameId={selectedGameId}
        onSelectGame={(gid) => {
          hydratedGameRef.current = null;
          setSelectedGameId(gid);
        }}
        onRefresh={() => loadLiveContest({ gameId: selectedGameId, includeTracks: false, refresh: true })}
        onSyncTracks={() => loadLiveContest({ gameId: selectedGameId, includeTracks: true, refresh: true })}
        onDeployChallenge={onDeployChallenge}
        onGoSettings={onGoSettings}
      />

      {/* 5 Operational Stats */}
      <div className="studio-card grid grid-cols-2 divide-y divide-[#d5dfdc] lg:grid-cols-5 lg:divide-x lg:divide-y-0">
        <div className="p-4">
          <div className="text-[11px] font-medium text-[#5f726e]">{t('statRunning')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span
              className={`font-mono text-2xl font-bold ${
                stats.running_tasks > 0 ? 'text-[#147a57]' : 'text-[#121b1a]'
              }`}
            >
              {stats.running_tasks}
            </span>
            <span className="font-mono text-xs text-[#5f726e]">/ {stats.total_campaigns}</span>
          </div>
        </div>

        <button
          onClick={() => onJumpContest(true)}
          className="p-4 text-left hover:bg-[#f8fafa] transition"
        >
          <div className="text-[11px] font-medium text-[#5f726e]">{t('statApprovals')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span
              className={`font-mono text-2xl font-bold ${
                stats.pending_approvals > 0 ? 'text-[#c23b2b]' : 'text-[#121b1a]'
              }`}
            >
              {stats.pending_approvals}
            </span>
            <span className="font-mono text-xs text-[#1d4f8a]">→</span>
          </div>
        </button>

        <div className="p-4">
          <div className="text-[11px] font-medium text-[#5f726e]">{t('statConfirmed')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#147a57]">{stats.total_survived}</span>
            <span className="font-mono text-xs text-[#c23b2b]">({stats.total_killed_fp} FP)</span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-[11px] font-medium text-[#5f726e]">{t('statSurface')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#121b1a]">{stats.total_covered}</span>
            <span className="font-mono text-xs text-[#5f726e]">/ {stats.total_nodes}</span>
          </div>
        </div>

        <div className="col-span-2 p-4 lg:col-span-1">
          <div className="text-[11px] font-medium text-[#5f726e]">{t('statSpend')}</div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-[#a36114]">
            {fmtUsd(stats.total_cost_usd)}
          </div>
        </div>
      </div>

      {/* Main Operations Split: Active & Recent Tasks (7 cols) + Approvals & Activity Stream (5 cols) */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left: Active & Recent Campaigns */}
        <div className="studio-card overflow-hidden xl:col-span-7">
          <div className="flex items-center justify-between border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-3">
            <span className="text-xs font-semibold text-[#121b1a]">{t('activeTasksTitle')}</span>
            <span className="font-mono text-[11px] text-[#5f726e]">
              {running_tasks.length} running · {recent_workspaces.length} recent
            </span>
          </div>

          {/* Live Running Tasks */}
          {running_tasks.length > 0 && (
            <div className="divide-y divide-[#e9efed] border-b border-[#d5dfdc] bg-[#edf8f3]">
              {running_tasks.map((tk) => (
                <div key={tk.task_id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="inline-flex h-2 w-2 rounded-full bg-[#147a57] animate-pulse" />
                      <span className="text-xs font-bold text-[#121b1a]">{tk.title}</span>
                      <span className="rounded border border-[#a7dfc8] bg-white px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0f664b]">
                        RUNNING
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-[#495b58]">
                      {tk.repo} · {tk.metrics.covered}/{tk.metrics.nodes} nodes · {tk.metrics.survived} survived ·{' '}
                      {fmtUsd(tk.metrics.total_cost_usd)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => onOpenTask(tk.ws_id, tk.task_id)}
                      className="inline-flex items-center gap-1 rounded-md border border-[#121b1a] bg-[#121b1a] px-2.5 py-1 text-[11px] font-semibold text-white"
                    >
                      {t('openRoom')} <ArrowUpRight className="h-3 w-3" />
                    </button>
                    <button
                      onClick={() => onStopTask(tk.task_id)}
                      className="inline-flex items-center gap-1 rounded-md border border-[#edb9b3] bg-[#fceae8] px-2.5 py-1 text-[11px] font-semibold text-[#a42f22]"
                    >
                      <Square className="h-3 w-3" /> {t('stopTask')}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Recent Workspaces */}
          <div className="divide-y divide-[#e9efed]">
            {recent_workspaces.length === 0 && running_tasks.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#5f726e]">{t('noRunningTasks')}</div>
            ) : (
              recent_workspaces.map((w) => (
                <div
                  key={w.ws_id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-[#f8fafa] transition"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-[#121b1a]">{w.ws_id}</span>
                      <span className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-1.5 py-0.5 font-mono text-[10px] text-[#495b58]">
                        {w.repos.slice(0, 2).join(', ') || 'multi'}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-[#5f726e]">
                      {w.covered}/{w.nodes} nodes ·{' '}
                      <span className="font-semibold text-[#147a57]">{w.survived} SURVIVED</span> ·{' '}
                      <span className="text-[#c23b2b]">{w.killed_fp} FP</span> ·{' '}
                      <span className="text-[#a36114]">{fmtUsd(w.total_cost_usd)}</span>
                    </div>
                  </div>
                  <button
                    onClick={() => onOpenTask(w.ws_id)}
                    className="inline-flex items-center gap-1 rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1 font-mono text-[11px] font-medium text-[#121b1a] hover:border-[#121b1a]"
                  >
                    {t('openRoom')} <ArrowUpRight className="h-3 w-3" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right: Pending Approvals + Live Activity Stream */}
        <div className="space-y-5 xl:col-span-5">
          {pending_approvals.length > 0 && (
            <div className="studio-card overflow-hidden border-l-2 border-l-[#c23b2b]">
              <div className="flex items-center justify-between border-b border-[#d5dfdc] bg-[#fdf0ee] px-4 py-2.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#a42f22]">
                  <ShieldAlert className="h-3.5 w-3.5" /> {t('pendingApprovalsTitle')} ({pending_approvals.length})
                </span>
                <button
                  onClick={() => onJumpContest(true)}
                  className="font-mono text-[11px] font-semibold text-[#c23b2b] hover:underline"
                >
                  Review →
                </button>
              </div>
              <div className="divide-y divide-[#e9efed]">
                {pending_approvals.slice(0, 4).map((a) => (
                  <div key={a.approval_id} className="px-4 py-2.5 text-xs">
                    <div className="flex items-center justify-between font-mono text-[10.5px]">
                      <span className="font-bold text-[#121b1a]">
                        #{a.challenge_id} · L{a.level}
                      </span>
                      <span className="text-[#a36114]">{a.cwe_id || 'CWE-?'}</span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-[#1d4f8a]">{a.answer}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="studio-card overflow-hidden">
            <div className="flex items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
              <span className="text-xs font-semibold text-[#121b1a]">
                {feedTab === 'arena' && liveContest?.authenticated ? t('liveArenaFeed') : t('activityTitle')}
              </span>
              {liveContest?.authenticated && (
                <div className="inline-flex rounded border border-[#c4d2ce] bg-white p-0.5 text-[10.5px]">
                  <button
                    onClick={() => setFeedTab('arena')}
                    className={`rounded px-2 py-0.5 font-medium transition ${
                      feedTab === 'arena' ? 'bg-[#121b1a] text-white' : 'text-[#495b58]'
                    }`}
                  >
                    {t('liveArenaFeed')}
                  </button>
                  <button
                    onClick={() => setFeedTab('console')}
                    className={`rounded px-2 py-0.5 font-medium transition ${
                      feedTab === 'console' ? 'bg-[#121b1a] text-white' : 'text-[#495b58]'
                    }`}
                  >
                    {t('liveConsoleFeed')}
                  </button>
                </div>
              )}
            </div>

            {feedTab === 'arena' && liveContest?.authenticated ? (
              <div className="max-h-[420px] divide-y divide-[#e9efed] overflow-y-auto">
                {liveContest.events.length === 0 ? (
                  <div className="p-6 text-center text-xs text-[#5f726e]">
                    {isZh ? '暂无赛场播报记录。' : 'No arena notices yet.'}
                  </div>
                ) : (
                  liveContest.events.map((ev) => {
                    const badge =
                      ev.type === 'FirstBlood'
                        ? { cls: 'bg-[#fef3c7] text-[#92400e]', label: '1B' }
                        : ev.type === 'SecondBlood'
                        ? { cls: 'bg-[#f1f5f9] text-[#334155]', label: '2B' }
                        : ev.type === 'ThirdBlood'
                        ? { cls: 'bg-[#ffedd5] text-[#9a3412]', label: '3B' }
                        : { cls: 'bg-[#e2f4ec] text-[#0f664b]', label: 'ADJ' };
                    return (
                      <div key={`${ev.id}-${ev.type}`} className="flex items-start gap-2.5 px-4 py-2.5">
                        <span
                          className={`mt-0.5 inline-flex shrink-0 items-center gap-0.5 rounded px-1.5 py-0.5 font-mono text-[9.5px] font-bold ${badge.cls}`}
                        >
                          {ev.type.includes('Blood') && <Flame className="h-2.5 w-2.5" />}
                          {badge.label}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate text-xs font-semibold text-[#121b1a]">
                              {ev.team}{' '}
                              <span className="font-mono font-normal text-[#c23b2b]">{ev.target}</span>
                            </span>
                            <span className="shrink-0 font-mono text-[10px] text-[#7b8e8a]">
                              {fmtAgo(ev.time)}
                            </span>
                          </div>
                          {ev.detail && (
                            <div className="mt-0.5 truncate font-mono text-[10.5px] text-[#5f726e]">
                              {ev.detail}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            ) : (
              <div className="max-h-[420px] divide-y divide-[#e9efed] overflow-y-auto">
                {activity.map((ev) => {
                  const dotColor =
                    ev.severity === 'ok'
                      ? 'bg-[#147a57]'
                      : ev.severity === 'error'
                      ? 'bg-[#c23b2b]'
                      : ev.severity === 'warn'
                      ? 'bg-[#b45309]'
                      : 'bg-[#1d4f8a]';
                  return (
                    <div key={ev.event_id} className="flex items-start gap-2.5 px-4 py-2.5">
                      <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${dotColor}`} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs font-semibold text-[#121b1a]">{ev.title}</span>
                          <span className="shrink-0 font-mono text-[10px] text-[#7b8e8a]">
                            {fmtAgo(ev.created_at)}
                          </span>
                        </div>
                        {ev.detail && (
                          <div className="mt-0.5 truncate font-mono text-[10.5px] text-[#5f726e]">{ev.detail}</div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
