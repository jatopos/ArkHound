import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Swords,
  XCircle,
} from 'lucide-react';
import { api, fmtAgo } from '../api';
import { useI18n } from '../i18n';
import type {
  ApprovalRecord,
  ContestChallenge,
  ContestChallengeState,
  ContestGame,
  SubmissionRecord,
} from '../types';
import type { TaskDraftPreset } from './NewTaskModal';
import { SubmissionRecordsList } from './SubmissionRecordsList';

interface Props {
  initialSubTab?: 'challenges' | 'approvals' | 'submissions';
  onLaunchTask: (preset: TaskDraftPreset) => void;
  onGoSettings: () => void;
  onApprovalsChanged: () => void;
  onOpenTask?: (wsId: string, taskId?: string) => void;
}

export function ContestArenaView({
  initialSubTab = 'challenges',
  onLaunchTask,
  onGoSettings,
  onApprovalsChanged,
  onOpenTask,
}: Props) {
  const { lang, t } = useI18n();
  const isZh = lang === 'zh';
  const [subTab, setSubTab] = useState<'challenges' | 'approvals' | 'submissions'>(initialSubTab);
  const [auth, setAuth] = useState<boolean>(true);
  const [user, setUser] = useState<string>('');
  const [authError, setAuthError] = useState<string>('');
  const [games, setGames] = useState<ContestGame[]>([]);
  const [gameId, setGameId] = useState<number | null>(null);
  const [challenges, setChallenges] = useState<ContestChallenge[]>([]);
  const [loadingChallenges, setLoadingChallenges] = useState(false);
  const [selectedCh, setSelectedCh] = useState<ContestChallenge | null>(null);
  const [chState, setChState] = useState<ContestChallengeState | null>(null);
  const [loadingState, setLoadingState] = useState(false);

  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [submissions, setSubmissions] = useState<SubmissionRecord[]>([]);
  const [subFilter, setSubFilter] = useState<'ALL' | 'ACCEPTED' | 'BLOCKED' | 'DRY_RUN'>('ALL');
  const [decidingId, setDecidingId] = useState<string | null>(null);

  useEffect(() => {
    setSubTab(initialSubTab);
  }, [initialSubTab]);

  const loadGames = () => {
    api
      .contestGames()
      .then((res) => {
        setAuth(res.authenticated);
        setUser(res.user || '');
        setAuthError(res.error || '');
        setGames(res.games || []);
        const pick = res.default_game_id || res.games?.[0]?.id || null;
        setGameId((prev) => prev ?? pick);
      })
      .catch((e) => {
        setAuth(false);
        setAuthError(String(e));
      });
  };

  const loadApprovals = () => {
    api
      .approvals('ALL')
      .then((res) => setApprovals(res.approvals))
      .catch(() => {});
  };

  const loadSubmissions = () => {
    api
      .submissions(undefined, 120)
      .then((res) => setSubmissions(res.submissions || []))
      .catch(() => {});
  };

  useEffect(() => {
    loadGames();
    loadApprovals();
    loadSubmissions();
  }, []);

  useEffect(() => {
    if (!gameId || !auth) return;
    let alive = true;
    setLoadingChallenges(true);
    api
      .contestChallenges(gameId)
      .then((res) => {
        if (!alive) return;
        setChallenges(res.challenges || []);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoadingChallenges(false);
      });
    return () => {
      alive = false;
    };
  }, [gameId, auth]);

  const inspectChallenge = (ch: ContestChallenge) => {
    setSelectedCh(ch);
    setChState(null);
    if (!gameId) return;
    setLoadingState(true);
    api
      .contestChallengeDetail(gameId, ch.id)
      .then((res) => setChState(res.state))
      .catch(() => {})
      .finally(() => setLoadingState(false));
  };

  const handleApprove = async (id: string, dryRun: boolean) => {
    setDecidingId(id);
    try {
      await api.approveSubmission(id, dryRun);
      loadApprovals();
      onApprovalsChanged();
    } finally {
      setDecidingId(null);
    }
  };

  const handleReject = async (id: string) => {
    setDecidingId(id);
    try {
      await api.rejectSubmission(id);
      loadApprovals();
      onApprovalsChanged();
    } finally {
      setDecidingId(null);
    }
  };

  const pendingCount = approvals.filter((a) => a.status === 'PENDING').length;

  return (
    <div className="space-y-4">
      {/* Top Arena Control Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex rounded-md border border-[#c4d2ce] bg-[#edf2f0] p-0.5 text-xs">
            <button
              onClick={() => setSubTab('challenges')}
              className={`rounded px-3 py-1 font-semibold transition ${
                subTab === 'challenges' ? 'bg-white text-[#121b1a] shadow-2xs' : 'text-[#5f726e]'
              }`}
            >
              {t('arenaTabChallenges')} ({challenges.length})
            </button>
            <button
              onClick={() => setSubTab('approvals')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1 font-semibold transition ${
                subTab === 'approvals' ? 'bg-white text-[#121b1a] shadow-2xs' : 'text-[#5f726e]'
              }`}
            >
              <span>{t('arenaTabApprovals')}</span>
              {pendingCount > 0 && (
                <span className="rounded bg-[#c23b2b] px-1.5 py-0.5 font-mono text-[10px] text-white">
                  {pendingCount}
                </span>
              )}
            </button>
            <button
              onClick={() => setSubTab('submissions')}
              className={`rounded px-3 py-1 font-semibold transition ${
                subTab === 'submissions' ? 'bg-white text-[#121b1a] shadow-2xs' : 'text-[#5f726e]'
              }`}
            >
              {t('arenaTabSubmissions')} ({submissions.length})
            </button>
          </div>

          {auth && games.length > 0 && (
            <select
              value={gameId ?? ''}
              onChange={(e) => setGameId(Number(e.target.value))}
              className="rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#121b1a]"
            >
              {games.map((g) => (
                <option key={g.id} value={g.id}>
                  #{g.id} · {g.title}
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {auth && user && (
            <span className="rounded border border-[#a7dfc8] bg-[#e2f4ec] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#0f664b]">
              ● {user}
            </span>
          )}
          {gameId && (
            <button
              onClick={() =>
                onLaunchTask({
                  modeType: 'nday',
                  scope: 'all',
                  game_id: gameId,
                  title: `Autonomous Compete-All · Game #${gameId}`,
                  live: false,
                })
              }
              className="inline-flex items-center gap-1.5 rounded-md bg-[#121b1a] px-3 py-1.5 text-xs font-semibold text-[#f8fafa] hover:bg-[#1b2e2c]"
            >
              <Swords className="h-3.5 w-3.5" /> {t('autoCompeteAll')}
            </button>
          )}
          <button
            onClick={() => {
              loadGames();
              loadApprovals();
              loadSubmissions();
            }}
            className="rounded-md border border-[#c4d2ce] bg-white p-1.5 text-[#495b58] hover:border-[#121b1a]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingChallenges ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Sub-Tab A: Live Challenge Matrix */}
      {subTab === 'challenges' ? (
        !auth ? (
          <div className="studio-card p-8 text-center space-y-3">
            <ShieldAlert className="mx-auto h-8 w-8 text-[#c23b2b]" />
            <div className="text-sm font-semibold text-[#121b1a]">{t('contestNotAuth')}</div>
            {authError && <div className="font-mono text-xs text-[#5f726e]">{authError}</div>}
            <button
              onClick={onGoSettings}
              className="rounded-md bg-[#121b1a] px-4 py-2 text-xs font-semibold text-white"
            >
              {t('goSettings')}
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* Challenges Table */}
            <div className="studio-card overflow-hidden xl:col-span-8">
              <div className="max-h-[640px] overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 border-b border-[#d5dfdc] bg-[#f8fafa] font-mono text-[10px] text-[#5f726e] uppercase">
                    <tr>
                      <th className="px-4 py-2.5">ID / Challenge</th>
                      <th className="px-3 py-2.5">Local Repo</th>
                      <th className="px-3 py-2.5 text-right">Pts</th>
                      <th className="px-4 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e9efed]">
                    {challenges.map((ch) => {
                      const active = selectedCh?.id === ch.id;
                      return (
                        <tr
                          key={ch.id}
                          onClick={() => inspectChallenge(ch)}
                          className={`cursor-pointer transition ${
                            active ? 'bg-[#e2f2f0]' : 'hover:bg-[#f8fafa]'
                          }`}
                        >
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[11px] font-bold text-[#5f726e]">#{ch.id}</span>
                              <span className="font-semibold text-[#121b1a]">{ch.title}</span>
                            </div>
                            {ch.local_subdir && (
                              <div className="mt-0.5 font-mono text-[10px] text-[#5f726e]">
                                subdir: {ch.local_subdir}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-3 font-mono text-[11px]">
                            {ch.local_source_ready ? (
                              <span className="inline-flex items-center gap-1 text-[#147a57]">
                                <CheckCircle2 className="h-3.5 w-3.5" /> {ch.local_repo}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[#7b8e8a]">
                                <XCircle className="h-3.5 w-3.5" /> {ch.local_repo || t('sourceUnmatched')}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-3 text-right font-mono font-semibold text-[#121b1a]">
                            {ch.score ?? '-'}
                          </td>
                          <td className="px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                onClick={() =>
                                  onLaunchTask({
                                    modeType: 'nday',
                                    scope: 'single',
                                    game_id: gameId || 2,
                                    challenge_id: ch.id,
                                    repo: ch.local_repo || ch.title,
                                    subdir: ch.local_subdir || undefined,
                                    archetype: ch.local_archetype || undefined,
                                    title: isZh ? `人工提交 · #${ch.id} ${ch.title}` : `Manual #${ch.id} ${ch.title}`,
                                    live: false,
                                  })
                                }
                                className="rounded border border-[#c4d2ce] bg-white px-2 py-1 font-mono text-[10.5px] font-medium text-[#121b1a] hover:border-[#121b1a]"
                              >
                                {t('deployDryRun')}
                              </button>
                              <button
                                onClick={() =>
                                  onLaunchTask({
                                    modeType: 'nday',
                                    scope: 'single',
                                    game_id: gameId || 2,
                                    challenge_id: ch.id,
                                    repo: ch.local_repo || ch.title,
                                    subdir: ch.local_subdir || undefined,
                                    archetype: ch.local_archetype || undefined,
                                    title: `LIVE #${ch.id} ${ch.title}`,
                                    live: true,
                                  })
                                }
                                className="inline-flex items-center gap-1 rounded bg-[#c23b2b] px-2 py-1 font-mono text-[10.5px] font-semibold text-white hover:bg-[#93271c]"
                              >
                                <Play className="h-2.5 w-2.5" /> {t('deployLive')}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Live Track & Risk Guard Inspector */}
            <div className="studio-card p-4 space-y-4 xl:col-span-4">
              <div className="flex items-center justify-between border-b border-[#e9efed] pb-2.5">
                <span className="text-xs font-semibold text-[#121b1a]">{t('challengeTracks')}</span>
                {selectedCh && <span className="font-mono text-xs text-[#5f726e]">#{selectedCh.id}</span>}
              </div>

              {!selectedCh ? (
                <div className="py-12 text-center text-xs text-[#5f726e]">
                  Click a challenge row to inspect live tracks, cooldowns, and attempt quotas.
                </div>
              ) : loadingState ? (
                <div className="py-12 text-center font-mono text-xs text-[#5f726e]">Querying platform...</div>
              ) : !chState ? (
                <div className="py-12 text-center text-xs text-[#c23b2b]">Failed to fetch challenge state.</div>
              ) : (
                <div className="space-y-3 font-mono text-xs">
                  <div className="font-sans text-sm font-bold text-[#121b1a]">{selectedCh.title}</div>

                  {/* Guards */}
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] p-2">
                      <div className="text-[10px] text-[#7b8e8a]">LOCK / COOLDOWN</div>
                      <div
                        className={`font-semibold ${
                          chState.challengeLocked || chState.challengeLock?.isLocked || chState.cooldown?.cooldownUntil
                            ? 'text-[#c23b2b]'
                            : 'text-[#147a57]'
                        }`}
                      >
                        {chState.challengeLocked || chState.challengeLock?.isLocked
                          ? 'LOCKED'
                          : chState.cooldown?.cooldownUntil
                          ? 'COOLDOWN'
                          : 'CLEAR'}
                      </div>
                    </div>
                    <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] p-2">
                      <div className="text-[10px] text-[#7b8e8a]">WRONG / QUOTA</div>
                      <div className="font-semibold text-[#121b1a]">
                        {chState.cooldown?.wrongCount ?? 0}/{chState.cooldown?.threshold ?? 5}
                      </div>
                    </div>
                  </div>

                  {/* Tracks */}
                  <div className="space-y-2">
                    {(chState.tracks || []).map((tr) => (
                      <div
                        key={tr.trackId}
                        className="rounded-md border border-[#d5dfdc] bg-[#f8fafa] p-2.5 space-y-1.5"
                      >
                        <div className="text-[10.5px] font-bold text-[#121b1a]">
                          Track {tr.trackId.slice(0, 10)}
                        </div>
                        <div className="flex items-center gap-1.5">
                          {(tr.levels || []).map((lv) => {
                            const solved = lv.status === 'Solved';
                            const banned = lv.status === 'Banned' || lv.status === 'Locked';
                            return (
                              <span
                                key={lv.level}
                                className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                                  solved
                                    ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                                    : banned
                                    ? 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
                                    : 'border-[#c4d2ce] bg-white text-[#495b58]'
                                }`}
                              >
                                L{lv.level} {solved ? '✓' : banned ? '✕' : '○'}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )
      ) : subTab === 'approvals' ? (
        /* Sub-Tab B: Human-in-the-Loop Approval Gate */
        <div className="studio-card overflow-hidden">
          {approvals.length === 0 ? (
            <div className="p-10 text-center text-xs text-[#5f726e]">{t('noApprovals')}</div>
          ) : (
            <div className="divide-y divide-[#e9efed]">
              {approvals.map((a) => {
                const isPending = a.status === 'PENDING' || a.status === 'FAILED';
                return (
                  <div key={a.approval_id} className="flex flex-wrap items-start justify-between gap-4 p-4">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-bold ${
                            a.status === 'SUBMITTED' || a.status === 'APPROVED'
                              ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                              : a.status === 'PENDING'
                              ? 'border-[#e8cfa3] bg-[#fbf1e1] text-[#925510]'
                              : 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
                          }`}
                        >
                          {a.status}
                        </span>
                        <span className="font-bold text-[#121b1a]">
                          Game #{a.game_id} · Challenge #{a.challenge_id} · Level {a.level}
                        </span>
                        <span className="text-[#a36114]">{a.cwe_id || 'CWE-?'}</span>
                        <span className="text-[#7b8e8a]">{fmtAgo(a.created_at)}</span>
                      </div>
                      <div className="text-sm font-semibold text-[#121b1a]">{a.title}</div>
                      <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-2.5 py-1.5 font-mono text-xs text-[#1d4f8a] break-all">
                        {a.answer}
                      </div>
                      {Object.keys(a.response || {}).length > 0 && (
                        <pre className="mt-1 overflow-x-auto rounded bg-[#f2f5f4] p-2 font-mono text-[10.5px] text-[#495b58]">
                          {JSON.stringify(a.response, null, 2).slice(0, 420)}
                        </pre>
                      )}
                    </div>

                    {isPending && (
                      <div className="flex shrink-0 flex-col gap-1.5 sm:flex-row">
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleApprove(a.approval_id, false)}
                          className="inline-flex items-center gap-1 rounded-md bg-[#147a57] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0f664b] disabled:opacity-50"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" /> {t('approveLive')}
                        </button>
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleApprove(a.approval_id, true)}
                          className="rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#121b1a] hover:border-[#121b1a]"
                        >
                          {t('approveDry')}
                        </button>
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleReject(a.approval_id)}
                          className="rounded-md border border-[#edb9b3] bg-[#fceae8] px-2.5 py-1.5 text-xs font-medium text-[#a42f22]"
                        >
                          {t('rejectBtn')}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        /* Sub-Tab C: Full Submission History */
        <div className="studio-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
            <span className="text-xs font-bold text-[#121b1a]">
              {t('arenaTabSubmissions')} ({submissions.length})
            </span>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              {(
                [
                  ['ALL', isZh ? '全部' : 'All'],
                  ['ACCEPTED', isZh ? '命中通过' : 'Accepted'],
                  ['BLOCKED', isZh ? '受阻/未命中' : 'Blocked / Wrong'],
                  ['DRY_RUN', isZh ? '待人工提交' : 'Manual Queue'],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setSubFilter(k)}
                  className={`rounded px-2.5 py-1 font-medium transition ${
                    subFilter === k
                      ? 'bg-[#121b1a] text-white'
                      : 'border border-[#c4d2ce] bg-white text-[#495b58] hover:border-[#121b1a]'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
          </div>
          <SubmissionRecordsList
            records={submissions.filter((s) => {
              if (subFilter === 'ALL') return true;
              if (subFilter === 'ACCEPTED') return s.status === 'ACCEPTED' || s.status === 'PARTIAL';
              if (subFilter === 'BLOCKED') return s.status === 'BLOCKED' || s.status === 'WRONG';
              return s.status === 'DRY_RUN';
            })}
            onOpenTask={onOpenTask}
          />
        </div>
      )}
    </div>
  );
}
