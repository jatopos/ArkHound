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
          <div className="flex rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-xs">
            <button
              onClick={() => setSubTab('challenges')}
              className={`rounded px-3 py-1 font-semibold transition ${
                subTab === 'challenges' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
              }`}
            >
              {t('arenaTabChallenges')} ({challenges.length})
            </button>
            <button
              onClick={() => setSubTab('approvals')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1 font-semibold transition ${
                subTab === 'approvals' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
              }`}
            >
              <span>{t('arenaTabApprovals')}</span>
              {pendingCount > 0 && (
                <span className="rounded bg-[#b83b24] px-1.5 py-0.5 font-mono text-[10px] text-white">
                  {pendingCount}
                </span>
              )}
            </button>
            <button
              onClick={() => setSubTab('submissions')}
              className={`rounded px-3 py-1 font-semibold transition ${
                subTab === 'submissions' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
              }`}
            >
              {t('arenaTabSubmissions')} ({submissions.length})
            </button>
          </div>

          {auth && games.length > 0 && (
            <select
              value={gameId ?? ''}
              onChange={(e) => setGameId(Number(e.target.value))}
              className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#18181b]"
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
            <span className="rounded border border-[#b7dfc8] bg-[#e8f5ee] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#156a49]">
              ● {user}
            </span>
          )}
          {gameId && (
            <button
              onClick={() =>
                onLaunchTask({
                  modeType: 'contest',
                  scope: 'all',
                  game_id: gameId,
                  title: `Autonomous Compete-All · Game #${gameId}`,
                  live: false,
                })
              }
              className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27]"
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
            className="rounded-md border border-[#d6d0c4] bg-white p-1.5 text-[#57534e] hover:border-[#18181b]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingChallenges ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Sub-Tab A: Live Challenge Matrix */}
      {subTab === 'challenges' ? (
        !auth ? (
          <div className="studio-card p-8 text-center space-y-3">
            <ShieldAlert className="mx-auto h-8 w-8 text-[#b83b24]" />
            <div className="text-sm font-semibold text-[#18181b]">{t('contestNotAuth')}</div>
            {authError && <div className="font-mono text-xs text-[#78716c]">{authError}</div>}
            <button
              onClick={onGoSettings}
              className="rounded-md bg-[#18181b] px-4 py-2 text-xs font-semibold text-white"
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
                  <thead className="sticky top-0 border-b border-[#e2ddd3] bg-[#faf8f4] font-mono text-[10px] text-[#78716c] uppercase">
                    <tr>
                      <th className="px-4 py-2.5">ID / Challenge</th>
                      <th className="px-3 py-2.5">Local Repo</th>
                      <th className="px-3 py-2.5 text-right">Pts</th>
                      <th className="px-4 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ece8df]">
                    {challenges.map((ch) => {
                      const active = selectedCh?.id === ch.id;
                      return (
                        <tr
                          key={ch.id}
                          onClick={() => inspectChallenge(ch)}
                          className={`cursor-pointer transition ${
                            active ? 'bg-[#faf6ef]' : 'hover:bg-[#faf8f4]'
                          }`}
                        >
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[11px] font-bold text-[#78716c]">#{ch.id}</span>
                              <span className="font-semibold text-[#18181b]">{ch.title}</span>
                            </div>
                            {ch.local_subdir && (
                              <div className="mt-0.5 font-mono text-[10px] text-[#78716c]">
                                subdir: {ch.local_subdir}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-3 font-mono text-[11px]">
                            {ch.local_source_ready ? (
                              <span className="inline-flex items-center gap-1 text-[#157a54]">
                                <CheckCircle2 className="h-3.5 w-3.5" /> {ch.local_repo}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[#8c857b]">
                                <XCircle className="h-3.5 w-3.5" /> {ch.local_repo || t('sourceUnmatched')}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-3 text-right font-mono font-semibold text-[#18181b]">
                            {ch.score ?? '-'}
                          </td>
                          <td className="px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                onClick={() =>
                                  onLaunchTask({
                                    modeType: 'contest',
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
                                className="rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-[10.5px] font-medium text-[#18181b] hover:border-[#18181b]"
                              >
                                {t('deployDryRun')}
                              </button>
                              <button
                                onClick={() =>
                                  onLaunchTask({
                                    modeType: 'contest',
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
                                className="inline-flex items-center gap-1 rounded bg-[#b83b24] px-2 py-1 font-mono text-[10.5px] font-semibold text-white hover:bg-[#992d19]"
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
              <div className="flex items-center justify-between border-b border-[#ece8df] pb-2.5">
                <span className="text-xs font-semibold text-[#18181b]">{t('challengeTracks')}</span>
                {selectedCh && <span className="font-mono text-xs text-[#78716c]">#{selectedCh.id}</span>}
              </div>

              {!selectedCh ? (
                <div className="py-12 text-center text-xs text-[#78716c]">
                  Click a challenge row to inspect live tracks, cooldowns, and attempt quotas.
                </div>
              ) : loadingState ? (
                <div className="py-12 text-center font-mono text-xs text-[#78716c]">Querying platform...</div>
              ) : !chState ? (
                <div className="py-12 text-center text-xs text-[#b83b24]">Failed to fetch challenge state.</div>
              ) : (
                <div className="space-y-3 font-mono text-xs">
                  <div className="font-sans text-sm font-bold text-[#18181b]">{selectedCh.title}</div>

                  {/* Guards */}
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] p-2">
                      <div className="text-[10px] text-[#8c857b]">LOCK / COOLDOWN</div>
                      <div
                        className={`font-semibold ${
                          chState.challengeLocked || chState.challengeLock?.isLocked || chState.cooldown?.cooldownUntil
                            ? 'text-[#b83b24]'
                            : 'text-[#157a54]'
                        }`}
                      >
                        {chState.challengeLocked || chState.challengeLock?.isLocked
                          ? 'LOCKED'
                          : chState.cooldown?.cooldownUntil
                          ? 'COOLDOWN'
                          : 'CLEAR'}
                      </div>
                    </div>
                    <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] p-2">
                      <div className="text-[10px] text-[#8c857b]">WRONG / QUOTA</div>
                      <div className="font-semibold text-[#18181b]">
                        {chState.cooldown?.wrongCount ?? 0}/{chState.cooldown?.threshold ?? 5}
                      </div>
                    </div>
                  </div>

                  {/* Tracks */}
                  <div className="space-y-2">
                    {(chState.tracks || []).map((tr) => (
                      <div
                        key={tr.trackId}
                        className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-2.5 space-y-1.5"
                      >
                        <div className="text-[10.5px] font-bold text-[#18181b]">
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
                                    ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                                    : banned
                                    ? 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                                    : 'border-[#dcd7cb] bg-white text-[#57534e]'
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
            <div className="p-10 text-center text-xs text-[#78716c]">{t('noApprovals')}</div>
          ) : (
            <div className="divide-y divide-[#ece8df]">
              {approvals.map((a) => {
                const isPending = a.status === 'PENDING' || a.status === 'FAILED';
                return (
                  <div key={a.approval_id} className="flex flex-wrap items-start justify-between gap-4 p-4">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-bold ${
                            a.status === 'SUBMITTED' || a.status === 'APPROVED'
                              ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                              : a.status === 'PENDING'
                              ? 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]'
                              : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                          }`}
                        >
                          {a.status}
                        </span>
                        <span className="font-bold text-[#18181b]">
                          Game #{a.game_id} · Challenge #{a.challenge_id} · Level {a.level}
                        </span>
                        <span className="text-[#9a5b13]">{a.cwe_id || 'CWE-?'}</span>
                        <span className="text-[#8c857b]">{fmtAgo(a.created_at)}</span>
                      </div>
                      <div className="text-sm font-semibold text-[#18181b]">{a.title}</div>
                      <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1.5 font-mono text-xs text-[#1e40af] break-all">
                        {a.answer}
                      </div>
                      {Object.keys(a.response || {}).length > 0 && (
                        <pre className="mt-1 overflow-x-auto rounded bg-[#f4f2ec] p-2 font-mono text-[10.5px] text-[#57534e]">
                          {JSON.stringify(a.response, null, 2).slice(0, 420)}
                        </pre>
                      )}
                    </div>

                    {isPending && (
                      <div className="flex shrink-0 flex-col gap-1.5 sm:flex-row">
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleApprove(a.approval_id, false)}
                          className="inline-flex items-center gap-1 rounded-md bg-[#157a54] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#116444] disabled:opacity-50"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" /> {t('approveLive')}
                        </button>
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleApprove(a.approval_id, true)}
                          className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#18181b] hover:border-[#18181b]"
                        >
                          {t('approveDry')}
                        </button>
                        <button
                          disabled={decidingId === a.approval_id}
                          onClick={() => handleReject(a.approval_id)}
                          className="rounded-md border border-[#ecc3b8] bg-[#fbece8] px-2.5 py-1.5 text-xs font-medium text-[#a6341f]"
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
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-bold text-[#18181b]">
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
                      ? 'bg-[#18181b] text-white'
                      : 'border border-[#dcd7cb] bg-white text-[#57534e] hover:border-[#18181b]'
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
