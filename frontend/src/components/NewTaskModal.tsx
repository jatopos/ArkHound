import React, { useEffect, useState } from 'react';
import { Flame, Loader2, Play, Swords, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask, ContestChallenge, ContestGame, RepoAsset } from '../types';

export interface TaskDraftPreset {
  modeType?: '0day' | 'nday' | 'audit' | 'contest';
  scope?: 'full' | 'pr_delta' | 'single' | 'all';
  repo?: string;
  subdir?: string;
  archetype?: string;
  game_id?: number;
  challenge_id?: number;
  live?: boolean;
  allow_cooldown?: boolean;
  ws_id?: string;
  title?: string;
}

interface Props {
  open: boolean;
  preset?: TaskDraftPreset | null;
  repos: string[];
  onClose: () => void;
  onLaunched: (task: CombatTask) => void;
}

function normalizeMode(m?: TaskDraftPreset['modeType']): '0day' | 'nday' {
  if (m === 'nday' || m === 'contest') return 'nday';
  return '0day';
}

export function NewTaskModal({ open, preset, repos, onClose, onLaunched }: Props) {
  const { lang, t } = useI18n();
  const isZh = lang === 'zh';

  const [modeType, setModeType] = useState<'0day' | 'nday'>('0day');

  // Dynamic live repo inventory & subdirs
  const [repoList, setRepoList] = useState<RepoAsset[]>([]);
  const [repo, setRepo] = useState(repos[0] || '');
  const [subdirs, setSubdirs] = useState<string[]>([]);
  const [loadingSubdirs, setLoadingSubdirs] = useState(false);
  const [subdir, setSubdir] = useState('');

  // Mode 1: 0day Deep Mining
  const [auditScope, setAuditScope] = useState<'full' | 'pr_delta'>('full');
  const [baseRef, setBaseRef] = useState('OpenHarmony-v6.0-Release');
  const [headRef, setHeadRef] = useState('HEAD');

  // Mode 2: Nday Contest Arena
  const [contestScope, setContestScope] = useState<'single' | 'all'>('single');
  const [games, setGames] = useState<ContestGame[]>([]);
  const [challenges, setChallenges] = useState<ContestChallenge[]>([]);
  const [gameId, setGameId] = useState(2);
  const [challengeId, setChallengeId] = useState(141);
  const [live, setLive] = useState(false);

  // Shared budget
  const [title, setTitle] = useState('');
  const [maxNodes, setMaxNodes] = useState(30);
  const [concurrency, setConcurrency] = useState(8);
  const [minPriority, setMinPriority] = useState(20);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setModeType(normalizeMode(preset?.modeType));
    setAuditScope(preset?.scope === 'pr_delta' ? 'pr_delta' : 'full');
    setContestScope(preset?.scope === 'all' ? 'all' : 'single');
    setTitle(preset?.title || '');
    setSubdir(preset?.subdir || '');
    setGameId(preset?.game_id ?? 2);
    setChallengeId(preset?.challenge_id ?? 141);
    setLive(Boolean(preset?.live));

    // Fetch ALL configured repos fresh from /api/repos (never stale / never single-repo)
    api
      .repos()
      .then((res) => {
        const activeRepos = (res.repos || []).filter((r) => r.registered !== false);
        const list = activeRepos.length > 0 ? activeRepos : res.repos || [];
        setRepoList(list);
        if (res.release_tag) setBaseRef(res.release_tag);
        if (preset?.repo) {
          setRepo(preset.repo);
        } else if (list.length > 0) {
          setRepo((prev) => (prev && list.some((r) => r.name === prev) ? prev : list[0].name));
        } else if (repos[0]) {
          setRepo(repos[0]);
        }
      })
      .catch(() => {
        if (preset?.repo) setRepo(preset.repo);
        else if (repos[0]) setRepo(repos[0]);
      });

    api
      .contestGames()
      .then((res) => {
        if (res.games?.length) setGames(res.games);
      })
      .catch(() => {});
  }, [open, preset]);

  // Fetch challenges list when Nday mode & gameId changes
  useEffect(() => {
    if (!open || modeType !== 'nday' || !gameId) return;
    api
      .contestChallenges(gameId)
      .then((res) => {
        setChallenges(res.challenges || []);
      })
      .catch(() => setChallenges([]));
  }, [open, modeType, gameId]);

  // Fetch real subdirectories whenever target repo changes
  useEffect(() => {
    if (!open || !repo) {
      setSubdirs([]);
      return;
    }
    setLoadingSubdirs(true);
    api
      .repoSubdirs(repo)
      .then((res) => {
        setSubdirs(res.subdirs || []);
      })
      .catch(() => setSubdirs([]))
      .finally(() => setLoadingSubdirs(false));
  }, [open, repo]);

  if (!open) return null;

  const repoOptions: Array<{ name: string; label: string; archetype?: string }> =
    repoList.length > 0
      ? repoList.map((r) => ({
          name: r.name,
          label: `${r.name} (${r.archetype}${r.source_exists ? '' : ' · 缺失'})`,
          archetype: r.archetype,
        }))
      : repos.map((r) => ({ name: r, label: r }));

  // Ensure preset repo appears in options even if not yet registered
  if (repo && !repoOptions.some((o) => o.name === repo)) {
    repoOptions.unshift({ name: repo, label: repo });
  }

  // Ensure current subdir appears in dropdown even if custom
  const subdirOptions =
    subdir && !subdirs.includes(subdir) ? [subdir, ...subdirs] : subdirs;

  const selectedRepoMeta = repoList.find((r) => r.name === repo);

  const handleSelectChallenge = (cid: number) => {
    setChallengeId(cid);
    const ch = challenges.find((c) => c.id === cid);
    if (ch) {
      if (ch.local_repo) setRepo(ch.local_repo);
      setSubdir(ch.local_subdir || '');
      if (!title || title.startsWith('Nday ·')) {
        setTitle(`Nday · #${ch.id} ${ch.title}`);
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const effectiveArch =
        subdir && repo.includes('ets_runtime')
          ? 'ENGINE_SUBDIR'
          : preset?.archetype || selectedRepoMeta?.archetype || undefined;

      const autoTitle =
        title.trim() ||
        (modeType === '0day'
          ? `0day · ${repo}${subdir ? `/${subdir}` : ''}`
          : contestScope === 'all'
          ? `Nday 全场 · Game #${gameId}`
          : `Nday · #${challengeId} ${repo}`);

      const payload: Record<string, unknown> = {
        title: autoTitle,
        max_nodes: maxNodes,
        concurrency,
        min_priority: minPriority,
        ws_id: preset?.ws_id || undefined,
      };

      if (modeType === '0day') {
        payload.kind = 'audit';
        payload.repo = repo;
        payload.subdir = subdir || undefined;
        payload.archetype = effectiveArch;
        payload.mode = '0day';
        if (auditScope === 'pr_delta') {
          payload.base_ref = baseRef;
          payload.head_ref = headRef;
        }
      } else {
        payload.kind = contestScope === 'all' ? 'compete_all' : 'compete';
        payload.game_id = gameId;
        payload.live = live;
        payload.allow_cooldown = live;
        if (contestScope === 'single') {
          payload.challenge_id = challengeId;
          payload.repo = repo;
          payload.subdir = subdir || undefined;
          payload.archetype = effectiveArch;
        }
      }

      const task = await api.createTask(payload);
      onLaunched(task);
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#18181b]/45 p-4 backdrop-blur-[1px]"
      onClick={onClose}
    >
      <form
        onSubmit={handleSubmit}
        onClick={(e) => e.stopPropagation()}
        className="studio-card w-full max-w-xl overflow-hidden bg-white shadow-2xl"
      >
        <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-5 py-3.5">
          <h3 className="font-editorial text-lg font-bold text-[#18181b]">
            {isZh ? '新建作战任务' : t('modalNewTaskTitle')}
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-[#d6d0c4] bg-white p-1 text-[#57534e] hover:border-[#18181b]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          {/* 2 Clean Combat Mode Cards: 0day vs Nday */}
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setModeType('0day')}
              className={`rounded-lg border p-3.5 text-left transition ${
                modeType === '0day'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-2 font-bold text-[#18181b]">
                <Flame className={`h-4 w-4 ${modeType === '0day' ? 'text-[#b83b24]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? '0day 漏洞挖掘' : '0day Mining'}</span>
              </div>
              <div className="mt-1 text-[11px] text-[#78716c]">
                {isZh ? '全仓或 PR 增量深度挖掘 → 冷启动证伪' : 'Deep full-repo or PR-delta audit & falsification'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setModeType('nday')}
              className={`rounded-lg border p-3.5 text-left transition ${
                modeType === 'nday'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-2 font-bold text-[#18181b]">
                <Swords className={`h-4 w-4 ${modeType === 'nday' ? 'text-[#1e40af]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? 'Nday 赛题作战' : 'Nday Contest'}</span>
              </div>
              <div className="mt-1 text-[11px] text-[#78716c]">
                {isZh ? '对接赛事平台定向解单题或全场自动出击' : 'Live CTF single-challenge or full auto-solve'}
              </div>
            </button>
          </div>

          {/* Mode A: 0day Mining (no redundant audit mode selector!) */}
          {modeType === '0day' ? (
            <div className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="font-medium text-[#57534e]">
                    {isZh ? `目标代码仓（共 ${repoOptions.length} 个）` : `Target Repo (${repoOptions.length})`}
                  </span>
                  <select
                    value={repo}
                    onChange={(e) => {
                      setRepo(e.target.value);
                      setSubdir('');
                    }}
                    required
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                  >
                    {repoOptions.map((o) => (
                      <option key={o.name} value={o.name}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="flex items-center justify-between font-medium text-[#57534e]">
                    <span>{isZh ? '子目录（可选）' : 'Subdir (Optional)'}</span>
                    {loadingSubdirs && <Loader2 className="h-3 w-3 animate-spin text-[#78716c]" />}
                  </span>
                  <select
                    value={subdir}
                    onChange={(e) => setSubdir(e.target.value)}
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                  >
                    <option value="">{isZh ? '全部目录（整仓挖掘）' : 'All directories (Full repo)'}</option>
                    {subdirOptions.map((sd) => (
                      <option key={sd} value={sd}>
                        {sd}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              {/* Scan Scope: Full vs PR-Delta */}
              <div>
                <div className="mb-1 font-medium text-[#57534e]">{isZh ? '挖掘范围' : 'Scan Scope'}</div>
                <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setAuditScope('full')}
                    className={`rounded py-1.5 font-medium transition ${
                      auditScope === 'full' ? 'bg-white text-[#18181b] shadow-2xs font-semibold' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? '完整代码仓 / 指定子目录' : 'Full Repo / Subdir'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setAuditScope('pr_delta')}
                    className={`rounded py-1.5 font-medium transition ${
                      auditScope === 'pr_delta' ? 'bg-white text-[#18181b] shadow-2xs font-semibold' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? 'PR 增量变更' : 'PR-Delta'}
                  </button>
                </div>
              </div>

              {auditScope === 'pr_delta' && (
                <div className="grid grid-cols-2 gap-3 rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                  <label className="block">
                    <span className="font-mono text-[10.5px] text-[#78716c]">base_ref</span>
                    <input
                      value={baseRef}
                      onChange={(e) => setBaseRef(e.target.value)}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="block">
                    <span className="font-mono text-[10.5px] text-[#78716c]">head_ref</span>
                    <input
                      value={headRef}
                      onChange={(e) => setHeadRef(e.target.value)}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                </div>
              )}
            </div>
          ) : (
            /* Mode B: Nday Contest Arena */
            <div className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="font-medium text-[#57534e]">{isZh ? '选择赛事' : 'Contest'}</span>
                  {games.length > 0 ? (
                    <select
                      value={gameId}
                      onChange={(e) => setGameId(Number(e.target.value))}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 text-xs text-[#18181b]"
                    >
                      {games.map((g) => (
                        <option key={g.id} value={g.id}>
                          #{g.id} · {g.title}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      type="number"
                      value={gameId}
                      onChange={(e) => setGameId(Number(e.target.value))}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs"
                    />
                  )}
                </label>

                <div>
                  <div className="mb-1 font-medium text-[#57534e]">{isZh ? '作战范围' : 'Target'}</div>
                  <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setContestScope('single')}
                      className={`rounded py-1.5 font-medium transition ${
                        contestScope === 'single' ? 'bg-white text-[#18181b] shadow-2xs font-semibold' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '指定单题' : 'Single'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setContestScope('all')}
                      className={`rounded py-1.5 font-medium transition ${
                        contestScope === 'all' ? 'bg-white text-[#18181b] shadow-2xs font-semibold' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '全场托管' : 'All Unsolved'}
                    </button>
                  </div>
                </div>
              </div>

              {contestScope === 'single' && (
                <div className="space-y-2.5">
                  <label className="block">
                    <span className="font-medium text-[#57534e]">
                      {isZh ? '目标赛题（自动联动代码仓与子目录）' : 'Target Challenge'}
                    </span>
                    {challenges.length > 0 ? (
                      <select
                        value={challengeId}
                        onChange={(e) => handleSelectChallenge(Number(e.target.value))}
                        className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                      >
                        {challenges.map((ch) => (
                          <option key={ch.id} value={ch.id}>
                            #{ch.id} · {ch.title} ({ch.score} pts{ch.local_repo ? '' : ' · 未就绪'})
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        type="number"
                        value={challengeId}
                        onChange={(e) => setChallengeId(Number(e.target.value))}
                        className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    )}
                  </label>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <label className="block">
                      <span className="font-medium text-[#57534e]">{isZh ? '目标代码仓' : 'Target Repo'}</span>
                      <select
                        value={repo}
                        onChange={(e) => {
                          setRepo(e.target.value);
                          setSubdir('');
                        }}
                        required
                        className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b]"
                      >
                        {repoOptions.map((o) => (
                          <option key={o.name} value={o.name}>
                            {o.label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="block">
                      <span className="flex items-center justify-between font-medium text-[#57534e]">
                        <span>{isZh ? '子目录（可选）' : 'Subdir (Optional)'}</span>
                        {loadingSubdirs && <Loader2 className="h-3 w-3 animate-spin text-[#78716c]" />}
                      </span>
                      <select
                        value={subdir}
                        onChange={(e) => setSubdir(e.target.value)}
                        className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b]"
                      >
                        <option value="">{isZh ? '全部目录（整仓）' : 'All directories'}</option>
                        {subdirOptions.map((sd) => (
                          <option key={sd} value={sd}>
                            {sd}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                </div>
              )}

              <div>
                <div className="mb-1 font-medium text-[#57534e]">{isZh ? '提交方式' : 'Submission Mode'}</div>
                <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setLive(false)}
                    className={`rounded py-1.5 font-medium transition ${
                      !live ? 'bg-white text-[#18181b] shadow-2xs font-semibold' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? '人工提交' : 'Manual Submit'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setLive(true)}
                    className={`rounded py-1.5 font-semibold transition ${
                      live ? 'bg-[#b83b24] text-white shadow-2xs' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? '自动提交' : 'Auto Submit'}
                  </button>
                </div>
                <div className="mt-1.5 text-[11px] text-[#78716c]">
                  {live
                    ? isZh
                      ? '自动按优先级提交；触发平台冷却后自动等待恢复并继续（遇封禁/锁定立即止损）。'
                      : 'Submits ranked findings automatically; waits out cooldown and resumes (halts on ban/lock).'
                    : isZh
                    ? '任务完成后在「战报与提交」展示可提交候选列表，由你人工点击一键提交并探索 L2/L3。'
                    : 'Displays ranked Submittable Candidates upon completion for manual submission & L2/L3 exploration.'}
                </div>
              </div>
            </div>
          )}

          {/* Shared Budget & Optional Title */}
          <div className="grid grid-cols-3 gap-2.5 border-t border-[#ece8df] pt-3">
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{isZh ? '最大审计节点数' : t('modalMaxNodes')}</span>
              <input
                type="number"
                value={maxNodes}
                onChange={(e) => setMaxNodes(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{isZh ? '并发 Worker 数' : t('modalConcurrency')}</span>
              <input
                type="number"
                min={1}
                max={16}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{isZh ? '最低优先级阈值' : 'Min Priority'}</span>
              <input
                type="number"
                value={minPriority}
                onChange={(e) => setMinPriority(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
          </div>

          <label className="block">
            <span className="text-[11px] text-[#78716c]">{isZh ? '任务名称（留空自动生成）' : 'Task Title (optional)'}</span>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={
                modeType === '0day'
                  ? `0day · ${repo}${subdir ? `/${subdir}` : ''}`
                  : contestScope === 'all'
                  ? `Nday 全场 · Game #${gameId}`
                  : `Nday · #${challengeId} ${repo}`
              }
              className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs text-[#18181b]"
            />
          </label>

          {error && (
            <div className="rounded-md border border-[#ecc3b8] bg-[#fbece8] px-3 py-2 font-mono text-[11px] text-[#a6341f]">
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[#e2ddd3] bg-[#faf8f4] px-5 py-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-[#d6d0c4] bg-white px-3.5 py-1.5 text-xs font-medium text-[#57534e] hover:border-[#18181b]"
          >
            {isZh ? '取消' : 'Cancel'}
          </button>
          <button
            type="submit"
            disabled={submitting || (modeType === '0day' && !repo)}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-4 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
          >
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {submitting
              ? isZh
                ? '正在启动...'
                : 'Launching...'
              : modeType === '0day'
              ? isZh
                ? '启动 0day 挖掘'
                : 'Launch 0day'
              : isZh
              ? '启动 Nday 作战'
              : 'Launch Nday'}
          </button>
        </div>
      </form>
    </div>
  );
}
