import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Flame, Loader2, MessageSquareText, Play, Swords, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask, ContestChallenge, RepoAsset } from '../types';

export interface TaskDraftPreset {
  modeType?: '0day' | 'nday' | 'prompt' | 'audit' | 'contest';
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

function normalizeMode(m?: TaskDraftPreset['modeType']): '0day' | 'nday' | 'prompt' {
  if (m === '0day' || m === 'audit') return '0day';
  if (m === 'nday' || m === 'contest') return 'nday';
  return 'prompt';
}

export function NewTaskModal({ open, preset, repos, onClose, onLaunched }: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';

  const [modeType, setModeType] = useState<'0day' | 'nday' | 'prompt'>('prompt');

  // Dynamic live repo & subdir lists
  const [repoList, setRepoList] = useState<RepoAsset[]>([]);
  const [repo, setRepo] = useState(repos[0] || '');
  const [subdirs, setSubdirs] = useState<string[]>([]);
  const [loadingSubdirs, setLoadingSubdirs] = useState(false);
  const [subdir, setSubdir] = useState('');

  // Mode 3: Single-box natural language prompt
  const [promptText, setPromptText] = useState('');

  // Mode 2: Nday minimal state
  const [challenges, setChallenges] = useState<ContestChallenge[]>([]);
  const [gameId, setGameId] = useState(2);
  const [challengeId, setChallengeId] = useState<number | null>(null);
  const [live, setLive] = useState(false);

  // Optional collapsed advanced overrides
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [maxNodes, setMaxNodes] = useState(30);
  const [concurrency, setConcurrency] = useState(8);
  const [title, setTitle] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setShowAdvanced(false);
    setModeType(normalizeMode(preset?.modeType));
    setTitle(preset?.title || '');
    setSubdir(preset?.subdir || '');
    setGameId(preset?.game_id ?? 2);
    setChallengeId(preset?.challenge_id ?? null);
    setLive(Boolean(preset?.live));
    setPromptText('');

    api
      .repos()
      .then((res) => {
        const activeRepos = (res.repos || []).filter((r) => r.registered !== false);
        const list = activeRepos.length > 0 ? activeRepos : res.repos || [];
        setRepoList(list);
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
      .contestChallenges(preset?.game_id ?? 2)
      .then((res) => {
        setChallenges(res.challenges || []);
      })
      .catch(() => setChallenges([]));
  }, [open, preset]);

  // Refresh subdirectories whenever selected repository changes
  useEffect(() => {
    if (!open || !repo || modeType === 'prompt') {
      setSubdirs([]);
      return;
    }
    setLoadingSubdirs(true);
    api
      .repoSubdirs(repo)
      .then((res) => setSubdirs(res.subdirs || []))
      .catch(() => setSubdirs([]))
      .finally(() => setLoadingSubdirs(false));
  }, [open, repo, modeType]);

  if (!open) return null;

  const repoOptions: Array<{ name: string; label: string; archetype?: string }> =
    repoList.length > 0
      ? repoList.map((r) => ({
          name: r.name,
          label: `${r.name}${r.source_exists ? '' : ' (缺失)'}`,
          archetype: r.archetype,
        }))
      : repos.map((r) => ({ name: r, label: r }));

  if (repo && !repoOptions.some((o) => o.name === repo)) {
    repoOptions.unshift({ name: repo, label: repo });
  }

  const subdirOptions = subdir && !subdirs.includes(subdir) ? [subdir, ...subdirs] : subdirs;
  const selectedRepoMeta = repoList.find((r) => r.name === repo);

  // Auto-match challenge ID for Nday mode from selected repo + subdir
  const matchedChallenge =
    challenges.find((c) => c.id === challengeId) ||
    challenges.find(
      (c) =>
        c.local_repo?.toLowerCase() === repo.toLowerCase() &&
        (!subdir || (c.local_subdir || '').toLowerCase() === subdir.toLowerCase())
    ) ||
    challenges.find((c) => c.local_repo?.toLowerCase() === repo.toLowerCase()) ||
    null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      if (modeType === 'prompt') {
        const cleaned = promptText.trim();
        if (!cleaned) {
          setError(isZh ? '请先输入你的任务需求' : 'Please enter your request');
          setSubmitting(false);
          return;
        }
        const task = await api.createTaskFromPrompt(cleaned);
        onLaunched(task);
        onClose();
        return;
      }

      const effectiveArch =
        subdir && repo.includes('ets_runtime')
          ? 'ENGINE_SUBDIR'
          : preset?.archetype || selectedRepoMeta?.archetype || undefined;

      const payload: Record<string, unknown> = {
        max_nodes: maxNodes,
        concurrency,
        min_priority: 20,
        ws_id: preset?.ws_id || undefined,
      };

      if (modeType === '0day') {
        payload.kind = 'audit';
        payload.mode = '0day';
        payload.repo = repo;
        payload.subdir = subdir || undefined;
        payload.archetype = effectiveArch;
        payload.title = title.trim() || `0day · ${repo}${subdir ? `/${subdir}` : ''}`;
        if (preset?.scope === 'pr_delta') {
          payload.base_ref = 'HEAD~5';
          payload.head_ref = 'HEAD';
        }
      } else {
        const cid = matchedChallenge?.id ?? challengeId;
        if (!cid) {
          throw new Error(
            isZh
              ? `未找到仓库 ${repo} 对应的 Nday 赛题编号，请在「赛题作战」页面选择具体赛题或改用 0day 挖掘。`
              : `No matching Nday challenge ID found for ${repo}.`
          );
        }
        payload.kind = 'compete';
        payload.game_id = gameId;
        payload.challenge_id = cid;
        payload.repo = repo;
        payload.subdir = subdir || undefined;
        payload.archetype = effectiveArch;
        payload.live = live;
        payload.allow_cooldown = live;
        payload.title =
          title.trim() ||
          `Nday · #${cid} ${matchedChallenge?.title || repo}${subdir && !matchedChallenge?.title?.includes('/') ? `/${subdir}` : ''}`;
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
            {isZh ? '新建作战任务' : 'New Combat Task'}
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
          {/* 3 Clean Mode Tabs: 立即开始 / 0day 挖掘 / Nday 作战 */}
          <div className="grid grid-cols-3 gap-2.5">
            <button
              type="button"
              onClick={() => setModeType('prompt')}
              className={`rounded-lg border p-3 text-left transition ${
                modeType === 'prompt'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-1.5 font-bold text-[#18181b]">
                <MessageSquareText
                  className={`h-4 w-4 ${modeType === 'prompt' ? 'text-[#157a54]' : 'text-[#8c857b]'}`}
                />
                <span>{isZh ? '立即开始' : 'Quick Start'}</span>
              </div>
              <div className="mt-1 text-[10.5px] text-[#78716c]">
                {isZh ? '一句话直接开跑' : 'Describe & run'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setModeType('0day')}
              className={`rounded-lg border p-3 text-left transition ${
                modeType === '0day'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-1.5 font-bold text-[#18181b]">
                <Flame className={`h-4 w-4 ${modeType === '0day' ? 'text-[#b83b24]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? '0day 挖掘' : '0day Mining'}</span>
              </div>
              <div className="mt-1 text-[10.5px] text-[#78716c]">
                {isZh ? '选仓库直接深挖' : 'Pick repo & hunt'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setModeType('nday')}
              className={`rounded-lg border p-3 text-left transition ${
                modeType === 'nday'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-1.5 font-bold text-[#18181b]">
                <Swords className={`h-4 w-4 ${modeType === 'nday' ? 'text-[#1e40af]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? 'Nday 作战' : 'Nday Contest'}</span>
              </div>
              <div className="mt-1 text-[10.5px] text-[#78716c]">
                {isZh ? '赛题定位与提交' : 'CTF track solver'}
              </div>
            </button>
          </div>

          {/* MODE 3: Single-Box Natural Language Prompt Mode (ZERO extra fields!) */}
          {modeType === 'prompt' ? (
            <div className="space-y-2">
              <textarea
                autoFocus
                rows={5}
                value={promptText}
                onChange={(e) => setPromptText(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                    e.preventDefault();
                    handleSubmit(e as unknown as React.FormEvent);
                  }
                }}
                placeholder={
                  isZh
                    ? '直接口述你的需求，系统自动匹配仓库/赛题并立即开始执行…\n\n例如：\n• 帮我挖一下 multimedia_audio_framework 的并发竞争和空指针漏洞\n• 做一下 #154 ecmascript/containers，人工提交\n• 深度审计 sensors_medical_sensor 整仓的内存安全问题'
                    : 'Describe your security auditing goal in plain language...'
                }
                className="w-full resize-none rounded-lg border border-[#d6d0c4] bg-[#faf8f4] p-3.5 text-xs leading-relaxed text-[#18181b] placeholder:text-[#a8a29e] focus:border-[#18181b] focus:bg-white focus:outline-none"
              />
            </div>
          ) : (
            /* MODE 1 (0day) & MODE 2 (Nday) — Ultra-clean Repo + Optional Subdir */
            <div className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="font-medium text-[#57534e]">
                    {isZh ? `选择代码仓（${repoOptions.length}）` : `Repository (${repoOptions.length})`}
                  </span>
                  <select
                    value={repo}
                    onChange={(e) => {
                      setRepo(e.target.value);
                      setSubdir('');
                      setChallengeId(null);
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
                    <span>{isZh ? '子仓库 / 子目录（可选）' : 'Subdir (Optional)'}</span>
                    {loadingSubdirs && <Loader2 className="h-3 w-3 animate-spin text-[#78716c]" />}
                  </span>
                  <select
                    value={subdir}
                    onChange={(e) => {
                      setSubdir(e.target.value);
                      setChallengeId(null);
                    }}
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                  >
                    <option value="">{isZh ? '不选（默认整仓）' : 'Default (Whole Repo)'}</option>
                    {subdirOptions.map((sd) => (
                      <option key={sd} value={sd}>
                        {sd}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              {/* Nday-only: concise matched challenge hint + Manual/Auto submit switch */}
              {modeType === 'nday' && (
                <div className="space-y-3">
                  {matchedChallenge && (
                    <div className="flex items-center justify-between rounded-md border border-[#e6e2d8] bg-[#faf8f4] px-3 py-1.5 font-mono text-[11px] text-[#57534e]">
                      <span>
                        {isZh ? '已自动关联赛题：' : 'Matched Challenge: '}
                        <strong className="text-[#18181b]">
                          #{matchedChallenge.id} {matchedChallenge.title}
                        </strong>
                      </span>
                      <span className="text-[#9a5b13]">{matchedChallenge.score} pts</span>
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
                  </div>
                </div>
              )}

              {/* Collapsed Advanced Overrides (hidden by default so form stays minimal) */}
              <div className="border-t border-[#ece8df] pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-[#78716c] hover:text-[#18181b]"
                >
                  {showAdvanced ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  {isZh ? `高级参数（默认 ${maxNodes} 节点 · ${concurrency} 并发）` : `Advanced (${maxNodes} nodes · ${concurrency} workers)`}
                </button>
                {showAdvanced && (
                  <div className="mt-2.5 grid grid-cols-3 gap-2.5 rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">{isZh ? '最大节点数' : 'Max Nodes'}</span>
                      <input
                        type="number"
                        value={maxNodes}
                        onChange={(e) => setMaxNodes(Number(e.target.value))}
                        className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">{isZh ? '并发数' : 'Concurrency'}</span>
                      <input
                        type="number"
                        min={1}
                        max={16}
                        value={concurrency}
                        onChange={(e) => setConcurrency(Number(e.target.value))}
                        className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">{isZh ? '自定义名称' : 'Title'}</span>
                      <input
                        value={title}
                        onChange={(e) => setTitle(e.target.value)}
                        placeholder={isZh ? '自动生成' : 'Auto'}
                        className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 text-xs"
                      />
                    </label>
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
            disabled={submitting || (modeType === 'prompt' ? !promptText.trim() : !repo)}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-4 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
          >
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {submitting
              ? modeType === 'prompt'
                ? isZh
                  ? '正在解析需求并启动...'
                  : 'Planning & Launching...'
                : isZh
                ? '正在启动...'
                : 'Launching...'
              : modeType === 'prompt'
              ? isZh
                ? '立即开始执行'
                : 'Execute Now'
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
