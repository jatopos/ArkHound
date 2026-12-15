import React, { useEffect, useState } from 'react';
import { Code2, Play, Swords, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask, ContestGame } from '../types';

export interface TaskDraftPreset {
  modeType?: 'audit' | 'contest';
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

export function NewTaskModal({ open, preset, repos, onClose, onLaunched }: Props) {
  const { lang, t } = useI18n();
  const [modeType, setModeType] = useState<'audit' | 'contest'>('audit');

  // Mode 1: Source Audit
  const [auditScope, setAuditScope] = useState<'full' | 'pr_delta'>('full');
  const [repo, setRepo] = useState(repos[0] || 'account_os_account');
  const [subdir, setSubdir] = useState('');
  const [auditMode, setAuditMode] = useState<'onsite' | '0day'>('onsite');
  const [baseRef, setBaseRef] = useState('OpenHarmony-7.0-Release');
  const [headRef, setHeadRef] = useState('HEAD');

  // Mode 2: Contest Arena
  const [contestScope, setContestScope] = useState<'single' | 'all'>('single');
  const [games, setGames] = useState<ContestGame[]>([]);
  const [gameId, setGameId] = useState(2);
  const [challengeId, setChallengeId] = useState(141);
  const [live, setLive] = useState(false);
  const [allowCooldown, setAllowCooldown] = useState(true);

  // Shared budget
  const [title, setTitle] = useState('');
  const [maxNodes, setMaxNodes] = useState(30);
  const [concurrency, setConcurrency] = useState(2);
  const [minPriority, setMinPriority] = useState(25);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setModeType(preset?.modeType || 'audit');
    setAuditScope(preset?.scope === 'pr_delta' ? 'pr_delta' : 'full');
    setContestScope(preset?.scope === 'all' ? 'all' : 'single');
    setTitle(preset?.title || '');
    setRepo(preset?.repo || repos[0] || 'account_os_account');
    setSubdir(preset?.subdir || '');
    setGameId(preset?.game_id ?? 2);
    setChallengeId(preset?.challenge_id ?? 141);
    setLive(Boolean(preset?.live));
    setAllowCooldown(preset?.allow_cooldown ?? true);

    // Fetch live contests silently for convenient game_id dropdown
    api
      .contestGames()
      .then((res) => {
        if (res.games?.length) setGames(res.games);
      })
      .catch(() => {});
  }, [open, preset, repos]);

  if (!open) return null;

  const isZh = lang === 'zh';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const payload: Record<string, unknown> = {
        title,
        max_nodes: maxNodes,
        concurrency,
        min_priority: minPriority,
        ws_id: preset?.ws_id || undefined,
      };

      if (modeType === 'audit') {
        payload.kind = 'audit';
        payload.repo = repo;
        payload.subdir = subdir || undefined;
        payload.archetype = preset?.archetype || undefined;
        payload.mode = auditMode;
        if (auditScope === 'pr_delta') {
          payload.base_ref = baseRef;
          payload.head_ref = headRef;
        }
      } else {
        payload.kind = contestScope === 'all' ? 'compete_all' : 'compete';
        payload.game_id = gameId;
        payload.live = live;
        payload.allow_cooldown = allowCooldown;
        if (contestScope === 'single') {
          payload.challenge_id = challengeId;
          payload.repo = repo;
          payload.subdir = subdir || undefined;
          payload.archetype = preset?.archetype || undefined;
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
          <h3 className="font-editorial text-lg font-bold text-[#18181b]">{t('modalNewTaskTitle')}</h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-[#d6d0c4] bg-white p-1 text-[#57534e] hover:border-[#18181b]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          {/* 2 Clean Combat Mode Cards */}
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setModeType('audit')}
              className={`rounded-lg border p-3.5 text-left transition ${
                modeType === 'audit'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold text-[#18181b]">
                <Code2 className={`h-4 w-4 ${modeType === 'audit' ? 'text-[#1e40af]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? '源码审计' : 'Source Audit'}</span>
              </div>
              <div className="mt-1 text-[11px] text-[#78716c]">
                {isZh ? '自动静态测绘 → 深审 → 冷启动证伪' : 'Auto TrustSLAM map → Deep Audit → Falsify'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setModeType('contest')}
              className={`rounded-lg border p-3.5 text-left transition ${
                modeType === 'contest'
                  ? 'border-[#18181b] bg-[#faf8f4] ring-1 ring-[#18181b]'
                  : 'border-[#e2ddd3] bg-white hover:border-[#bfb7a8]'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold text-[#18181b]">
                <Swords className={`h-4 w-4 ${modeType === 'contest' ? 'text-[#b83b24]' : 'text-[#8c857b]'}`} />
                <span>{isZh ? '赛题作战' : 'Contest Arena'}</span>
              </div>
              <div className="mt-1 text-[11px] text-[#78716c]">
                {isZh ? '直连 CTF 平台单题出击或全场托管' : 'Live CTF single-challenge or full auto-solve'}
              </div>
            </button>
          </div>

          {/* Mode A: Source Audit */}
          {modeType === 'audit' ? (
            <div className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="block sm:col-span-2">
                  <span className="font-medium text-[#57534e]">{t('modalRepoLabel')}</span>
                  <input
                    list="arkhound-repos-list"
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                    required
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                  />
                </label>
                <label className="block">
                  <span className="font-medium text-[#57534e]">{isZh ? '子目录（可选）' : 'Subdir (opt)'}</span>
                  <input
                    value={subdir}
                    onChange={(e) => setSubdir(e.target.value)}
                    placeholder="ecmascript/regexp"
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                  />
                </label>
              </div>

              {/* Scope & Intensity Segmented Pills */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <div className="mb-1 font-medium text-[#57534e]">{isZh ? '扫描范围' : 'Scope'}</div>
                  <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setAuditScope('full')}
                      className={`rounded py-1.5 font-medium transition ${
                        auditScope === 'full' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '完整代码仓' : 'Full Repo'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setAuditScope('pr_delta')}
                      className={`rounded py-1.5 font-medium transition ${
                        auditScope === 'pr_delta' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? 'PR 增量变更' : 'PR-Delta'}
                    </button>
                  </div>
                </div>

                <div>
                  <div className="mb-1 font-medium text-[#57534e]">{t('modalModeLabel')}</div>
                  <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setAuditMode('onsite')}
                      className={`rounded py-1.5 font-medium transition ${
                        auditMode === 'onsite' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '限时极速 (onsite)' : 'Fast (onsite)'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setAuditMode('0day')}
                      className={`rounded py-1.5 font-medium transition ${
                        auditMode === '0day' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '0day 深挖' : 'Deep (0day)'}
                    </button>
                  </div>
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
            /* Mode B: Contest Arena */
            <div className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="font-medium text-[#57534e]">{isZh ? '选择赛事 (game_id)' : 'Contest (game_id)'}</span>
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
                        contestScope === 'single' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '指定单题' : 'Single'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setContestScope('all')}
                      className={`rounded py-1.5 font-medium transition ${
                        contestScope === 'all' ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                      }`}
                    >
                      {isZh ? '全场托管' : 'All Unsolved'}
                    </button>
                  </div>
                </div>
              </div>

              {contestScope === 'single' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <label className="block">
                    <span className="font-mono text-[10.5px] text-[#78716c]">challenge_id</span>
                    <input
                      type="number"
                      value={challengeId}
                      onChange={(e) => setChallengeId(Number(e.target.value))}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="block sm:col-span-2">
                    <span className="font-mono text-[10.5px] text-[#78716c]">repo</span>
                    <input
                      list="arkhound-repos-list"
                      value={repo}
                      onChange={(e) => setRepo(e.target.value)}
                      required
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                </div>
              )}

              <div>
                <div className="mb-1 font-medium text-[#57534e]">{isZh ? '提交模式' : 'Submission Mode'}</div>
                <div className="grid grid-cols-2 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setLive(false)}
                    className={`rounded py-1.5 font-medium transition ${
                      !live ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? '安全预演 (Dry-Run)' : 'Safe Dry-Run'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setLive(true)}
                    className={`rounded py-1.5 font-semibold transition ${
                      live ? 'bg-[#b83b24] text-white shadow-2xs' : 'text-[#78716c]'
                    }`}
                  >
                    {isZh ? '实战自动提交 (Live)' : 'Live Auto-Submit'}
                  </button>
                </div>
              </div>

              {live && (
                <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-[#e6e2d8] bg-[#faf8f4] px-3 py-2.5 text-[11.5px] text-[#44403c]">
                  <input
                    type="checkbox"
                    checked={allowCooldown}
                    onChange={(e) => setAllowCooldown(e.target.checked)}
                    className="mt-0.5 accent-[#18181b]"
                  />
                  <div>
                    <div className="font-semibold text-[#18181b]">
                      {isZh
                        ? '取消防冷却提前拦截，进入冷却后自动等待并继续提交'
                        : 'Disable pre-cooldown stop; wait out cooldown and resume automatically'}
                    </div>
                    <div className="mt-0.5 text-[10.5px] text-[#78716c]">
                      {isZh
                        ? '不再在 wrongCount=N-1 时提前中止；如触发平台冷却将自动等待至冷却结束再续交（遇到封禁/锁定仍立即止损）。'
                        : 'Uses remaining quota and sleeps until cooldownUntil expires before resuming (still halts immediately on ban/lock).'}
                    </div>
                  </div>
                </label>
              )}
            </div>
          )}

          {/* Shared Repo Autocomplete Datalist */}
          <datalist id="arkhound-repos-list">
            {repos.map((r) => (
              <option key={r} value={r} />
            ))}
          </datalist>

          {/* Shared Budget & Optional Title */}
          <div className="grid grid-cols-3 gap-2.5 border-t border-[#ece8df] pt-3">
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{t('modalMaxNodes')}</span>
              <input
                type="number"
                value={maxNodes}
                onChange={(e) => setMaxNodes(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{t('modalConcurrency')}</span>
              <input
                type="number"
                min={1}
                max={8}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">{t('modalMinPriority')}</span>
              <input
                type="number"
                value={minPriority}
                onChange={(e) => setMinPriority(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
          </div>

          <label className="block">
            <span className="text-[11px] text-[#78716c]">{t('modalTitleLabel')}</span>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={isZh ? '留空自动生成任务名' : 'Leave blank to auto-name'}
              className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs"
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
            className="rounded-md border border-[#d6d0c4] bg-white px-3.5 py-1.5 text-xs font-medium text-[#57534e] hover:text-[#18181b]"
          >
            {t('modalCancel')}
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-4 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" /> {t('modalLaunch')}
          </button>
        </div>
      </form>
    </div>
  );
}
