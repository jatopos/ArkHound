import React, { useEffect, useState } from 'react';
import { Play, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask } from '../types';

export interface TaskDraftPreset {
  kind?: 'audit' | 'map' | 'pr_delta' | 'compete' | 'compete_all' | 'bisect';
  repo?: string;
  subdir?: string;
  archetype?: string;
  game_id?: number;
  challenge_id?: number;
  live?: boolean;
  file_path?: string;
  line?: number;
  predicate?: string;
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
  const { t } = useI18n();
  const [kind, setKind] = useState<'audit' | 'map' | 'pr_delta' | 'compete' | 'compete_all' | 'bisect'>('audit');
  const [title, setTitle] = useState('');
  const [repo, setRepo] = useState(repos[0] || 'account_os_account');
  const [subdir, setSubdir] = useState('');
  const [mode, setMode] = useState<'onsite' | '0day'>('onsite');
  const [maxNodes, setMaxNodes] = useState(30);
  const [concurrency, setConcurrency] = useState(2);
  const [minPriority, setMinPriority] = useState(25);
  const [baseRef, setBaseRef] = useState('OpenHarmony-7.0-Release');
  const [headRef, setHeadRef] = useState('HEAD');
  const [gameId, setGameId] = useState(2);
  const [challengeId, setChallengeId] = useState(141);
  const [live, setLive] = useState(false);
  const [filePath, setFilePath] = useState('');
  const [line, setLine] = useState(1);
  const [predicate, setPredicate] = useState('');
  const [wsId, setWsId] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setKind(preset?.kind || 'audit');
    setTitle(preset?.title || '');
    setRepo(preset?.repo || repos[0] || 'account_os_account');
    setSubdir(preset?.subdir || '');
    setGameId(preset?.game_id ?? 2);
    setChallengeId(preset?.challenge_id ?? 141);
    setLive(Boolean(preset?.live));
    setFilePath(preset?.file_path || '');
    setLine(preset?.line ?? 1);
    setPredicate(preset?.predicate || '');
    setWsId(preset?.ws_id || '');
  }, [open, preset, repos]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const payload: Record<string, unknown> = {
        kind,
        title,
        repo,
        subdir: subdir || undefined,
        mode,
        max_nodes: maxNodes,
        concurrency,
        min_priority: minPriority,
        ws_id: wsId || undefined,
      };
      if (kind === 'pr_delta') {
        payload.base_ref = baseRef;
        payload.head_ref = headRef;
      } else if (kind === 'compete' || kind === 'compete_all') {
        payload.game_id = gameId;
        if (kind === 'compete') payload.challenge_id = challengeId;
        payload.live = live;
      } else if (kind === 'bisect') {
        payload.file_path = filePath;
        payload.line = line;
        payload.predicate = predicate;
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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#18181b]/45 p-4 backdrop-blur-[1px]" onClick={onClose}>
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
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="font-medium text-[#57534e]">{t('modalKind')}</span>
              <select
                value={kind}
                onChange={(e) => setKind(e.target.value as typeof kind)}
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
              >
                <option value="audit">{t('kindAudit')}</option>
                <option value="map">{t('kindMap')}</option>
                <option value="pr_delta">{t('kindPrDelta')}</option>
                <option value="compete">{t('kindCompete')}</option>
                <option value="compete_all">{t('kindCompeteAll')}</option>
                <option value="bisect">{t('kindBisect')}</option>
              </select>
            </label>

            <label className="block">
              <span className="font-medium text-[#57534e]">{t('modalTitleLabel')}</span>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Finals Audio Framework Audit"
                className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 text-xs text-[#18181b]"
              />
            </label>
          </div>

          {kind !== 'compete_all' && (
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
                <datalist id="arkhound-repos-list">
                  {repos.map((r) => (
                    <option key={r} value={r} />
                  ))}
                </datalist>
              </label>
              <label className="block">
                <span className="font-medium text-[#57534e]">subdir (optional)</span>
                <input
                  value={subdir}
                  onChange={(e) => setSubdir(e.target.value)}
                  placeholder="ecmascript/regexp"
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs text-[#18181b]"
                />
              </label>
            </div>
          )}

          {(kind === 'audit' || kind === 'compete' || kind === 'compete_all') && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {kind === 'audit' && (
                <label className="block">
                  <span className="font-medium text-[#57534e]">{t('modalModeLabel')}</span>
                  <select
                    value={mode}
                    onChange={(e) => setMode(e.target.value as 'onsite' | '0day')}
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2 py-2 font-mono text-xs"
                  >
                    <option value="onsite">onsite</option>
                    <option value="0day">0day</option>
                  </select>
                </label>
              )}
              <label className="block">
                <span className="font-medium text-[#57534e]">{t('modalMaxNodes')}</span>
                <input
                  type="number"
                  value={maxNodes}
                  onChange={(e) => setMaxNodes(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="font-medium text-[#57534e]">{t('modalConcurrency')}</span>
                <input
                  type="number"
                  min={1}
                  max={8}
                  value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="font-medium text-[#57534e]">{t('modalMinPriority')}</span>
                <input
                  type="number"
                  value={minPriority}
                  onChange={(e) => setMinPriority(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2 py-2 font-mono text-xs"
                />
              </label>
            </div>
          )}

          {kind === 'pr_delta' && (
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="font-medium text-[#57534e]">base_ref</span>
                <input
                  value={baseRef}
                  onChange={(e) => setBaseRef(e.target.value)}
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="font-medium text-[#57534e]">head_ref</span>
                <input
                  value={headRef}
                  onChange={(e) => setHeadRef(e.target.value)}
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-2 font-mono text-xs"
                />
              </label>
            </div>
          )}

          {(kind === 'compete' || kind === 'compete_all') && (
            <div className="space-y-3 rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
              <div className="grid grid-cols-2 gap-3">
                <label className="block">
                  <span className="font-medium text-[#57534e]">game_id</span>
                  <input
                    type="number"
                    value={gameId}
                    onChange={(e) => setGameId(Number(e.target.value))}
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
                {kind === 'compete' && (
                  <label className="block">
                    <span className="font-medium text-[#57534e]">challenge_id</span>
                    <input
                      type="number"
                      value={challengeId}
                      onChange={(e) => setChallengeId(Number(e.target.value))}
                      className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                )}
              </div>
              <label className="flex items-center gap-2 cursor-pointer font-medium text-[#b83b24]">
                <input
                  type="checkbox"
                  checked={live}
                  onChange={(e) => setLive(e.target.checked)}
                  className="accent-[#b83b24]"
                />
                <span>{t('modalLiveFlag')}</span>
              </label>
            </div>
          )}

          {kind === 'bisect' && (
            <div className="space-y-2.5">
              <div className="grid grid-cols-3 gap-2.5">
                <label className="col-span-2 block">
                  <span className="font-medium text-[#57534e]">file_path</span>
                  <input
                    value={filePath}
                    onChange={(e) => setFilePath(e.target.value)}
                    required
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
                <label className="block">
                  <span className="font-medium text-[#57534e]">line</span>
                  <input
                    type="number"
                    value={line}
                    onChange={(e) => setLine(Number(e.target.value))}
                    required
                    className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
              </div>
              <label className="block">
                <span className="font-medium text-[#57534e]">root_predicate</span>
                <textarea
                  rows={2}
                  value={predicate}
                  onChange={(e) => setPredicate(e.target.value)}
                  required
                  className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </label>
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
