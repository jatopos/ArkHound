import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  DownloadCloud,
  FolderPlus,
  GitBranch,
  GitCompare,
  Layers,
  Loader2,
  Map,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { RepoAsset, SourceProfile } from '../types';
import { ArchetypePill } from './Badge';
import type { TaskDraftPreset } from './NewTaskModal';

interface Props {
  ws: string;
  onLaunchTask: (preset: TaskDraftPreset) => void;
  onDirectMap: (repo: string, archetype: string) => void;
  onBrowseSurface: (repo: string) => void;
}

type RepoFilter = 'ALL' | 'REGISTERED' | 'UNREGISTERED' | 'MISSING';

export function ReposView({ ws, onLaunchTask, onDirectMap, onBrowseSurface }: Props) {
  const { t, lang } = useI18n();
  const isZh = lang === 'zh';

  const [repos, setRepos] = useState<RepoAsset[]>([]);
  const [profiles, setProfiles] = useState<SourceProfile[]>([]);
  const [sourceRoot, setSourceRoot] = useState('');
  const [sepolicyRoot, setSepolicyRoot] = useState('');
  const [sepolicyOk, setSepolicyOk] = useState(false);
  const [releaseTag, setReleaseTag] = useState('');

  const [filter, setFilter] = useState<RepoFilter>('ALL');
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // Add new source root profile form
  const [showAddProfile, setShowAddProfile] = useState(false);
  const [newProfLabel, setNewProfLabel] = useState('');
  const [newProfPath, setNewProfPath] = useState('');
  const [newProfSepolicy, setNewProfSepolicy] = useState('');
  const [newProfTag, setNewProfTag] = useState('');

  // Add custom individual repo form
  const [showAddRepo, setShowAddRepo] = useState(false);
  const [newRepoName, setNewRepoName] = useState('');
  const [newRepoPath, setNewRepoPath] = useState('');
  const [newRepoArch, setNewRepoArch] = useState('SA_IPC');
  const [newRepoSubdir, setNewRepoSubdir] = useState('');
  const [newRepoBaseline, setNewRepoBaseline] = useState('');

  const applyPayload = (res: {
    ohos_source_root: string;
    sepolicy_root?: string;
    sepolicy_exists: boolean;
    release_tag?: string;
    profiles?: SourceProfile[];
    repos: RepoAsset[];
  }) => {
    setRepos(res.repos || []);
    setProfiles(res.profiles || []);
    setSourceRoot(res.ohos_source_root || '');
    if (res.sepolicy_root !== undefined) setSepolicyRoot(res.sepolicy_root);
    setSepolicyOk(Boolean(res.sepolicy_exists));
    if (res.release_tag !== undefined) setReleaseTag(res.release_tag);
  };

  const loadRepos = () => {
    api
      .repos(ws || undefined)
      .then((res) => applyPayload(res))
      .catch(() => {});
  };

  useEffect(() => {
    loadRepos();
  }, [ws]);

  const handleSwitchProfile = async (prof: SourceProfile) => {
    if (busyKey) return;
    setBusyKey(`prof-${prof.id}`);
    setStatusMsg(null);
    try {
      const res = await api.updateSourceRoot(
        {
          ohos_source_root: prof.ohos_source_root,
          sepolicy_root: prof.sepolicy_root || undefined,
          label: prof.label,
          release_tag: prof.release_tag || undefined,
        },
        ws || undefined
      );
      applyPayload(res);
      setStatusMsg({
        ok: true,
        text: isZh
          ? `已切换至「${prof.label}」，自动解析 ${res.discovered_count} 个代码仓`
          : `Switched to "${prof.label}" (${res.discovered_count} repos discovered)`,
      });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    const pathClean = newProfPath.trim();
    if (!pathClean || busyKey) return;
    setBusyKey('add-profile');
    setStatusMsg(null);
    try {
      const res = await api.updateSourceRoot(
        {
          ohos_source_root: pathClean,
          sepolicy_root: newProfSepolicy.trim() || undefined,
          label: newProfLabel.trim() || undefined,
          release_tag: newProfTag.trim() || undefined,
        },
        ws || undefined
      );
      applyPayload(res);
      setShowAddProfile(false);
      setNewProfLabel('');
      setNewProfPath('');
      setNewProfSepolicy('');
      setNewProfTag('');
      setStatusMsg({
        ok: true,
        text: isZh
          ? `已添加并切换至新源码目录，自动解析 ${res.discovered_count} 个代码仓`
          : `Added & switched source root (${res.discovered_count} repos)`,
      });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteProfile = async (prof: SourceProfile) => {
    if (prof.active || busyKey) return;
    setBusyKey(`del-prof-${prof.id}`);
    try {
      const res = await api.deleteSourceProfile(prof.id, ws || undefined);
      applyPayload(res);
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRescanActive = async () => {
    if (!sourceRoot || busyKey) return;
    setBusyKey('rescan');
    setStatusMsg(null);
    try {
      const res = await api.updateSourceRoot(
        {
          ohos_source_root: sourceRoot,
          sepolicy_root: sepolicyRoot || undefined,
          release_tag: releaseTag || undefined,
        },
        ws || undefined
      );
      applyPayload(res);
      setStatusMsg({
        ok: true,
        text: isZh
          ? `重新解析完成，共扫描 ${res.discovered_count} 个代码仓`
          : `Rescanned ${res.discovered_count} repos`,
      });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleHydrateGit = async (r: RepoAsset) => {
    if (busyKey) return;
    setBusyKey(`git-${r.name}`);
    setStatusMsg(null);
    try {
      const res = await api.hydrateRepoGit({ repo: r.name }, ws || undefined);
      applyPayload(res);
      if (res.ok) {
        setStatusMsg({
          ok: true,
          text: isZh
            ? `已为 ${r.name} 补齐 .git 历史（HEAD: ${res.hydrate.git_head || 'OK'}，耗时 ${res.hydrate.elapsed_s}s），现已支持 SemBisect L2 与 PR-Delta`
            : `Hydrated .git for ${r.name} (HEAD: ${res.hydrate.git_head}, ${res.hydrate.elapsed_s}s)`,
        });
      } else {
        setStatusMsg({
          ok: false,
          text: isZh ? `补齐 .git 失败（${r.name}）：${res.error || '未知错误'}` : `Failed: ${res.error}`,
        });
      }
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddRepo = async (e: React.FormEvent) => {
    e.preventDefault();
    const nm = newRepoName.trim();
    if (!nm || busyKey) return;
    setBusyKey('add-repo');
    setStatusMsg(null);
    try {
      const res = await api.manageRepo(
        {
          action: 'add',
          name: nm,
          rel_path: newRepoPath.trim() || nm,
          archetype: newRepoArch,
          subdir: newRepoSubdir.trim() || undefined,
          baseline_ref: newRepoBaseline.trim() || undefined,
        },
        ws || undefined
      );
      applyPayload(res);
      setShowAddRepo(false);
      setNewRepoName('');
      setNewRepoPath('');
      setNewRepoSubdir('');
      setNewRepoBaseline('');
      setStatusMsg({ ok: true, text: res.message || (isZh ? `已添加代码仓 ${nm}` : `Added ${nm}`) });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleRepo = async (r: RepoAsset) => {
    if (busyKey) return;
    setBusyKey(`repo-${r.name}`);
    setStatusMsg(null);
    try {
      const res = await api.manageRepo(
        {
          action: r.registered ? 'remove' : 'add',
          name: r.name,
          rel_path: r.rel_path,
          archetype: r.archetype === 'AUTO' ? 'SA_IPC' : r.archetype,
          subdir: r.subdir || undefined,
          baseline_ref: r.baseline_ref || undefined,
        },
        ws || undefined
      );
      applyPayload(res);
      setStatusMsg({ ok: true, text: res.message || '' });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const counts = useMemo(() => {
    const registered = repos.filter((r) => r.registered !== false).length;
    const unregistered = repos.filter((r) => r.registered === false).length;
    const missing = repos.filter((r) => !r.source_exists).length;
    return { all: repos.length, registered, unregistered, missing };
  }, [repos]);

  const filteredRepos = useMemo(() => {
    if (filter === 'REGISTERED') return repos.filter((r) => r.registered !== false);
    if (filter === 'UNREGISTERED') return repos.filter((r) => r.registered === false);
    if (filter === 'MISSING') return repos.filter((r) => !r.source_exists);
    return repos;
  }, [repos, filter]);

  return (
    <div className="space-y-4">
      {/* 1. Multi-Source Root Switcher (v6.0 / v7.0 / Custom Paths) */}
      <div className="studio-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-bold text-[#121b1a]">
              {isZh ? '源码根目录切换（点击即切换并自动解析）' : 'Source Root Profiles (Click to Switch & Scan)'}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#5f726e]">
              {isZh ? '当前生效：' : 'Active: '}
              <strong className="text-[#121b1a]">{sourceRoot || '未配置'}</strong>
              <span className={`ml-3 font-semibold ${sepolicyOk ? 'text-[#147a57]' : 'text-[#c23b2b]'}`}>
                SELinux：{sepolicyOk ? (isZh ? '已就绪 ✓' : 'READY ✓') : isZh ? '未找到' : 'MISSING'}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowAddProfile((v) => !v)}
              className="inline-flex items-center gap-1 rounded-md border border-[#1d4f8a] bg-[#e6eff9] px-2.5 py-1.5 text-xs font-semibold text-[#1d4f8a] hover:bg-[#dce9f7]"
            >
              <FolderPlus className="h-3.5 w-3.5" />
              {isZh ? '添加源码目录' : 'Add Source Root'}
            </button>
            <button
              type="button"
              disabled={Boolean(busyKey)}
              onClick={handleRescanActive}
              className="inline-flex items-center gap-1 rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#121b1a] hover:border-[#121b1a] disabled:opacity-50"
            >
              {busyKey === 'rescan' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              {isZh ? '重新扫描' : 'Rescan'}
            </button>
          </div>
        </div>

        {/* Profile Pills — 1-click switching between existing & newly added source roots */}
        <div className="flex flex-wrap gap-2">
          {profiles.map((p) => {
            const switching = busyKey === `prof-${p.id}`;
            return (
              <div
                key={p.id}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs transition ${
                  p.active
                    ? 'border-[#121b1a] bg-[#121b1a] text-[#f8fafa]'
                    : 'border-[#c4d2ce] bg-[#f8fafa] text-[#121b1a] hover:border-[#121b1a] hover:bg-white'
                }`}
              >
                <button
                  type="button"
                  disabled={Boolean(busyKey) || p.active}
                  onClick={() => handleSwitchProfile(p)}
                  className="inline-flex items-center gap-1.5 text-left disabled:cursor-default"
                  title={p.ohos_source_root}
                >
                  {switching ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : p.active ? (
                    <Check className="h-3.5 w-3.5 text-[#6ee7b7]" />
                  ) : null}
                  <span className="font-semibold">{p.label}</span>
                  <span
                    className={`font-mono text-[10.5px] ${
                      p.active ? 'text-[#c4d2ce]' : 'text-[#5f726e]'
                    }`}
                  >
                    ({p.repo_count} {isZh ? '仓' : 'repos'})
                  </span>
                  {!p.exists && (
                    <span className="rounded bg-[#fceae8] px-1 py-0.5 font-mono text-[9.5px] text-[#a42f22]">
                      {isZh ? '路径不存在' : 'Missing'}
                    </span>
                  )}
                </button>
                {!p.active && (
                  <button
                    type="button"
                    onClick={() => handleDeleteProfile(p)}
                    title={isZh ? '移除此预设' : 'Remove preset'}
                    className="text-[#7b8e8a] hover:text-[#c23b2b]"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        {/* Inline Add New Source Root Profile Form */}
        {showAddProfile && (
          <form
            onSubmit={handleAddProfile}
            className="rounded-lg border border-[#c4d2ce] bg-[#f8fafa] p-3.5 space-y-2.5 text-xs"
          >
            <div className="font-bold text-[#121b1a]">
              {isZh ? '添加新的本地源码根目录（自动扫描代码仓并切换）' : 'Add New Local Source Root'}
            </div>
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
              <label className="block md:col-span-3">
                <span className="text-[10.5px] text-[#5f726e]">{isZh ? '显示名称' : 'Label'}</span>
                <input
                  value={newProfLabel}
                  onChange={(e) => setNewProfLabel(e.target.value)}
                  placeholder="如 v7.0-Release / 决赛基线"
                  className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs"
                />
              </label>
              <label className="block md:col-span-5">
                <span className="text-[10.5px] text-[#5f726e]">{isZh ? '源码根目录绝对路径 *' : 'Source Root Path *'}</span>
                <input
                  required
                  value={newProfPath}
                  onChange={(e) => setNewProfPath(e.target.value)}
                  placeholder="/Users/.../openharmony/v7.0-Release"
                  className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </label>
              <label className="block md:col-span-4">
                <span className="text-[10.5px] text-[#5f726e]">{isZh ? 'SELinux 路径（留空自动识别）' : 'SELinux Path (Optional)'}</span>
                <input
                  value={newProfSepolicy}
                  onChange={(e) => setNewProfSepolicy(e.target.value)}
                  placeholder="留空自动识别"
                  className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </label>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label className="inline-flex items-center gap-2">
                <span className="text-[10.5px] text-[#5f726e]">{isZh ? '默认基线 Tag（可选）' : 'Release Tag'}</span>
                <input
                  value={newProfTag}
                  onChange={(e) => setNewProfTag(e.target.value)}
                  placeholder="OpenHarmony-v7.0-Release"
                  className="w-56 rounded border border-[#c4d2ce] bg-white px-2.5 py-1 font-mono text-xs"
                />
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddProfile(false)}
                  className="rounded-md border border-[#c4d2ce] bg-white px-3 py-1.5 text-xs text-[#495b58]"
                >
                  {isZh ? '取消' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={Boolean(busyKey)}
                  className="inline-flex items-center gap-1 rounded-md bg-[#121b1a] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#1b2e2c] disabled:opacity-50"
                >
                  {busyKey === 'add-profile' && <Loader2 className="h-3 w-3 animate-spin" />}
                  {isZh ? '保存并切换解析' : 'Save & Switch'}
                </button>
              </div>
            </div>
          </form>
        )}

        {statusMsg && (
          <div
            className={`rounded border px-3 py-1.5 font-mono text-[11px] ${
              statusMsg.ok
                ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                : 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
            }`}
          >
            {statusMsg.text}
          </div>
        )}
      </div>

      {/* 2. Repository Filter & Add Custom Repo Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-3">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#c4d2ce] bg-[#f2f5f4] p-0.5 text-xs">
          {(
            [
              ['ALL', isZh ? `全部 (${counts.all})` : `All (${counts.all})`],
              ['REGISTERED', isZh ? `已启用 (${counts.registered})` : `Enabled (${counts.registered})`],
              ['UNREGISTERED', isZh ? `未启用 (${counts.unregistered})` : `Disabled (${counts.unregistered})`],
              ['MISSING', isZh ? `本地缺失 (${counts.missing})` : `Missing (${counts.missing})`],
            ] as [RepoFilter, string][]
          ).map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              onClick={() => setFilter(k)}
              className={`rounded px-2.5 py-1 font-medium transition ${
                filter === k ? 'bg-white text-[#121b1a] shadow-2xs font-semibold' : 'text-[#5f726e] hover:text-[#121b1a]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setShowAddRepo((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#121b1a] px-3.5 py-1.5 text-xs font-semibold text-[#f8fafa] hover:bg-[#1b2e2c]"
        >
          <Plus className="h-3.5 w-3.5" />
          {isZh ? '添加代码仓' : 'Add Repository'}
        </button>
      </div>

      {/* Inline Add Custom Repository Form */}
      {showAddRepo && (
        <form onSubmit={handleAddRepo} className="studio-card p-4 space-y-3 text-xs">
          <div className="font-bold text-[#121b1a]">
            {isZh ? '手动添加代码仓到当前资产清单' : 'Add Repository to Active Inventory'}
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
            <label className="block md:col-span-3">
              <span className="text-[10.5px] text-[#5f726e]">{isZh ? '代码仓名称 *' : 'Repo Name *'}</span>
              <input
                required
                value={newRepoName}
                onChange={(e) => setNewRepoName(e.target.value)}
                placeholder="如 communication_dsoftbus"
                className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block md:col-span-3">
              <span className="text-[10.5px] text-[#5f726e]">{isZh ? '相对路径（留空同名称）' : 'Relative Path'}</span>
              <input
                value={newRepoPath}
                onChange={(e) => setNewRepoPath(e.target.value)}
                placeholder="如 foundation/communication/dsoftbus"
                className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block md:col-span-2">
              <span className="text-[10.5px] text-[#5f726e]">{isZh ? '架构原型' : 'Archetype'}</span>
              <select
                value={newRepoArch}
                onChange={(e) => setNewRepoArch(e.target.value)}
                className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2 py-1.5 font-mono text-xs"
              >
                {['SA_IPC', 'DSOFTBUS_NET', 'MEDIA_PARSER', 'ENGINE_SUBDIR'].map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </label>
            <label className="block md:col-span-2">
              <span className="text-[10.5px] text-[#5f726e]">{isZh ? '子目录（可选）' : 'Subdir'}</span>
              <input
                value={newRepoSubdir}
                onChange={(e) => setNewRepoSubdir(e.target.value)}
                placeholder="如 ecmascript/regexp"
                className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block md:col-span-2">
              <span className="text-[10.5px] text-[#5f726e]">{isZh ? '基线 Ref（可选）' : 'Baseline Ref'}</span>
              <input
                value={newRepoBaseline}
                onChange={(e) => setNewRepoBaseline(e.target.value)}
                placeholder="如 69f182c"
                className="mt-1 w-full rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAddRepo(false)}
              className="rounded-md border border-[#c4d2ce] bg-white px-3 py-1.5 text-xs text-[#495b58]"
            >
              {isZh ? '取消' : 'Cancel'}
            </button>
            <button
              type="submit"
              disabled={Boolean(busyKey)}
              className="inline-flex items-center gap-1 rounded-md bg-[#121b1a] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#1b2e2c] disabled:opacity-50"
            >
              {busyKey === 'add-repo' && <Loader2 className="h-3 w-3 animate-spin" />}
              {isZh ? '确认添加并启用' : 'Add & Enable'}
            </button>
          </div>
        </form>
      )}

      {/* 3. Repository Cards Grid */}
      {filteredRepos.length === 0 ? (
        <div className="studio-card p-10 text-center font-mono text-xs text-[#7b8e8a]">
          {isZh ? '当前筛选下暂无代码仓，可切换上方源码目录或点击「添加代码仓」。' : 'No repositories in this view.'}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredRepos.map((r) => {
            const pct = r.nodes_total > 0 ? (100 * r.nodes_covered) / r.nodes_total : 0;
            const isReg = r.registered !== false;
            const toggling = busyKey === `repo-${r.name}`;
            return (
              <div
                key={r.name}
                className={`studio-card flex flex-col justify-between p-4 space-y-3.5 transition ${
                  isReg ? '' : 'opacity-80 border-dashed bg-[#f8fafa]/70'
                }`}
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-sm font-bold text-[#121b1a]">{r.name}</div>
                      <div className="truncate font-mono text-[10.5px] text-[#5f726e]">{r.rel_path}</div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <ArchetypePill archetype={r.archetype} />
                      <button
                        type="button"
                        disabled={Boolean(busyKey)}
                        onClick={() => handleToggleRepo(r)}
                        title={
                          isReg
                            ? isZh
                              ? '从启用列表移出（不会删除本地文件）'
                              : 'Disable from active config'
                            : isZh
                            ? '加入启用列表'
                            : 'Enable in active config'
                        }
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold transition disabled:opacity-45 ${
                          isReg
                            ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b] hover:border-[#edb9b3] hover:bg-[#fceae8] hover:text-[#a42f22]'
                            : 'border-[#1d4f8a] bg-[#e6eff9] text-[#1d4f8a] hover:bg-[#dce9f7]'
                        }`}
                      >
                        {toggling ? (
                          <Loader2 className="h-2.5 w-2.5 animate-spin" />
                        ) : isReg ? (
                          <Trash2 className="h-2.5 w-2.5" />
                        ) : (
                          <Plus className="h-2.5 w-2.5" />
                        )}
                        {isReg ? (isZh ? '已启用' : 'On') : isZh ? '启用' : 'Enable'}
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                    <span
                      className={`inline-flex items-center gap-1 ${
                        r.source_exists ? 'text-[#147a57]' : 'text-[#c23b2b]'
                      }`}
                    >
                      {r.source_exists ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                      {r.source_exists ? (isZh ? '源码就绪' : 'Source OK') : isZh ? '本地缺失' : 'Missing'}
                    </span>
                    {r.git_head ? (
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 ${
                          r.git_source === 'hydrated_cache'
                            ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                            : 'border-[#d5dfdc] bg-[#f8fafa] text-[#495b58]'
                        }`}
                        title={
                          r.git_source === 'hydrated_cache'
                            ? isZh
                              ? '已通过 .arkhound_git_cache 自动/手动补齐完整 Git 历史'
                              : 'Hydrated in .arkhound_git_cache'
                            : undefined
                        }
                      >
                        <GitBranch className="h-2.5 w-2.5" />
                        {r.git_source === 'hydrated_cache'
                          ? isZh
                            ? `git缓存:${r.git_head}`
                            : `cache:${r.git_head}`
                          : `git:${r.git_head}`}
                      </span>
                    ) : r.source_exists ? (
                      <button
                        type="button"
                        disabled={Boolean(busyKey)}
                        onClick={() => void handleHydrateGit(r)}
                        title={
                          isZh
                            ? '该源码目录无 .git（如全量 tar.gz 包）；点击立即拉取该仓完整 .git 历史到缓存，或触发 L2/PR-Delta 时自动补齐'
                            : 'No .git history in source dir; click to hydrate into cache'
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#e8cfa3] bg-[#fbf1e1] px-1.5 py-0.5 text-[10px] font-semibold text-[#925510] hover:border-[#925510] disabled:opacity-50"
                      >
                        {busyKey === `git-${r.name}` ? (
                          <Loader2 className="h-2.5 w-2.5 animate-spin" />
                        ) : (
                          <DownloadCloud className="h-2.5 w-2.5" />
                        )}
                        {busyKey === `git-${r.name}`
                          ? isZh
                            ? '正在拉取 .git...'
                            : 'Hydrating...'
                          : isZh
                          ? '无 .git · 补齐历史'
                          : 'Hydrate .git'}
                      </button>
                    ) : null}
                    {r.baseline_ref && (
                      <span className="truncate max-w-[140px] rounded border border-[#d5dfdc] bg-white px-1.5 py-0.5 text-[#5f726e]">
                        {r.baseline_ref}
                      </span>
                    )}
                  </div>

                  <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[10.5px]">
                    <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-2 py-1.5">
                      <div className="text-[9.5px] text-[#7b8e8a]">{isZh ? '已审入口' : 'NODES'}</div>
                      <div className="font-semibold text-[#121b1a]">
                        {r.nodes_covered}/{r.nodes_total}
                      </div>
                    </div>
                    <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-2 py-1.5">
                      <div className="text-[9.5px] text-[#7b8e8a]">{isZh ? '鉴权前' : 'PRE-AUTH'}</div>
                      <div className="font-semibold text-[#1d4f8a]">{r.pre_auth_nodes}</div>
                    </div>
                    <div className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-2 py-1.5">
                      <div className="text-[9.5px] text-[#7b8e8a]">{isZh ? '存活漏洞' : 'SURVIVED'}</div>
                      <div className="font-semibold text-[#147a57]">{r.survived}</div>
                    </div>
                  </div>

                  {r.nodes_total > 0 && (
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#d5dfdc]">
                      <div className="h-full bg-[#1d4f8a]" style={{ width: `${Math.min(100, pct)}%` }} />
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5 border-t border-[#e9efed] pt-3">
                  <button
                    disabled={!r.source_exists}
                    onClick={() =>
                      onLaunchTask({
                        modeType: '0day',
                        scope: 'full',
                        repo: r.name,
                        subdir: r.subdir || undefined,
                        archetype: r.archetype === 'AUTO' ? 'SA_IPC' : r.archetype,
                        title: `0day · ${r.name}`,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded bg-[#121b1a] px-2.5 py-1.5 text-[11px] font-semibold text-[#f8fafa] hover:bg-[#1b2e2c] disabled:opacity-40"
                  >
                    <Play className="h-3 w-3" /> {t('btnAuditRepo')}
                  </button>
                  <button
                    disabled={!r.source_exists}
                    onClick={() => onDirectMap(r.name, r.archetype === 'AUTO' ? 'SA_IPC' : r.archetype)}
                    className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-[11px] font-medium text-[#121b1a] hover:border-[#121b1a] disabled:opacity-40"
                  >
                    <Map className="h-3 w-3 text-[#1d4f8a]" /> {t('btnStaticMap')}
                  </button>
                  <button
                    disabled={!r.source_exists}
                    onClick={() =>
                      onLaunchTask({
                        modeType: '0day',
                        scope: 'pr_delta',
                        repo: r.name,
                        archetype: r.archetype === 'AUTO' ? 'SA_IPC' : r.archetype,
                        title: `0day PR增量 · ${r.name}`,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-[11px] font-medium text-[#121b1a] hover:border-[#121b1a] disabled:opacity-40"
                  >
                    <GitCompare className="h-3 w-3 text-[#a36114]" /> {t('btnPrDelta')}
                  </button>
                  {r.nodes_total > 0 && (
                    <button
                      onClick={() => onBrowseSurface(r.name)}
                      className="ml-auto inline-flex items-center gap-1 text-[11px] font-medium text-[#1d4f8a] hover:underline"
                    >
                      <Layers className="h-3 w-3" /> {t('btnBrowseSurface')}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
