import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  FolderOpen,
  GitCompare,
  Layers,
  Loader2,
  Map,
  Play,
  RefreshCw,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { RepoAsset } from '../types';
import { ArchetypePill } from './Badge';
import type { TaskDraftPreset } from './NewTaskModal';

interface Props {
  ws: string;
  onLaunchTask: (preset: TaskDraftPreset) => void;
  onDirectMap: (repo: string, archetype: string) => void;
  onBrowseSurface: (repo: string) => void;
}

export function ReposView({ ws, onLaunchTask, onDirectMap, onBrowseSurface }: Props) {
  const { t, lang } = useI18n();
  const isZh = lang === 'zh';
  const [repos, setRepos] = useState<RepoAsset[]>([]);
  const [sourceRoot, setSourceRoot] = useState('');
  const [sourceRootDraft, setSourceRootDraft] = useState('');
  const [sepolicyDraft, setSepolicyDraft] = useState('');
  const [sepolicyOk, setSepolicyOk] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const loadRepos = () => {
    api
      .repos(ws || undefined)
      .then((res) => {
        setRepos(res.repos);
        setSourceRoot(res.ohos_source_root);
        setSourceRootDraft(res.ohos_source_root);
        setSepolicyDraft(res.sepolicy_root || '');
        setSepolicyOk(res.sepolicy_exists);
      })
      .catch(() => {});
  };

  useEffect(() => {
    loadRepos();
  }, [ws]);

  const handleApplySourceRoot = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const cleaned = sourceRootDraft.trim();
    if (!cleaned || scanning) return;
    setScanning(true);
    setStatusMsg(null);
    try {
      const res = await api.updateSourceRoot(
        {
          ohos_source_root: cleaned,
          sepolicy_root: sepolicyDraft.trim() || undefined,
        },
        ws || undefined
      );
      setRepos(res.repos);
      setSourceRoot(res.ohos_source_root);
      setSourceRootDraft(res.ohos_source_root);
      setSepolicyDraft(res.sepolicy_root || '');
      setSepolicyOk(res.sepolicy_exists);
      setStatusMsg({
        ok: true,
        text: isZh
          ? `路径已更新，自动解析出 ${res.discovered_count} 个代码仓${
              res.sepolicy_exists ? '（SELinux 策略已就绪）' : '（未检测到 SELinux 策略目录）'
            }`
          : `Updated path and auto-discovered ${res.discovered_count} repositories`,
      });
    } catch (err) {
      setStatusMsg({ ok: false, text: String(err) });
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Editable Source Root & Auto-Parse Bar */}
      <form onSubmit={handleApplySourceRoot} className="studio-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FolderOpen className="h-4 w-4 text-[#1e40af]" />
            <span className="text-xs font-bold text-[#18181b]">
              {isZh ? '源码根目录与自动解析' : 'Source Root & Auto-Discovery'}
            </span>
            <span className="rounded border border-[#dcd7cb] bg-[#faf8f4] px-1.5 py-0.5 font-mono text-[10px] text-[#57534e]">
              {isZh ? `共 ${repos.length} 个代码仓` : `${repos.length} repos`}
            </span>
          </div>
          <span
            className={`font-mono text-[11px] font-semibold ${
              sepolicyOk ? 'text-[#157a54]' : 'text-[#b83b24]'
            }`}
          >
            {isZh
              ? `SELinux 策略：${sepolicyOk ? '已就绪 ✓' : '未找到'}`
              : `SELinux Policy: ${sepolicyOk ? 'READY ✓' : 'MISSING'}`}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-12">
          <label className="block lg:col-span-6">
            <span className="text-[10.5px] font-medium text-[#78716c]">
              {isZh ? 'OpenHarmony 源码根目录（ohos_source_root）' : 'OpenHarmony Source Root'}
            </span>
            <input
              type="text"
              value={sourceRootDraft}
              onChange={(e) => setSourceRootDraft(e.target.value)}
              placeholder="/Users/.../openharmony/v6.0-Release"
              className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 font-mono text-xs text-[#18181b] focus:border-[#18181b] focus:outline-none"
            />
          </label>
          <label className="block lg:col-span-4">
            <span className="text-[10.5px] font-medium text-[#78716c]">
              {isZh ? 'SELinux 策略路径（留空则自动检测）' : 'SELinux Policy Path (auto if blank)'}
            </span>
            <input
              type="text"
              value={sepolicyDraft}
              onChange={(e) => setSepolicyDraft(e.target.value)}
              placeholder={isZh ? '留空自动识别 security_selinux_adapter' : 'Auto-detect security_selinux_adapter'}
              className="mt-1 w-full rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 font-mono text-xs text-[#18181b] focus:border-[#18181b] focus:outline-none"
            />
          </label>
          <div className="flex items-end lg:col-span-2">
            <button
              type="submit"
              disabled={scanning || !sourceRootDraft.trim()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
            >
              {scanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              {scanning
                ? isZh
                  ? '解析中...'
                  : 'Scanning...'
                : sourceRootDraft.trim() !== sourceRoot
                ? isZh
                  ? '应用并解析'
                  : 'Apply & Scan'
                : isZh
                ? '重新解析'
                : 'Re-Scan'}
            </button>
          </div>
        </div>

        {statusMsg && (
          <div
            className={`rounded border px-3 py-1.5 font-mono text-[11px] ${
              statusMsg.ok
                ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
            }`}
          >
            {statusMsg.text}
          </div>
        )}
      </form>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {repos.map((r) => {
          const pct = r.nodes_total > 0 ? (100 * r.nodes_covered) / r.nodes_total : 0;
          return (
            <div key={r.name} className="studio-card flex flex-col justify-between p-4 space-y-3.5">
              <div className="space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate font-mono text-sm font-bold text-[#18181b]">{r.name}</div>
                    <div className="truncate font-mono text-[10.5px] text-[#78716c]">{r.rel_path}</div>
                  </div>
                  <ArchetypePill archetype={r.archetype} />
                </div>

                <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                  <span
                    className={`inline-flex items-center gap-1 ${
                      r.source_exists ? 'text-[#157a54]' : 'text-[#b83b24]'
                    }`}
                  >
                    {r.source_exists ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                    {r.source_exists ? (isZh ? '源码就绪' : 'Source OK') : isZh ? '缺失' : 'Missing'}
                  </span>
                  {r.git_head && (
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-1.5 py-0.5 text-[#57534e]">
                      git:{r.git_head}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[10.5px]">
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">{isZh ? '已审入口' : 'NODES'}</div>
                    <div className="font-semibold text-[#18181b]">
                      {r.nodes_covered}/{r.nodes_total}
                    </div>
                  </div>
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">{isZh ? '鉴权前' : 'PRE-AUTH'}</div>
                    <div className="font-semibold text-[#1e40af]">{r.pre_auth_nodes}</div>
                  </div>
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">{isZh ? '存活漏洞' : 'SURVIVED'}</div>
                    <div className="font-semibold text-[#157a54]">{r.survived}</div>
                  </div>
                </div>

                {r.nodes_total > 0 && (
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e8e4da]">
                    <div className="h-full bg-[#1e40af]" style={{ width: `${Math.min(100, pct)}%` }} />
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5 border-t border-[#ece8df] pt-3">
                <button
                  onClick={() =>
                    onLaunchTask({
                      modeType: 'audit',
                      scope: 'full',
                      repo: r.name,
                      subdir: r.subdir || undefined,
                      archetype: r.archetype,
                      title: `审计 · ${r.name}`,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded bg-[#18181b] px-2.5 py-1.5 text-[11px] font-semibold text-[#faf8f4] hover:bg-[#2c2a27]"
                >
                  <Play className="h-3 w-3" /> {t('btnAuditRepo')}
                </button>
                <button
                  onClick={() => onDirectMap(r.name, r.archetype)}
                  className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[11px] font-medium text-[#18181b] hover:border-[#18181b]"
                >
                  <Map className="h-3 w-3 text-[#1e40af]" /> {t('btnStaticMap')}
                </button>
                <button
                  onClick={() =>
                    onLaunchTask({
                      modeType: 'audit',
                      scope: 'pr_delta',
                      repo: r.name,
                      archetype: r.archetype,
                      title: `PR增量 · ${r.name}`,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[11px] font-medium text-[#18181b] hover:border-[#18181b]"
                >
                  <GitCompare className="h-3 w-3 text-[#9a5b13]" /> {t('btnPrDelta')}
                </button>
                {r.nodes_total > 0 && (
                  <button
                    onClick={() => onBrowseSurface(r.name)}
                    className="ml-auto inline-flex items-center gap-1 text-[11px] font-medium text-[#1e40af] hover:underline"
                  >
                    <Layers className="h-3 w-3" /> {t('btnBrowseSurface')}
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
