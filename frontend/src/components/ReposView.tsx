import React, { useEffect, useState } from 'react';
import { CheckCircle2, GitCompare, Layers, Map, Play, XCircle } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { RepoAsset } from '../types';
import { ArchetypePill } from './Badge';
import type { TaskDraftPreset } from './NewTaskModal';

interface Props {
  ws: string;
  onLaunchTask: (preset: TaskDraftPreset) => void;
  onBrowseSurface: (repo: string) => void;
}

export function ReposView({ ws, onLaunchTask, onBrowseSurface }: Props) {
  const { t } = useI18n();
  const [repos, setRepos] = useState<RepoAsset[]>([]);
  const [sourceRoot, setSourceRoot] = useState('');
  const [sepolicyOk, setSepolicyOk] = useState(false);

  useEffect(() => {
    api
      .repos(ws || undefined)
      .then((res) => {
        setRepos(res.repos);
        setSourceRoot(res.ohos_source_root);
        setSepolicyOk(res.sepolicy_exists);
      })
      .catch(() => {});
  }, [ws]);

  return (
    <div className="space-y-4">
      <div className="studio-card flex flex-wrap items-center justify-between gap-2 px-4 py-3 font-mono text-xs">
        <div className="truncate text-[#57534e]">
          ohos_source_root: <strong className="text-[#18181b]">{sourceRoot || 'Not configured'}</strong>
        </div>
        <span className={sepolicyOk ? 'text-[#157a54] font-semibold' : 'text-[#b83b24]'}>
          SELinux Policy: {sepolicyOk ? 'READY ✓' : 'MISSING'}
        </span>
      </div>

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
                    {r.source_exists ? 'Source OK' : 'Missing'}
                  </span>
                  {r.git_head && (
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-1.5 py-0.5 text-[#57534e]">
                      git:{r.git_head}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[10.5px]">
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">NODES</div>
                    <div className="font-semibold text-[#18181b]">
                      {r.nodes_covered}/{r.nodes_total}
                    </div>
                  </div>
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">PRE-AUTH</div>
                    <div className="font-semibold text-[#1e40af]">{r.pre_auth_nodes}</div>
                  </div>
                  <div className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1.5">
                    <div className="text-[9.5px] text-[#8c857b]">SURVIVED</div>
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
                      kind: 'audit',
                      repo: r.name,
                      subdir: r.subdir || undefined,
                      archetype: r.archetype,
                      title: `Audit · ${r.name}`,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded bg-[#18181b] px-2.5 py-1.5 text-[11px] font-semibold text-[#faf8f4] hover:bg-[#2c2a27]"
                >
                  <Play className="h-3 w-3" /> {t('btnAuditRepo')}
                </button>
                <button
                  onClick={() =>
                    onLaunchTask({
                      kind: 'map',
                      repo: r.name,
                      archetype: r.archetype,
                      title: `TrustSLAM Map · ${r.name}`,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[11px] font-medium text-[#18181b] hover:border-[#18181b]"
                >
                  <Map className="h-3 w-3 text-[#1e40af]" /> {t('btnStaticMap')}
                </button>
                <button
                  onClick={() =>
                    onLaunchTask({
                      kind: 'pr_delta',
                      repo: r.name,
                      title: `PR-Delta · ${r.name}`,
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
