import React, { useEffect, useState } from 'react';
import { Search, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { NodesResponse } from '../types';
import { ArchetypePill, NodeStatusBadge } from './Badge';

interface Props {
  ws: string;
  repos: string[];
  onSelectNode: (nodeId: string) => void;
}

export function FrontierView({ ws, repos, onSelectNode }: Props) {
  const { t } = useI18n();
  const [data, setData] = useState<NodesResponse | null>(null);
  const [repo, setRepo] = useState('');
  const [archetype, setArchetype] = useState('');
  const [status, setStatus] = useState('');
  const [preAuth, setPreAuth] = useState(false);
  const [q, setQ] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .nodes(ws, {
        repo: repo || undefined,
        archetype: archetype || undefined,
        status: status || undefined,
        pre_auth: preAuth || undefined,
        q: q || undefined,
        limit: 160,
      })
      .then((res) => {
        if (alive) setData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [ws, repo, archetype, status, preAuth, q]);

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="studio-card flex flex-wrap items-center gap-2.5 p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-[#8c857b]" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('searchSurfacePlaceholder')}
            className="w-full rounded-md border border-[#d6d0c4] bg-[#faf8f4] py-1.5 pr-3 pl-8 font-mono text-xs text-[#18181b] placeholder:text-[#a8a29e] outline-none focus:border-[#18181b] focus:bg-white"
          />
        </div>
        <select
          value={repo}
          onChange={(e) => setRepo(e.target.value)}
          className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b] outline-none focus:border-[#18181b]"
        >
          <option value="">{t('allRepos')}</option>
          {repos.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
        <select
          value={archetype}
          onChange={(e) => setArchetype(e.target.value)}
          className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b] outline-none focus:border-[#18181b]"
        >
          <option value="">{t('allArchetypes')}</option>
          {['SA_IPC', 'ENGINE_SUBDIR', 'NATIVE_SINK', 'DSOFTBUS_NET', 'MEDIA_PARSER'].map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b] outline-none focus:border-[#18181b]"
        >
          <option value="">{t('allStatus')}</option>
          {['CONFIRMED', 'CANDIDATE', 'FALSIFIED', 'AUDITED_CLEAN', 'TRIAGED', 'UNVISITED'].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <button
          onClick={() => setPreAuth((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
            preAuth
              ? 'border-[#1e40af] bg-[#eef2fb] text-[#1e40af]'
              : 'border-[#d6d0c4] bg-white text-[#57534e] hover:text-[#18181b]'
          }`}
        >
          <ShieldAlert className="h-3.5 w-3.5" /> {t('preAuthOnly')}
        </button>
      </div>

      {/* Per-File Spread */}
      {data && data.file_diversity.length > 0 && (
        <div className="studio-card p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#18181b]">{t('fileSpreadTitle')}</span>
            <span className="font-mono text-[11px] text-[#78716c]">
              {t('fileSpreadSub')}: {data.total}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {data.file_diversity.slice(0, 12).map((f) => {
              const pct = (100 * f.covered) / Math.max(1, f.total);
              return (
                <div
                  key={f.file_path}
                  className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] px-3 py-2 font-mono text-[10.5px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[#18181b]" title={f.file_path}>
                      {f.file_path.split('/').slice(-2).join('/')}
                    </span>
                    <span className="shrink-0 font-semibold text-[#1e40af]">
                      {f.covered}/{f.total}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#e6e2d8]">
                    <div
                      className="h-full rounded-full bg-[#157a54]"
                      style={{ width: `${Math.min(100, pct)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Surface Nodes Table */}
      <div className="studio-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
          <span className="text-xs font-semibold text-[#18181b]">
            {t('nodesLedger')} ({data?.nodes.length ?? 0} / {data?.total ?? 0})
          </span>
          {loading && <span className="font-mono text-[10.5px] text-[#1e40af]">Loading...</span>}
        </div>
        <div className="max-h-[540px] overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 z-10 border-b border-[#e2ddd3] bg-[#f8f6f1] text-[10px] text-[#78716c] uppercase">
              <tr>
                <th className="px-3 py-2.5">{t('colPriority')}</th>
                <th className="px-3 py-2.5">{t('colStatus')}</th>
                <th className="px-3 py-2.5">{t('colArchetype')}</th>
                <th className="px-3 py-2.5">{t('colSymbol')}</th>
                <th className="px-3 py-2.5">{t('colLocation')}</th>
                <th className="px-3 py-2.5 text-center">{t('colSignals')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ece8df]">
              {(data?.nodes || []).map((n) => (
                <tr
                  key={n.node_id}
                  onClick={() => onSelectNode(n.node_id)}
                  className="cursor-pointer hover:bg-[#faf8f4] transition"
                >
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="w-10 font-bold text-[#18181b]">{n.priority_score.toFixed(1)}</span>
                      <div className="h-1.5 w-12 overflow-hidden rounded-full bg-[#e8e4da]">
                        <div
                          className="h-full bg-[#1e40af]"
                          style={{ width: `${Math.min(100, n.priority_score)}%` }}
                        />
                      </div>
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <NodeStatusBadge status={n.status} />
                  </td>
                  <td className="px-3 py-2.5">
                    <ArchetypePill archetype={n.archetype} />
                  </td>
                  <td className="max-w-[210px] truncate px-3 py-2.5 font-semibold text-[#18181b]" title={n.symbol}>
                    {n.symbol}
                  </td>
                  <td className="max-w-[300px] truncate px-3 py-2.5 text-[#57534e]" title={n.file_path}>
                    {n.file_path}:{n.start_line}-{n.end_line}
                  </td>
                  <td className="px-3 py-2.5 text-center">
                    <div className="inline-flex items-center gap-1">
                      {n.pre_auth_reads > 0 && (
                        <span className="rounded border border-[#c7d4f2] bg-[#eef2fb] px-1.5 py-0.5 text-[10px] font-medium text-[#1e40af]">
                          PA×{n.pre_auth_reads}
                        </span>
                      )}
                      {n.privilege_delta && (
                        <span className="rounded border border-[#ecd5a7] bg-[#fdf4e3] px-1.5 py-0.5 text-[10px] font-medium text-[#945611]">
                          ΔPRIV
                        </span>
                      )}
                      {n.selinux_callers.length > 0 && (
                        <span className="rounded border border-[#dcd7cb] bg-[#f4f2ec] px-1.5 py-0.5 text-[10px] text-[#57534e]">
                          SE×{n.selinux_callers.length}
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
