import React, { useEffect, useState } from 'react';
import { Filter, Search, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { NodesResponse } from '../types';
import { ArchetypePill, NodeStatusBadge } from './Badge';

interface Props {
  ws: string;
  repos: string[];
  onSelectNode: (nodeId: string) => void;
}

export function FrontierView({ ws, repos, onSelectNode }: Props) {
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
      <div className="instrument-panel flex flex-wrap items-center gap-2.5 p-3">
        <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold text-teal-300 uppercase">
          <Filter className="h-3.5 w-3.5" /> FRONTIER (∀)
        </div>
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter symbol, file_path, or module_group..."
            className="w-full rounded-lg border border-slate-700/80 bg-[#060a14] py-1.5 pr-3 pl-8 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-teal-400/60"
          />
        </div>
        <select
          value={repo}
          onChange={(e) => setRepo(e.target.value)}
          className="rounded-lg border border-slate-700/80 bg-[#060a14] px-2.5 py-1.5 font-mono text-xs text-slate-200 outline-none focus:border-teal-400/60"
        >
          <option value="">All Repos</option>
          {repos.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
        <select
          value={archetype}
          onChange={(e) => setArchetype(e.target.value)}
          className="rounded-lg border border-slate-700/80 bg-[#060a14] px-2.5 py-1.5 font-mono text-xs text-slate-200 outline-none focus:border-teal-400/60"
        >
          <option value="">All Archetypes</option>
          {['SA_IPC', 'ENGINE_SUBDIR', 'NATIVE_SINK', 'DSOFTBUS_NET', 'MEDIA_PARSER'].map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-slate-700/80 bg-[#060a14] px-2.5 py-1.5 font-mono text-xs text-slate-200 outline-none focus:border-teal-400/60"
        >
          <option value="">All Status</option>
          {['CONFIRMED', 'CANDIDATE', 'FALSIFIED', 'AUDITED_CLEAN', 'TRIAGED', 'UNVISITED'].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <button
          onClick={() => setPreAuth((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs transition ${
            preAuth
              ? 'border-sky-400/60 bg-sky-500/20 text-sky-200'
              : 'border-slate-700/80 bg-[#060a14] text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="h-3.5 w-3.5" /> Pre-Auth Only
        </button>
      </div>

      {/* Active SLAM Per-File Diversity Distribution */}
      {data && data.file_diversity.length > 0 && (
        <div className="instrument-panel p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="font-mono text-[11px] font-semibold tracking-wider text-slate-200 uppercase">
              Active SLAM Per-File Coverage Spread (Anti-Starvation Diversity)
            </span>
            <span className="font-mono text-[10.5px] text-slate-500">
              Showing top {data.file_diversity.length} files · Total matching nodes: {data.total}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {data.file_diversity.slice(0, 12).map((f) => {
              const pct = (100 * f.covered) / Math.max(1, f.total);
              return (
                <div
                  key={f.file_path}
                  className="rounded-lg border border-slate-800/80 bg-[#060b16] px-3 py-2 font-mono text-[10.5px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-slate-200" title={f.file_path}>
                      {f.file_path.split('/').slice(-2).join('/')}
                    </span>
                    <span className="shrink-0 text-teal-300">
                      {f.covered}/{f.total}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-teal-400 to-emerald-400"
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
      <div className="instrument-panel overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2.5">
          <span className="font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
            Surface Nodes Ledger ({data?.nodes.length ?? 0} / {data?.total ?? 0})
          </span>
          {loading && <span className="font-mono text-[10px] text-teal-400 animate-pulse">SYNCING...</span>}
        </div>
        <div className="overflow-x-auto max-h-[540px]">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#070b15] text-[10px] text-slate-500 uppercase">
              <tr>
                <th className="px-3 py-2.5">Priority</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Archetype</th>
                <th className="px-3 py-2.5">Symbol</th>
                <th className="px-3 py-2.5">Location</th>
                <th className="px-3 py-2.5 text-center">Signals</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(data?.nodes || []).map((n) => (
                <tr
                  key={n.node_id}
                  onClick={() => onSelectNode(n.node_id)}
                  className="cursor-pointer hover:bg-teal-500/8 transition"
                >
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="w-10 font-bold text-teal-300">{n.priority_score.toFixed(1)}</span>
                      <div className="h-1.5 w-12 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full bg-gradient-to-r from-sky-400 to-teal-300"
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
                  <td className="max-w-[210px] truncate px-3 py-2.5 text-slate-100 font-medium" title={n.symbol}>
                    {n.symbol}
                  </td>
                  <td className="max-w-[300px] truncate px-3 py-2.5 text-slate-400" title={n.file_path}>
                    {n.file_path}:{n.start_line}-{n.end_line}
                  </td>
                  <td className="px-3 py-2.5 text-center">
                    <div className="inline-flex items-center gap-1">
                      {n.pre_auth_reads > 0 && (
                        <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-[10px] text-sky-300">
                          PA×{n.pre_auth_reads}
                        </span>
                      )}
                      {n.privilege_delta && (
                        <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">ΔPRIV</span>
                      )}
                      {n.selinux_callers.length > 0 && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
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
