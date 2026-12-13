import React from 'react';
import {
  ArrowUpRight,
  Clock,
  Cpu,
  Flame,
  Layers,
  ShieldCheck,
  ShieldX,
  Sparkles,
} from 'lucide-react';
import type { FindingItem, GraphData, OverviewData } from '../types';
import { fmtDuration, fmtTokens, fmtUsd } from '../api';
import { ArchetypePill, SeverityBadge, VerdictBadge } from './Badge';
import { ConstellationCanvas } from './ConstellationCanvas';

interface Props {
  overview: OverviewData | null;
  graph: GraphData | null;
  topFindings: FindingItem[];
  onSelectNode: (nodeId: string) => void;
  onSelectFinding: (findingId: string) => void;
  onJumpTab: (tab: 'frontier' | 'findings' | 'replay' | 'telemetry') => void;
}

export function CommandDeck({
  overview,
  graph,
  topFindings,
  onSelectNode,
  onSelectFinding,
  onJumpTab,
}: Props) {
  if (!overview) {
    return (
      <div className="flex h-96 items-center justify-center font-mono text-xs text-slate-500">
        INITIALIZING TELEMETRY FEED...
      </div>
    );
  }

  const { kpis, telemetry, coverage, archetypes } = overview;

  return (
    <div className="space-y-4">
      {/* KPI Instrumentation Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <div className="instrument-panel p-3.5 border-l-2 border-l-teal-400">
          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase tracking-wider">
            <span>SLAM Coverage (∀)</span>
            <Layers className="h-3.5 w-3.5 text-teal-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-slate-100">{kpis.coverage_pct}%</span>
            <span className="font-mono text-[11px] text-teal-300">
              {kpis.covered_nodes}/{kpis.total_nodes}
            </span>
          </div>
          <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800/90">
            <div
              className="h-full rounded-full bg-gradient-to-r from-teal-400 to-sky-400"
              style={{ width: `${Math.min(100, Math.max(2, kpis.coverage_pct))}%` }}
            />
          </div>
          <div className="mt-1.5 font-mono text-[10px] text-slate-500">
            Pre-Auth Surface: <span className="text-sky-300">{kpis.pre_auth_nodes}</span>
          </div>
        </div>

        <div className="instrument-panel p-3.5 border-l-2 border-l-emerald-400">
          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase tracking-wider">
            <span>Survived Findings (∃)</span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-emerald-300">{kpis.survived}</span>
            <span className="font-mono text-[11px] text-slate-400">confirmed</span>
          </div>
          <div className="mt-2 font-mono text-[10px] text-slate-500">
            Evidence Ledger: <span className="text-slate-200">{kpis.evidence_count}</span> raw facts
          </div>
        </div>

        <div className="instrument-panel p-3.5 border-l-2 border-l-rose-400">
          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase tracking-wider">
            <span>Falsifier Kill Rate</span>
            <ShieldX className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-rose-300">{kpis.falsifier_kill_rate}%</span>
            <span className="font-mono text-[11px] text-slate-400">{kpis.killed_fp} killed</span>
          </div>
          <div className="mt-2 font-mono text-[10px] text-slate-500">
            Zero-context anti-hallucination gate
          </div>
        </div>

        <div className="instrument-panel p-3.5 border-l-2 border-l-amber-400">
          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase tracking-wider">
            <span>VOI Spend &amp; Cache</span>
            <Cpu className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-amber-300">{fmtUsd(telemetry.total_cost_usd)}</span>
          </div>
          <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-slate-500">
            <span>{telemetry.total_calls} calls</span>
            <span>
              KV <span className="text-teal-300">{(telemetry.cache_hit_rate * 100).toFixed(1)}%</span>
            </span>
          </div>
        </div>

        <div className="instrument-panel p-3.5 border-l-2 border-l-sky-400 col-span-2 lg:col-span-1">
          <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase tracking-wider">
            <span>Latency &amp; Span</span>
            <Clock className="h-3.5 w-3.5 text-sky-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-sky-300">
              {(telemetry.avg_latency_ms / 1000).toFixed(1)}s
            </span>
            <span className="font-mono text-[10.5px] text-slate-400">/call</span>
          </div>
          <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-slate-500">
            <span>Wall {fmtDuration(kpis.wall_time_s)}</span>
            <span>{fmtTokens(telemetry.input_tokens + telemetry.output_tokens)} tok</span>
          </div>
        </div>
      </div>

      {/* Main Split: Active SLAM Constellation (Left 8 cols) + Onsite Top Ranked Hits (Right 4 cols) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <ConstellationCanvas
            data={graph}
            onSelectNode={onSelectNode}
            onSelectFinding={onSelectFinding}
          />
        </div>

        <div className="instrument-panel flex flex-col xl:col-span-4 overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2.5 bg-[#080d1a]/80">
            <div className="flex items-center gap-2">
              <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
              <span className="font-mono text-xs font-semibold tracking-wider text-slate-100 uppercase">
                Onsite v0.9.1 Top Hits
              </span>
            </div>
            <button
              onClick={() => onJumpTab('findings')}
              className="inline-flex items-center gap-1 font-mono text-[10px] text-teal-300 hover:text-teal-200"
            >
              ALL <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>

          <div className="flex-1 divide-y divide-slate-800/70 overflow-y-auto max-h-[470px]">
            {topFindings.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-slate-500">
                No confirmed findings in this workspace yet.
              </div>
            ) : (
              topFindings.slice(0, 10).map((f) => {
                const rank = f.onsite_rank;
                const rankBadge =
                  rank === 1
                    ? 'bg-amber-400/20 text-amber-200 border-amber-400/50'
                    : rank === 2
                    ? 'bg-slate-300/15 text-slate-200 border-slate-400/40'
                    : rank === 3
                    ? 'bg-orange-400/15 text-orange-200 border-orange-400/40'
                    : 'bg-slate-800 text-slate-400 border-slate-700';

                return (
                  <button
                    key={f.finding_id}
                    onClick={() => onSelectFinding(f.finding_id)}
                    className="w-full px-4 py-3 text-left hover:bg-slate-800/40 transition group"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {rank && (
                          <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${rankBadge}`}>
                            #{rank}
                          </span>
                        )}
                        <SeverityBadge severity={f.severity_est} />
                        <span className="font-mono text-[10.5px] text-amber-300">{f.cwe_id || 'CWE-?'}</span>
                      </div>
                      <span className="font-mono text-[10.5px] font-semibold text-teal-300">
                        {Number(f.onsite_decayed_score ?? f.onsite_score ?? 0).toFixed(2)}
                      </span>
                    </div>
                    <div className="mt-1.5 line-clamp-1 text-xs font-medium text-slate-100 group-hover:text-teal-200 transition">
                      {f.title}
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10.5px] text-slate-400">
                      <span className="truncate">
                        {f.file_path.split('/').slice(-2).join('/')}:{f.trigger_line}
                      </span>
                      <VerdictBadge verdict={f.falsify_verdict} />
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Bottom Row: Repo Coverage Matrix + Surface Archetypes */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="instrument-panel lg:col-span-8 overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2.5">
            <span className="font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Repository Trust-Boundary Coverage Matrix
            </span>
            <button
              onClick={() => onJumpTab('frontier')}
              className="inline-flex items-center gap-1 font-mono text-[10px] text-teal-300 hover:text-teal-200"
            >
              EXPLORE FRONTIER <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-slate-800/80 bg-[#070b15] text-[10px] text-slate-500 uppercase">
                <tr>
                  <th className="px-4 py-2">Repository</th>
                  <th className="px-3 py-2 text-right">Nodes</th>
                  <th className="px-3 py-2">Coverage (∀)</th>
                  <th className="px-3 py-2 text-right">Pre-Auth</th>
                  <th className="px-3 py-2 text-right">Survived</th>
                  <th className="px-3 py-2 text-right">Killed FP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {coverage.map((row) => {
                  const pct = (100 * row.covered) / Math.max(1, row.total);
                  return (
                    <tr key={row.repo} className="hover:bg-slate-800/35">
                      <td className="px-4 py-2.5 text-slate-200 font-medium">{row.repo}</td>
                      <td className="px-3 py-2.5 text-right text-slate-400">
                        {row.covered}/{row.total}
                      </td>
                      <td className="px-3 py-2.5 w-44">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-teal-400 to-sky-400"
                              style={{ width: `${Math.min(100, pct)}%` }}
                            />
                          </div>
                          <span className="w-10 text-right text-[11px] text-teal-300">{pct.toFixed(1)}%</span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-right text-sky-300">{row.pre_auth_nodes}</td>
                      <td className="px-3 py-2.5 text-right font-semibold text-emerald-300">{row.confirmed}</td>
                      <td className="px-3 py-2.5 text-right text-rose-300/90">{row.falsified}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="instrument-panel lg:col-span-4 p-4">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
            <Flame className="h-3.5 w-3.5 text-amber-400" />
            <span>Surface Archetype Breakdown</span>
          </div>
          <div className="mt-3 space-y-2.5">
            {archetypes.map((a) => {
              const pct = (100 * a.covered) / Math.max(1, a.total);
              return (
                <div key={a.archetype} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <ArchetypePill archetype={a.archetype} />
                    <span className="font-mono text-[11px] text-slate-300">
                      {a.covered} / <span className="text-slate-500">{a.total}</span>
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800/90">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-indigo-400 via-sky-400 to-teal-300"
                      style={{ width: `${Math.min(100, Math.max(3, pct))}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
