import React, { useEffect, useState } from 'react';
import { ArrowRight, GitCompare, Link2, TrendingDown, TrendingUp } from 'lucide-react';
import { api, fmtDuration, fmtTokens, fmtUsd } from '../api';
import type { CompareData, OverviewData, TelemetryPoint, WorkspaceSummary } from '../types';
import { SeverityBadge } from './Badge';

interface Props {
  ws: string;
  workspaces: WorkspaceSummary[];
  overview: OverviewData | null;
}

export function TelemetryCompare({ ws, workspaces, overview }: Props) {
  const [points, setPoints] = useState<TelemetryPoint[]>([]);
  const [wsA, setWsA] = useState<string>('');
  const [wsB, setWsB] = useState<string>(ws);
  const [compare, setCompare] = useState<CompareData | null>(null);

  useEffect(() => {
    setWsB(ws);
    if (!wsA && workspaces.length >= 2) {
      const alt = workspaces.find((w) => w.ws_id !== ws);
      if (alt) setWsA(alt.ws_id);
    }
  }, [ws, workspaces]);

  useEffect(() => {
    let alive = true;
    api
      .telemetryTimeline(ws)
      .then((res) => {
        if (alive) setPoints(res.points);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [ws]);

  useEffect(() => {
    if (!wsA || !wsB) return;
    let alive = true;
    api
      .compare(wsA, wsB)
      .then((res) => {
        if (alive) setCompare(res);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [wsA, wsB]);

  const maxCost = Math.max(0.0001, ...points.map((p) => p.cum_cost_usd));
  const maxLat = Math.max(1000, ...points.map((p) => p.latency_ms));

  const deltaSpecs: {
    key: string;
    label: string;
    lowerIsBetter: boolean;
    format: (v: number) => string;
  }[] = [
    { key: 'wall_time_s', label: 'Wall Time', lowerIsBetter: true, format: (v) => fmtDuration(v) },
    { key: 'cost_usd', label: 'Total Cost', lowerIsBetter: true, format: (v) => fmtUsd(v) },
    { key: 'calls', label: 'LLM Calls', lowerIsBetter: true, format: (v) => String(Math.round(v)) },
    { key: 'avg_latency_ms', label: 'Avg Latency', lowerIsBetter: true, format: (v) => `${(v / 1000).toFixed(2)}s` },
    { key: 'cache_hit_pct', label: 'KV Cache Hit', lowerIsBetter: false, format: (v) => `${v.toFixed(1)}%` },
    { key: 'survived', label: 'Survived (∃)', lowerIsBetter: false, format: (v) => String(Math.round(v)) },
    { key: 'killed_fp', label: 'Killed FP', lowerIsBetter: false, format: (v) => String(Math.round(v)) },
    { key: 'kill_rate_pct', label: 'FP Kill Rate', lowerIsBetter: false, format: (v) => `${v.toFixed(1)}%` },
  ];

  return (
    <div className="space-y-4">
      {/* Multi-Run A/B Ablation Diff Studio */}
      <div className="instrument-panel instrument-panel-reticle p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <GitCompare className="h-4 w-4 text-teal-400" />
            <span className="font-mono text-xs font-bold tracking-wider text-slate-100 uppercase">
              Controlled A/B Ablation Diff Studio
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span className="text-slate-500">BASE (A)</span>
            <select
              value={wsA}
              onChange={(e) => setWsA(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#060a14] px-2.5 py-1.5 text-slate-200 outline-none focus:border-teal-400"
            >
              {workspaces.map((w) => (
                <option key={w.ws_id} value={w.ws_id}>
                  {w.ws_id}
                </option>
              ))}
            </select>
            <ArrowRight className="h-3.5 w-3.5 text-teal-400" />
            <span className="text-slate-500">TARGET (B)</span>
            <select
              value={wsB}
              onChange={(e) => setWsB(e.target.value)}
              className="rounded-lg border border-teal-500/40 bg-[#060a14] px-2.5 py-1.5 text-teal-200 outline-none focus:border-teal-400"
            >
              {workspaces.map((w) => (
                <option key={w.ws_id} value={w.ws_id}>
                  {w.ws_id}
                </option>
              ))}
            </select>
          </div>
        </div>

        {compare && (
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {deltaSpecs.map((spec) => {
              const d = compare.deltas[spec.key];
              if (!d) return null;
              const improved = spec.lowerIsBetter ? d.diff < 0 : d.diff > 0;
              const neutral = d.diff === 0;
              return (
                <div
                  key={spec.key}
                  className="rounded-lg border border-slate-800/90 bg-[#060b16] p-3 font-mono space-y-1"
                >
                  <div className="flex items-center justify-between text-[10px] text-slate-500 uppercase">
                    <span>{spec.label}</span>
                    {!neutral && d.pct !== null && (
                      <span
                        className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 font-semibold ${
                          improved
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {d.pct > 0 ? <TrendingUp className="h-2.5 w-2.5" /> : <TrendingDown className="h-2.5 w-2.5" />}
                        {d.pct > 0 ? '+' : ''}
                        {d.pct}%
                      </span>
                    )}
                  </div>
                  <div className="text-base font-bold text-slate-100">{spec.format(d.b)}</div>
                  <div className="text-[10px] text-slate-500">vs {spec.format(d.a)}</div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Telemetry Curves (Cumulative Spend + Per-Call Latency) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="instrument-panel lg:col-span-7 p-4 space-y-3">
          <div className="flex items-center justify-between font-mono text-xs">
            <span className="font-semibold tracking-wider text-slate-200 uppercase">
              Cumulative Cost &amp; Call Latency Stream ({points.length} calls)
            </span>
            <div className="flex items-center gap-3 text-[10px]">
              <span className="text-teal-300">━ Cum Cost ($)</span>
              <span className="text-amber-300/80">▮ Call Latency (ms)</span>
            </div>
          </div>

          {points.length === 0 ? (
            <div className="flex h-48 items-center justify-center font-mono text-xs text-slate-500">
              No LLM telemetry recorded in this workspace.
            </div>
          ) : (
            <svg viewBox="0 0 700 210" className="h-52 w-full">
              <g stroke="#1e293b" strokeDasharray="3 4" strokeWidth="0.8">
                <line x1="40" y1="20" x2="690" y2="20" />
                <line x1="40" y1="100" x2="690" y2="100" />
                <line x1="40" y1="180" x2="690" y2="180" />
              </g>
              {/* Latency vertical bars */}
              {points.map((p, idx) => {
                const x = 42 + (idx / Math.max(1, points.length - 1)) * 644;
                const bh = (p.latency_ms / maxLat) * 145;
                return (
                  <rect
                    key={p.call_id}
                    x={x - 1.2}
                    y={180 - bh}
                    width={Math.max(1.8, Math.min(4.5, 580 / Math.max(1, points.length)))}
                    height={bh}
                    fill={p.model_tier === 3 ? '#f59e0b' : p.model_tier === 1 ? '#38bdf8' : '#6366f1'}
                    opacity="0.35"
                  />
                );
              })}
              {/* Cumulative cost curve */}
              <polyline
                fill="none"
                stroke="#2dd4bf"
                strokeWidth="2.2"
                points={points
                  .map((p, idx) => {
                    const x = 42 + (idx / Math.max(1, points.length - 1)) * 644;
                    const y = 180 - (p.cum_cost_usd / maxCost) * 155;
                    return `${x.toFixed(1)},${y.toFixed(1)}`;
                  })
                  .join(' ')}
              />
              <text x="6" y="24" className="font-mono" fontSize="9.5" fill="#5eead4">
                {fmtUsd(maxCost)}
              </text>
              <text x="6" y="182" className="font-mono" fontSize="9.5" fill="#64748b">
                $0
              </text>
              <text x="688" y="198" textAnchor="end" className="font-mono" fontSize="9.5" fill="#64748b">
                Call #{points.length} ({fmtDuration(points[points.length - 1]?.elapsed_s || 0)})
              </text>
            </svg>
          )}
        </div>

        {/* Pattern & Tier Breakdown */}
        <div className="instrument-panel lg:col-span-5 p-4 space-y-3">
          <div className="font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
            VOI-Router Breakdown by Pattern
          </div>
          <div className="space-y-2.5">
            {(overview?.telemetry.by_pattern || []).map((pat) => {
              const cachePct = (100 * pat.cached_tokens) / Math.max(1, pat.input_tokens);
              return (
                <div
                  key={pat.pattern}
                  className="rounded-lg border border-slate-800/80 bg-[#060b16] p-3 font-mono text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-teal-300 uppercase">{pat.pattern}</span>
                    <span className="text-amber-300 font-bold">{fmtUsd(pat.cost_usd)}</span>
                  </div>
                  <div className="flex items-center justify-between text-[10.5px] text-slate-400">
                    <span>
                      {pat.calls} calls · avg {(pat.avg_latency_ms / 1000).toFixed(1)}s
                    </span>
                    <span>
                      in {fmtTokens(pat.input_tokens)} · out {fmtTokens(pat.output_tokens)} · KV {cachePct.toFixed(0)}%
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Cross-Repo Trust Chains */}
      {overview && overview.chains.length > 0 && (
        <div className="instrument-panel p-4 space-y-3">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
            <Link2 className="h-3.5 w-3.5 text-emerald-400" />
            <span>Cross-Repo Capability Chains (TrustChainAnalyzer)</span>
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {overview.chains.map((c) => (
              <div
                key={c.chain_id}
                className="rounded-lg border border-slate-800/90 bg-[#060b16] p-3 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-slate-100">{c.chain_id}</span>
                  <SeverityBadge severity={c.combined_severity} />
                </div>
                <div className="font-mono text-[10.5px] text-teal-300">{c.repos.join(' → ')}</div>
                <div className="text-xs text-slate-300">{c.summary}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
