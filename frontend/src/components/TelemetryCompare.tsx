import React, { useEffect, useState } from 'react';
import { ArrowRight, Link2, TrendingDown, TrendingUp } from 'lucide-react';
import { api, fmtDuration, fmtTokens, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { CompareData, OverviewData, TelemetryPoint, WorkspaceSummary } from '../types';
import { SeverityBadge } from './Badge';

interface Props {
  ws: string;
  workspaces: WorkspaceSummary[];
  overview: OverviewData | null;
}

export function TelemetryCompare({ ws, workspaces, overview }: Props) {
  const { t } = useI18n();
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
    { key: 'wall_time_s', label: t('mWallTime'), lowerIsBetter: true, format: (v) => fmtDuration(v) },
    { key: 'cost_usd', label: t('mTotalCost'), lowerIsBetter: true, format: (v) => fmtUsd(v) },
    { key: 'calls', label: t('mLlmCalls'), lowerIsBetter: true, format: (v) => String(Math.round(v)) },
    { key: 'avg_latency_ms', label: t('mAvgLatency'), lowerIsBetter: true, format: (v) => `${(v / 1000).toFixed(2)}s` },
    { key: 'cache_hit_pct', label: t('mCacheHit'), lowerIsBetter: false, format: (v) => `${v.toFixed(1)}%` },
    { key: 'survived', label: t('mSurvived'), lowerIsBetter: false, format: (v) => String(Math.round(v)) },
    { key: 'killed_fp', label: t('mKilledFp'), lowerIsBetter: false, format: (v) => String(Math.round(v)) },
    { key: 'kill_rate_pct', label: t('mKillRate'), lowerIsBetter: false, format: (v) => `${v.toFixed(1)}%` },
  ];

  return (
    <div className="space-y-5">
      {/* Controlled A/B Diff */}
      <div className="studio-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-sm font-semibold text-[#18181b]">{t('abStudioTitle')}</span>
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span className="text-[#78716c]">{t('baseRun')}</span>
            <select
              value={wsA}
              onChange={(e) => setWsA(e.target.value)}
              className="rounded-md border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1.5 text-[#18181b] outline-none focus:border-[#18181b]"
            >
              {workspaces.map((w) => (
                <option key={w.ws_id} value={w.ws_id}>
                  {w.ws_id}
                </option>
              ))}
            </select>
            <ArrowRight className="h-3.5 w-3.5 text-[#8c857b]" />
            <span className="text-[#78716c]">{t('targetRun')}</span>
            <select
              value={wsB}
              onChange={(e) => setWsB(e.target.value)}
              className="rounded-md border border-[#18181b] bg-white px-2.5 py-1.5 font-semibold text-[#18181b] outline-none"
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
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {deltaSpecs.map((spec) => {
              const d = compare.deltas[spec.key];
              if (!d) return null;
              const improved = spec.lowerIsBetter ? d.diff < 0 : d.diff > 0;
              const neutral = d.diff === 0;
              return (
                <div
                  key={spec.key}
                  className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3 font-mono space-y-1"
                >
                  <div className="flex items-center justify-between text-[10.5px] text-[#78716c]">
                    <span>{spec.label}</span>
                    {!neutral && d.pct !== null && (
                      <span
                        className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                          improved
                            ? 'bg-[#e8f5ee] text-[#156a49]'
                            : 'bg-[#fbece8] text-[#a6341f]'
                        }`}
                      >
                        {d.pct > 0 ? <TrendingUp className="h-2.5 w-2.5" /> : <TrendingDown className="h-2.5 w-2.5" />}
                        {d.pct > 0 ? '+' : ''}
                        {d.pct}%
                      </span>
                    )}
                  </div>
                  <div className="text-lg font-bold text-[#18181b]">{spec.format(d.b)}</div>
                  <div className="text-[10.5px] text-[#8c857b]">vs {spec.format(d.a)}</div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Cost & Latency Chart + Pattern Breakdown */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="studio-card p-5 space-y-3 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#18181b]">
              {t('costLatencyTitle')} ({points.length})
            </span>
            <div className="flex items-center gap-3 font-mono text-[10.5px]">
              <span className="text-[#1e40af]">━ {t('cumCostLegend')}</span>
              <span className="text-[#b83b24]/80">▮ {t('latencyLegend')}</span>
            </div>
          </div>

          {points.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-xs text-[#78716c]">{t('noTelemetry')}</div>
          ) : (
            <svg viewBox="0 0 700 210" className="h-52 w-full">
              <g stroke="#e6e2d8" strokeDasharray="3 3" strokeWidth="1">
                <line x1="46" y1="20" x2="690" y2="20" />
                <line x1="46" y1="100" x2="690" y2="100" />
                <line x1="46" y1="180" x2="690" y2="180" />
              </g>
              {points.map((p, idx) => {
                const x = 48 + (idx / Math.max(1, points.length - 1)) * 638;
                const bh = (p.latency_ms / maxLat) * 145;
                return (
                  <rect
                    key={p.call_id}
                    x={x - 1.2}
                    y={180 - bh}
                    width={Math.max(1.8, Math.min(4.5, 580 / Math.max(1, points.length)))}
                    height={bh}
                    fill={p.model_tier === 3 ? '#b83b24' : '#a8a29e'}
                    opacity="0.32"
                  />
                );
              })}
              <polyline
                fill="none"
                stroke="#1e40af"
                strokeWidth="2.2"
                points={points
                  .map((p, idx) => {
                    const x = 48 + (idx / Math.max(1, points.length - 1)) * 638;
                    const y = 180 - (p.cum_cost_usd / maxCost) * 155;
                    return `${x.toFixed(1)},${y.toFixed(1)}`;
                  })
                  .join(' ')}
              />
              <text x="4" y="24" className="font-mono" fontSize="9.5" fill="#1e40af">
                {fmtUsd(maxCost)}
              </text>
              <text x="4" y="182" className="font-mono" fontSize="9.5" fill="#8c857b">
                $0
              </text>
              <text x="688" y="198" textAnchor="end" className="font-mono" fontSize="9.5" fill="#78716c">
                #{points.length} · {fmtDuration(points[points.length - 1]?.elapsed_s || 0)}
              </text>
            </svg>
          )}
        </div>

        <div className="studio-card p-5 space-y-3 lg:col-span-5">
          <div className="text-xs font-semibold text-[#18181b]">{t('patternBreakdownTitle')}</div>
          <div className="space-y-2.5">
            {(overview?.telemetry.by_pattern || []).map((pat) => {
              const cachePct = (100 * pat.cached_tokens) / Math.max(1, pat.input_tokens);
              return (
                <div
                  key={pat.pattern}
                  className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-3 font-mono text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#18181b] uppercase">{pat.pattern}</span>
                    <span className="font-bold text-[#9a5b13]">{fmtUsd(pat.cost_usd)}</span>
                  </div>
                  <div className="flex items-center justify-between text-[10.5px] text-[#78716c]">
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

      {/* Capability Chains */}
      {overview && overview.chains.length > 0 && (
        <div className="studio-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#18181b]">
            <Link2 className="h-3.5 w-3.5 text-[#157a54]" />
            <span>{t('chainsTitle')}</span>
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {overview.chains.map((c) => (
              <div key={c.chain_id} className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-[#18181b]">{c.chain_id}</span>
                  <SeverityBadge severity={c.combined_severity} />
                </div>
                <div className="font-mono text-[10.5px] font-medium text-[#1e40af]">{c.repos.join(' → ')}</div>
                <div className="text-xs text-[#44403c]">{c.summary}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
