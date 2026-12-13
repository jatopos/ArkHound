import React from 'react';
import { ArrowUpRight } from 'lucide-react';
import { fmtDuration, fmtTokens, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { FindingItem, GraphData, OverviewData } from '../types';
import { ArchetypePill, SeverityBadge, VerdictBadge } from './Badge';
import { TopologyBoard } from './TopologyBoard';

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
  const { t } = useI18n();

  if (!overview) {
    return (
      <div className="flex h-80 items-center justify-center font-mono text-xs text-[#78716c]">
        Loading workspace...
      </div>
    );
  }

  const { kpis, telemetry, coverage, archetypes } = overview;

  return (
    <div className="space-y-5">
      {/* Typographic KPI Strip — clean archival numbers, 1px hairline separation */}
      <div className="studio-card grid grid-cols-2 divide-y divide-[#e2ddd3] lg:grid-cols-5 lg:divide-x lg:divide-y-0">
        <div className="p-4">
          <div className="text-[11px] font-medium text-[#78716c]">{t('kpiCoverage')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#18181b]">{kpis.coverage_pct}%</span>
            <span className="font-mono text-xs text-[#1e40af]">
              {kpis.covered_nodes}/{kpis.total_nodes}
            </span>
          </div>
          <div className="mt-2 text-[11px] text-[#78716c]">
            {t('kpiPreAuth')}: <span className="font-mono font-semibold text-[#18181b]">{kpis.pre_auth_nodes}</span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-[11px] font-medium text-[#78716c]">{t('kpiSurvived')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#157a54]">{kpis.survived}</span>
            <span className="font-mono text-xs text-[#78716c]">SURVIVED</span>
          </div>
          <div className="mt-2 text-[11px] text-[#78716c]">
            {t('kpiEvidence')}: <span className="font-mono font-semibold text-[#18181b]">{kpis.evidence_count}</span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-[11px] font-medium text-[#78716c]">{t('kpiKillRate')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#b83b24]">{kpis.falsifier_kill_rate}%</span>
            <span className="font-mono text-xs text-[#78716c]">
              {kpis.killed_fp} {t('kpiKilled')}
            </span>
          </div>
          <div className="mt-2 text-[11px] text-[#78716c]">Cold-Start Tier-3 Gate</div>
        </div>

        <div className="p-4">
          <div className="text-[11px] font-medium text-[#78716c]">{t('kpiSpend')}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-[#9a5b13]">{fmtUsd(telemetry.total_cost_usd)}</span>
          </div>
          <div className="mt-2 flex items-center justify-between font-mono text-[11px] text-[#78716c]">
            <span>
              {telemetry.total_calls} {t('kpiCalls')}
            </span>
            <span>KV {(telemetry.cache_hit_rate * 100).toFixed(1)}%</span>
          </div>
        </div>

        <div className="col-span-2 p-4 lg:col-span-1">
          <div className="text-[11px] font-medium text-[#78716c]">{t('kpiLatency')}</div>
          <div className="mt-1.5 flex items-baseline gap-1.5">
            <span className="font-mono text-2xl font-bold text-[#18181b]">
              {(telemetry.avg_latency_ms / 1000).toFixed(1)}s
            </span>
            <span className="font-mono text-xs text-[#78716c]">/call</span>
          </div>
          <div className="mt-2 flex items-center justify-between font-mono text-[11px] text-[#78716c]">
            <span>
              {t('kpiWall')} {fmtDuration(kpis.wall_time_s)}
            </span>
            <span>{fmtTokens(telemetry.input_tokens + telemetry.output_tokens)} tok</span>
          </div>
        </div>
      </div>

      {/* Main Split: Blueprint Exploration Topology + Top Ranked Hits */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <TopologyBoard
            data={graph}
            onSelectNode={onSelectNode}
            onSelectFinding={onSelectFinding}
          />
        </div>

        <div className="studio-card flex flex-col overflow-hidden xl:col-span-4">
          <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-semibold text-[#18181b]">{t('topHitsTitle')}</span>
            <button
              onClick={() => onJumpTab('findings')}
              className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-[#1e40af] hover:underline"
            >
              {t('viewAll')} <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>

          <div className="flex-1 divide-y divide-[#ece8df] overflow-y-auto max-h-[470px]">
            {topFindings.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#78716c]">{t('noFindingsYet')}</div>
            ) : (
              topFindings.slice(0, 10).map((f) => {
                const rank = f.onsite_rank;
                return (
                  <button
                    key={f.finding_id}
                    onClick={() => onSelectFinding(f.finding_id)}
                    className="w-full px-4 py-3 text-left hover:bg-[#faf8f4] transition group"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {rank && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                              rank === 1
                                ? 'border-[#b83b24]/40 bg-[#fbece8] text-[#b83b24]'
                                : rank <= 3
                                ? 'border-[#dcd7cb] bg-[#f4f2ec] text-[#18181b]'
                                : 'border-[#e6e2d8] bg-white text-[#78716c]'
                            }`}
                          >
                            #{rank}
                          </span>
                        )}
                        <SeverityBadge severity={f.severity_est} />
                        <span className="font-mono text-[10.5px] font-medium text-[#9a5b13]">
                          {f.cwe_id || 'CWE-?'}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] font-semibold text-[#18181b]">
                        {Number(f.onsite_decayed_score ?? f.onsite_score ?? 0).toFixed(2)}
                      </span>
                    </div>
                    <div className="mt-1.5 line-clamp-1 text-xs font-semibold text-[#18181b] group-hover:text-[#1e40af]">
                      {f.title}
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10.5px] text-[#78716c]">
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

      {/* Bottom Row: Coverage Matrix & Surface Archetypes */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="studio-card overflow-hidden lg:col-span-8">
          <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-semibold text-[#18181b]">{t('repoMatrixTitle')}</span>
            <button
              onClick={() => onJumpTab('frontier')}
              className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-[#1e40af] hover:underline"
            >
              {t('viewAll')} <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-[#e2ddd3] bg-[#f8f6f1] text-[10px] text-[#78716c] uppercase">
                <tr>
                  <th className="px-4 py-2">Repository</th>
                  <th className="px-3 py-2 text-right">Covered</th>
                  <th className="px-3 py-2">Progress</th>
                  <th className="px-3 py-2 text-right">Pre-Auth</th>
                  <th className="px-3 py-2 text-right">Survived</th>
                  <th className="px-3 py-2 text-right">Killed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#ece8df]">
                {coverage.map((row) => {
                  const pct = (100 * row.covered) / Math.max(1, row.total);
                  return (
                    <tr key={row.repo} className="hover:bg-[#faf8f4]">
                      <td className="px-4 py-2.5 font-semibold text-[#18181b]">{row.repo}</td>
                      <td className="px-3 py-2.5 text-right text-[#57534e]">
                        {row.covered}/{row.total}
                      </td>
                      <td className="w-44 px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#e8e4da]">
                            <div
                              className="h-full rounded-full bg-[#1e40af]"
                              style={{ width: `${Math.min(100, pct)}%` }}
                            />
                          </div>
                          <span className="w-10 text-right text-[11px] text-[#57534e]">{pct.toFixed(1)}%</span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-right text-[#1e40af] font-medium">{row.pre_auth_nodes}</td>
                      <td className="px-3 py-2.5 text-right font-semibold text-[#157a54]">{row.confirmed}</td>
                      <td className="px-3 py-2.5 text-right text-[#b83b24]">{row.falsified}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="studio-card p-4 lg:col-span-4">
          <div className="text-xs font-semibold text-[#18181b]">{t('archetypeTitle')}</div>
          <div className="mt-3 space-y-3">
            {archetypes.map((a) => {
              const pct = (100 * a.covered) / Math.max(1, a.total);
              return (
                <div key={a.archetype} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <ArchetypePill archetype={a.archetype} />
                    <span className="font-mono text-[11px] text-[#57534e]">
                      <strong className="text-[#18181b]">{a.covered}</strong> / {a.total}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e8e4da]">
                    <div
                      className="h-full rounded-full bg-[#18181b]"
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
