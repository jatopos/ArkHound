import React from 'react';
import {
  FileSearch,
  GitCompare,
  Layers,
  LayoutDashboard,
  Play,
  Settings,
  Terminal,
} from 'lucide-react';
import { fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { HealthInfo, OverviewData, ViewTab, WorkspaceSummary } from '../types';

interface Props {
  activeTab: ViewTab;
  onSelectTab: (tab: ViewTab) => void;
  workspaces: WorkspaceSummary[];
  activeWs: string;
  onSelectWs: (ws: string) => void;
  health: HealthInfo | null;
  overview: OverviewData | null;
  runningJobs: number;
  onOpenRunner: () => void;
}

export function Sidebar({
  activeTab,
  onSelectTab,
  workspaces,
  activeWs,
  onSelectWs,
  health,
  overview,
  runningJobs,
  onOpenRunner,
}: Props) {
  const { t } = useI18n();

  const navItems: {
    id: ViewTab;
    label: string;
    sub: string;
    icon: React.ReactNode;
    badge?: string | number;
  }[] = [
    {
      id: 'deck',
      label: t('navOverview'),
      sub: t('navOverviewSub'),
      icon: <LayoutDashboard className="h-4 w-4" />,
    },
    {
      id: 'frontier',
      label: t('navSurface'),
      sub: t('navSurfaceSub'),
      icon: <Layers className="h-4 w-4" />,
      badge: overview?.kpis.total_nodes,
    },
    {
      id: 'findings',
      label: t('navFindings'),
      sub: t('navFindingsSub'),
      icon: <FileSearch className="h-4 w-4" />,
      badge: overview?.kpis.survived,
    },
    {
      id: 'replay',
      label: t('navTraces'),
      sub: t('navTracesSub'),
      icon: <Play className="h-4 w-4" />,
      badge: workspaces.find((w) => w.ws_id === activeWs)?.trace_count,
    },
    {
      id: 'telemetry',
      label: t('navBenchmarks'),
      sub: t('navBenchmarksSub'),
      icon: <GitCompare className="h-4 w-4" />,
    },
    {
      id: 'settings',
      label: t('navSettings'),
      sub: t('navSettingsSub'),
      icon: <Settings className="h-4 w-4" />,
    },
  ];

  const primaryModel = health?.models?.tier2?.model || 'GLM-5.3-Flash';
  const primaryThinking = health?.models?.tier2?.thinking || 'disabled';

  return (
    <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-[#e2ddd3] bg-[#faf8f4]">
      {/* Brand Lockup */}
      <div className="flex items-center gap-3 border-b border-[#e2ddd3] px-4 py-4">
        <img
          src="/arkhound_icon.svg"
          alt="ArkHound"
          className="h-9 w-9 rounded-lg border border-[#d6d0c4]"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-editorial text-lg font-bold tracking-tight text-[#18181b]">
              ArkHound
            </span>
            <span className="rounded bg-[#b83b24]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#b83b24]">
              v{health?.version || '0.9.1'}
            </span>
          </div>
          <div className="text-[11px] text-[#78716c] truncate">{t('brandSub')}</div>
        </div>
      </div>

      {/* Workspace Selector */}
      <div className="border-b border-[#e2ddd3] px-3.5 py-3">
        <div className="mb-1.5 flex items-center justify-between text-[11px] font-medium text-[#57534e]">
          <span>{t('activeWorkspace')}</span>
          <span className="font-mono text-[10px] text-[#8c857b]">
            {workspaces.length} {t('runsCount')}
          </span>
        </div>
        <select
          value={activeWs}
          onChange={(e) => onSelectWs(e.target.value)}
          className="w-full rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px] text-[#18181b] outline-none focus:border-[#18181b]"
        >
          {workspaces.map((w) => (
            <option key={w.ws_id} value={w.ws_id}>
              {w.ws_id} ({w.survived}✓ · {fmtUsd(w.total_cost_usd)})
            </option>
          ))}
        </select>

        {overview && (
          <div className="mt-2 grid grid-cols-3 gap-1.5 font-mono text-[10px]">
            <div className="rounded border border-[#e6e2d8] bg-white px-2 py-1">
              <div className="text-[#8c857b]">COV</div>
              <div className="font-semibold text-[#1e40af]">{overview.kpis.coverage_pct}%</div>
            </div>
            <div className="rounded border border-[#e6e2d8] bg-white px-2 py-1">
              <div className="text-[#8c857b]">SURV</div>
              <div className="font-semibold text-[#157a54]">{overview.kpis.survived}</div>
            </div>
            <div className="rounded border border-[#e6e2d8] bg-white px-2 py-1">
              <div className="text-[#8c857b]">COST</div>
              <div className="font-semibold text-[#9a5b13]">{fmtUsd(overview.telemetry.total_cost_usd)}</div>
            </div>
          </div>
        )}
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
        {navItems.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelectTab(item.id)}
              className={`group flex w-full items-center justify-between rounded-lg px-3 py-2 text-left transition ${
                active
                  ? 'bg-white text-[#18181b] border border-[#dcd7cb] shadow-2xs'
                  : 'border border-transparent text-[#57534e] hover:bg-[#efece4] hover:text-[#18181b]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className={active ? 'text-[#b83b24]' : 'text-[#8c857b] group-hover:text-[#57534e]'}>
                  {item.icon}
                </span>
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold leading-tight">{item.label}</div>
                  <div className="text-[10.5px] text-[#8c857b] truncate">{item.sub}</div>
                </div>
              </div>
              {item.badge !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                    active
                      ? 'bg-[#f4f2ec] text-[#18181b] font-semibold'
                      : 'bg-[#efece4] text-[#78716c]'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Engine Status & Action */}
      <div className="border-t border-[#e2ddd3] p-3 space-y-2.5">
        <div className="rounded-md border border-[#e2ddd3] bg-white px-3 py-2 font-mono text-[10.5px]">
          <div className="flex items-center justify-between">
            <span className="text-[#78716c]">MODEL</span>
            <span className="inline-flex items-center gap-1 text-[#157a54] font-semibold">
              <span className="h-1.5 w-1.5 rounded-full bg-[#157a54]" />
              READY
            </span>
          </div>
          <div className="mt-0.5 truncate font-semibold text-[#18181b]">{primaryModel}</div>
          <div className="text-[10px] text-[#8c857b]">
            thinking: {primaryThinking} · {health?.source_root_ready ? 'src OK' : 'db only'}
          </div>
        </div>

        <button
          onClick={onOpenRunner}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#18181b] px-3 py-2 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] transition"
        >
          <Terminal className="h-3.5 w-3.5" />
          <span>{t('newTaskBtn')}</span>
          {runningJobs > 0 && (
            <span className="ml-1 inline-flex h-2 w-2 rounded-full bg-[#4ade80] animate-pulse" />
          )}
        </button>
      </div>
    </aside>
  );
}
