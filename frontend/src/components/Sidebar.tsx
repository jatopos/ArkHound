import React from 'react';
import {
  Activity,
  Database,
  GitCompare,
  Play,
  Radar,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type { HealthInfo, OverviewData, ViewTab, WorkspaceSummary } from '../types';
import { fmtUsd } from '../api';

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
  const navItems: { id: ViewTab; label: string; sub: string; icon: React.ReactNode; badge?: string | number }[] = [
    {
      id: 'deck',
      label: 'COMMAND DECK',
      sub: 'Constellation & KPIs',
      icon: <Radar className="h-4 w-4" />,
    },
    {
      id: 'frontier',
      label: 'SLAM FRONTIER',
      sub: 'Universal Map (∀)',
      icon: <Database className="h-4 w-4" />,
      badge: overview?.kpis.total_nodes,
    },
    {
      id: 'findings',
      label: 'FINDINGS & CODE',
      sub: 'Falsifier Arena (∃)',
      icon: <ShieldAlert className="h-4 w-4" />,
      badge: overview?.kpis.survived,
    },
    {
      id: 'replay',
      label: 'TRACE REPLAY',
      sub: 'Session Scrubber',
      icon: <Play className="h-4 w-4" />,
      badge: workspaces.find((w) => w.ws_id === activeWs)?.trace_count,
    },
    {
      id: 'telemetry',
      label: 'TELEMETRY & DIFF',
      sub: 'VOI Meter & A/B',
      icon: <GitCompare className="h-4 w-4" />,
    },
  ];

  const primaryModel = health?.models?.tier2?.model || 'GLM-5.3-Flash';
  const primaryThinking = health?.models?.tier2?.thinking || 'disabled';

  return (
    <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-slate-800/90 bg-[#060a13]/95 backdrop-blur-xl">
      {/* Brand Header */}
      <div className="flex items-center gap-3 border-b border-slate-800/80 px-4 py-4">
        <img
          src="/arkhound_icon.svg"
          alt="ArkHound"
          className="h-10 w-10 rounded-xl shadow-[0_0_20px_rgba(45,212,191,0.22)]"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-bold tracking-[0.14em] text-slate-100 text-sm">ARKHOUND</span>
            <span className="rounded border border-teal-400/35 bg-teal-500/15 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-teal-300">
              v{health?.version || '0.9.1'}
            </span>
          </div>
          <div className="font-mono text-[10px] tracking-wider text-slate-500 uppercase">
            Cybernetic Observatory
          </div>
        </div>
      </div>

      {/* Workspace Selector */}
      <div className="border-b border-slate-800/80 px-3.5 py-3">
        <label className="mb-1.5 flex items-center justify-between font-mono text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
          <span>Active Workspace</span>
          <span className="text-teal-400/80">{workspaces.length} runs</span>
        </label>
        <select
          value={activeWs}
          onChange={(e) => onSelectWs(e.target.value)}
          className="w-full rounded-lg border border-slate-700/80 bg-[#0b1222] px-2.5 py-2 font-mono text-[11px] text-slate-100 outline-none focus:border-teal-400/70"
        >
          {workspaces.map((w) => (
            <option key={w.ws_id} value={w.ws_id} className="bg-[#0b1222] text-slate-100">
              {w.ws_id} ({w.survived}✓ / {fmtUsd(w.total_cost_usd)})
            </option>
          ))}
        </select>
        {overview && (
          <div className="mt-2 grid grid-cols-3 gap-1.5 font-mono text-[10px]">
            <div className="rounded bg-slate-900/90 px-2 py-1 border border-slate-800/80">
              <div className="text-slate-500">COV</div>
              <div className="text-teal-300 font-semibold">{overview.kpis.coverage_pct}%</div>
            </div>
            <div className="rounded bg-slate-900/90 px-2 py-1 border border-slate-800/80">
              <div className="text-slate-500">SURV</div>
              <div className="text-emerald-300 font-semibold">{overview.kpis.survived}</div>
            </div>
            <div className="rounded bg-slate-900/90 px-2 py-1 border border-slate-800/80">
              <div className="text-slate-500">COST</div>
              <div className="text-amber-300 font-semibold">{fmtUsd(overview.telemetry.total_cost_usd)}</div>
            </div>
          </div>
        )}
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-1 px-2.5 py-3 overflow-y-auto">
        {navItems.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelectTab(item.id)}
              className={`group flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left transition ${
                active
                  ? 'bg-gradient-to-r from-teal-500/18 to-sky-500/8 border border-teal-400/35 text-teal-100 shadow-[inset_2px_0_0_#2dd4bf]'
                  : 'border border-transparent text-slate-400 hover:bg-slate-800/45 hover:text-slate-200'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className={active ? 'text-teal-300' : 'text-slate-500 group-hover:text-slate-300'}>
                  {item.icon}
                </span>
                <div className="min-w-0">
                  <div className="font-mono text-[11px] font-semibold tracking-wider">{item.label}</div>
                  <div className="text-[10.5px] text-slate-500 truncate">{item.sub}</div>
                </div>
              </div>
              {item.badge !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                    active
                      ? 'bg-teal-400/20 text-teal-200 font-semibold'
                      : 'bg-slate-800/80 text-slate-400'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Live Engine Telemetry & Runner Trigger */}
      <div className="border-t border-slate-800/80 p-3 space-y-2.5">
        <div className="rounded-lg border border-slate-800/90 bg-[#090f1d] px-3 py-2 font-mono text-[10px]">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-slate-400">
              <Activity className="h-3 w-3 text-emerald-400" /> VOI ENGINE
            </span>
            <span className="text-emerald-400">ONLINE</span>
          </div>
          <div className="mt-1 truncate text-slate-200 font-semibold">{primaryModel}</div>
          <div className="text-slate-500">thinking: {primaryThinking} · {health?.source_root_ready ? 'src mounted' : 'db-only'}</div>
        </div>

        <button
          onClick={onOpenRunner}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-teal-400/40 bg-teal-500/15 px-3 py-2 font-mono text-[11px] font-semibold tracking-wider text-teal-200 hover:bg-teal-500/25 transition"
        >
          <Terminal className="h-3.5 w-3.5" />
          <span>EXECUTION CONSOLE</span>
          {runningJobs > 0 && (
            <span className="ml-1 inline-flex h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
          )}
        </button>
      </div>
    </aside>
  );
}
