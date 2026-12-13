import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from './api';
import type {
  FindingItem,
  GraphData,
  HealthInfo,
  OverviewData,
  ViewTab,
  WorkspaceSummary,
} from './types';
import { CommandDeck } from './components/CommandDeck';
import { FindingsWorkbench } from './components/FindingsWorkbench';
import { FrontierView } from './components/FrontierView';
import { JobDrawer } from './components/JobDrawer';
import { NodeInspectorDrawer } from './components/NodeInspectorDrawer';
import { Sidebar } from './components/Sidebar';
import { TelemetryCompare } from './components/TelemetryCompare';
import { TraceReplay } from './components/TraceReplay';

const TAB_TITLES: Record<ViewTab, { title: string; subtitle: string }> = {
  deck: {
    title: 'COMMAND DECK',
    subtitle: 'Active SLAM Trust-Boundary Constellation & Live Cybernetic Instrumentation',
  },
  frontier: {
    title: 'SLAM FRONTIER (∀)',
    subtitle: 'Universal Attack-Surface Coverage Ledger & Per-File Diversity Distribution',
  },
  findings: {
    title: 'FINDINGS & FALSIFIER ARENA (∃)',
    subtitle: 'Onsite v0.9.1 Precision Ranker · Cold-Start Disproof · Live Baseline C/C++ Source',
  },
  replay: {
    title: 'TRACE REPLAY OBSERVATORY',
    subtitle: 'Turn-by-Turn Worker Scrubber · Native Parallel Tool Calls · Live [METER] Telemetry',
  },
  telemetry: {
    title: 'TELEMETRY & A/B ABLATION DIFF',
    subtitle: 'VOI-Router Token Economics · Cross-Run Delta Scorecard · Capability Chains',
  },
};

export function App() {
  const [activeTab, setActiveTab] = useState<ViewTab>(() => {
    const p = new URLSearchParams(window.location.search).get('tab');
    if (p === 'deck' || p === 'frontier' || p === 'findings' || p === 'replay' || p === 'telemetry') {
      return p;
    }
    return 'deck';
  });
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceSummary[]>([]);
  const [activeWs, setActiveWs] = useState<string>('');
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [topFindings, setTopFindings] = useState<FindingItem[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);
  const [loading, setLoading] = useState(false);

  // Cross-view deep links & drawers
  const [inspectedNodeId, setInspectedNodeId] = useState<string | null>(null);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const [runnerOpen, setRunnerOpen] = useState(false);
  const [prefillBisect, setPrefillBisect] = useState<FindingItem | null>(null);
  const [runningJobs, setRunningJobs] = useState(0);

  useEffect(() => {
    Promise.all([api.health(), api.workspaces()])
      .then(([h, w]) => {
        setHealth(h);
        setWorkspaces(w.workspaces);
        if (w.workspaces.length > 0 && !activeWs) {
          setActiveWs(w.workspaces[0].ws_id);
        }
      })
      .catch(() => {});
  }, [refreshTick]);

  useEffect(() => {
    if (!activeWs) return;
    let alive = true;
    setLoading(true);
    Promise.all([
      api.overview(activeWs),
      api.graph(activeWs, undefined, 130),
      api.findings(activeWs, { sort: 'onsite' }),
    ])
      .then(([ov, gr, fi]) => {
        if (!alive) return;
        setOverview(ov);
        setGraph(gr);
        setTopFindings(fi.findings);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [activeWs, refreshTick]);

  const activeRepos = overview?.coverage.map((c) => c.repo) || health?.configured_repos || [];
  const meta = TAB_TITLES[activeTab];

  const handleSelectFinding = (fid: string) => {
    setFocusedFindingId(fid);
    setActiveTab('findings');
  };

  const handleOpenTrace = (sid: string) => {
    setFocusedSessionId(sid);
    setActiveTab('replay');
  };

  const handleLaunchBisect = (f: FindingItem) => {
    setPrefillBisect(f);
    setRunnerOpen(true);
  };

  const handleSelectTab = (tab: ViewTab) => {
    setActiveTab(tab);
    const url = new URL(window.location.href);
    url.searchParams.set('tab', tab);
    window.history.replaceState({}, '', url.toString());
  };

  return (
    <div className="bg-telemetry-grid flex min-h-screen text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={handleSelectTab}
        workspaces={workspaces}
        activeWs={activeWs}
        onSelectWs={(ws) => {
          setActiveWs(ws);
          setFocusedFindingId(null);
          setFocusedSessionId(null);
        }}
        health={health}
        overview={overview}
        runningJobs={runningJobs}
        onOpenRunner={() => setRunnerOpen((v) => !v)}
      />

      <div className="flex flex-1 flex-col min-w-0">
        {/* Top Precision Telemetry Strip */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-slate-800/90 bg-[#050810]/90 px-6 py-3 backdrop-blur-xl">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h1 className="font-mono text-sm font-bold tracking-[0.12em] text-slate-100 uppercase">
                {meta.title}
              </h1>
              {activeWs && (
                <span className="hidden md:inline rounded border border-slate-700/80 bg-slate-900/90 px-2 py-0.5 font-mono text-[10.5px] text-teal-300">
                  ws://{activeWs}
                </span>
              )}
            </div>
            <p className="truncate text-xs text-slate-400">{meta.subtitle}</p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <span
              title={health?.release_tag || 'OpenHarmony-7.0-Release'}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-[#0a101d] px-2.5 py-1 font-mono text-[10.5px] text-slate-300"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-teal-400" />
              {(() => {
                const tag = health?.release_tag || 'OpenHarmony-7.0-Release';
                return /^[0-9a-f]{32,40}$/i.test(tag) ? `ref:${tag.slice(0, 12)}` : tag;
              })()}
            </span>
            <button
              onClick={() => setRefreshTick((t) => t + 1)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#0a101d] px-3 py-1.5 font-mono text-[10.5px] text-slate-200 hover:border-teal-400/50 hover:text-teal-200 transition"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-teal-400' : ''}`} />
              SYNC
            </button>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className={`flex-1 p-5 lg:p-6 ${runnerOpen ? 'pb-80' : ''}`}>
          {!activeWs ? (
            <div className="instrument-panel flex h-80 flex-col items-center justify-center gap-2 font-mono text-xs text-slate-400">
              <div>No ArkHound workspace detected under runs/.</div>
              <div className="text-slate-500">
                Open the Execution Console in the bottom-left to run OH-TrustSLAM Map.
              </div>
            </div>
          ) : activeTab === 'deck' ? (
            <CommandDeck
              overview={overview}
              graph={graph}
              topFindings={topFindings}
              onSelectNode={setInspectedNodeId}
              onSelectFinding={handleSelectFinding}
              onJumpTab={setActiveTab}
            />
          ) : activeTab === 'frontier' ? (
            <FrontierView ws={activeWs} repos={activeRepos} onSelectNode={setInspectedNodeId} />
          ) : activeTab === 'findings' ? (
            <FindingsWorkbench
              ws={activeWs}
              initialFindingId={focusedFindingId}
              onOpenTrace={handleOpenTrace}
              onLaunchBisect={handleLaunchBisect}
            />
          ) : activeTab === 'replay' ? (
            <TraceReplay ws={activeWs} initialSessionId={focusedSessionId} />
          ) : (
            <TelemetryCompare ws={activeWs} workspaces={workspaces} overview={overview} />
          )}
        </main>
      </div>

      {/* Tactical Node Slide-Over Inspector */}
      <NodeInspectorDrawer
        ws={activeWs}
        nodeId={inspectedNodeId}
        onClose={() => setInspectedNodeId(null)}
        onSelectFinding={handleSelectFinding}
        onOpenTrace={handleOpenTrace}
      />

      {/* Live SSE Execution Console */}
      <JobDrawer
        open={runnerOpen}
        onClose={() => setRunnerOpen(false)}
        repos={activeRepos}
        prefillBisect={prefillBisect}
        onJobsChanged={setRunningJobs}
      />
    </div>
  );
}

export default App;
