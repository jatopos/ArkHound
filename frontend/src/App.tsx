import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from './api';
import { useI18n } from './i18n';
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
import { SettingsView } from './components/SettingsView';
import { Sidebar } from './components/Sidebar';
import { TelemetryCompare } from './components/TelemetryCompare';
import { TraceReplay } from './components/TraceReplay';

export function App() {
  const { lang, setLang, t } = useI18n();
  const [activeTab, setActiveTab] = useState<ViewTab>(() => {
    const p = new URLSearchParams(window.location.search).get('tab');
    if (
      p === 'deck' ||
      p === 'frontier' ||
      p === 'findings' ||
      p === 'replay' ||
      p === 'telemetry' ||
      p === 'settings'
    ) {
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

  const tabMeta: Record<ViewTab, { title: string; subtitle: string }> = {
    deck: { title: t('ovTitle'), subtitle: t('ovDesc') },
    frontier: { title: t('surfTitle'), subtitle: t('surfDesc') },
    findings: { title: t('findTitle'), subtitle: t('findDesc') },
    replay: { title: t('traceTitle'), subtitle: t('traceDesc') },
    telemetry: { title: t('benchTitle'), subtitle: t('benchDesc') },
    settings: { title: t('setTitle'), subtitle: t('setDesc') },
  };
  const meta = tabMeta[activeTab];

  const handleSelectTab = (tab: ViewTab) => {
    setActiveTab(tab);
    const url = new URL(window.location.href);
    url.searchParams.set('tab', tab);
    window.history.replaceState({}, '', url.toString());
  };

  const handleSelectFinding = (fid: string) => {
    setFocusedFindingId(fid);
    handleSelectTab('findings');
  };

  const handleOpenTrace = (sid: string) => {
    setFocusedSessionId(sid);
    handleSelectTab('replay');
  };

  const handleLaunchBisect = (f: FindingItem) => {
    setPrefillBisect(f);
    setRunnerOpen(true);
  };

  const releaseLabel = (() => {
    const tag = health?.release_tag || 'OpenHarmony-7.0-Release';
    return /^[0-9a-f]{32,40}$/i.test(tag) ? `ref:${tag.slice(0, 12)}` : tag;
  })();

  return (
    <div className="flex min-h-screen bg-[#f4f2ec] text-[#18181b]">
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
        {/* Clean Archival Header Bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-[#e2ddd3] bg-[#f4f2ec]/92 px-6 py-3.5 backdrop-blur-sm">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h1 className="font-editorial text-xl font-bold tracking-tight text-[#18181b]">
                {meta.title}
              </h1>
              {activeWs && activeTab !== 'settings' && (
                <span className="hidden md:inline rounded border border-[#dcd7cb] bg-white px-2 py-0.5 font-mono text-[10.5px] text-[#57534e]">
                  {activeWs}
                </span>
              )}
            </div>
            <p className="truncate text-xs text-[#78716c]">{meta.subtitle}</p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {/* Release Tag Pill */}
            <span
              title={health?.release_tag || 'OpenHarmony-7.0-Release'}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-md border border-[#dcd7cb] bg-white px-2.5 py-1 font-mono text-[10.5px] text-[#57534e]"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-[#157a54]" />
              {releaseLabel}
            </span>

            {/* Bilingual ZH / EN Switch */}
            <div className="inline-flex rounded-md border border-[#d6d0c4] bg-[#ece8df] p-0.5 font-mono text-[11px]">
              <button
                onClick={() => setLang('zh')}
                className={`rounded px-2 py-0.5 transition ${
                  lang === 'zh'
                    ? 'bg-white font-semibold text-[#18181b] shadow-2xs'
                    : 'text-[#78716c] hover:text-[#18181b]'
                }`}
              >
                中文
              </button>
              <button
                onClick={() => setLang('en')}
                className={`rounded px-2 py-0.5 transition ${
                  lang === 'en'
                    ? 'bg-white font-semibold text-[#18181b] shadow-2xs'
                    : 'text-[#78716c] hover:text-[#18181b]'
                }`}
              >
                EN
              </button>
            </div>

            {/* Refresh Button */}
            <button
              onClick={() => setRefreshTick((k) => k + 1)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#18181b] hover:border-[#18181b] transition"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-[#b83b24]' : 'text-[#57534e]'}`} />
              <span>{t('syncBtn')}</span>
            </button>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className={`flex-1 p-5 lg:p-6 ${runnerOpen ? 'pb-80' : ''}`}>
          {activeTab === 'settings' ? (
            <SettingsView onSettingsSaved={() => setRefreshTick((k) => k + 1)} />
          ) : !activeWs ? (
            <div className="studio-card flex h-72 flex-col items-center justify-center gap-2 text-xs text-[#78716c]">
              <div>No ArkHound workspace detected under runs/.</div>
            </div>
          ) : activeTab === 'deck' ? (
            <CommandDeck
              overview={overview}
              graph={graph}
              topFindings={topFindings}
              onSelectNode={setInspectedNodeId}
              onSelectFinding={handleSelectFinding}
              onJumpTab={handleSelectTab}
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

      <NodeInspectorDrawer
        ws={activeWs}
        nodeId={inspectedNodeId}
        onClose={() => setInspectedNodeId(null)}
        onSelectFinding={handleSelectFinding}
        onOpenTrace={handleOpenTrace}
      />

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
