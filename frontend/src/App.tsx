import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from './api';
import { useI18n } from './i18n';
import type {
  CombatTask,
  DashboardData,
  FindingItem,
  HealthInfo,
  ViewTab,
  WorkspaceSummary,
} from './types';
import { ChatView } from './components/ChatView';
import { ContestArenaView } from './components/ContestArenaView';
import { DashboardView } from './components/DashboardView';
import { FindingsWorkbench } from './components/FindingsWorkbench';
import { NewTaskModal, type TaskDraftPreset } from './components/NewTaskModal';
import { NodeInspectorDrawer } from './components/NodeInspectorDrawer';
import { ReposView } from './components/ReposView';
import { SettingsView } from './components/SettingsView';
import { Sidebar } from './components/Sidebar';
import { TasksView } from './components/TasksView';

export function App() {
  const { lang, setLang, t } = useI18n();
  const [activeTab, setActiveTab] = useState<ViewTab>(() => {
    const p = new URLSearchParams(window.location.search).get('tab');
    if (
      p === 'dashboard' ||
      p === 'chat' ||
      p === 'tasks' ||
      p === 'contest' ||
      p === 'repos' ||
      p === 'findings' ||
      p === 'settings'
    ) {
      return p;
    }
    return 'dashboard';
  });

  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [tasks, setTasks] = useState<CombatTask[]>([]);
  const [workspaces, setWorkspaces] = useState<WorkspaceSummary[]>([]);
  const [activeWs, setActiveWs] = useState<string>('');
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [selectedTask, setSelectedTask] = useState<CombatTask | null>(null);
  const [contestSubTab, setContestSubTab] = useState<'challenges' | 'approvals'>('challenges');

  const [modalOpen, setModalOpen] = useState(false);
  const [modalPreset, setModalPreset] = useState<TaskDraftPreset | null>(null);
  const [inspectedNode, setInspectedNode] = useState<{ ws: string; nodeId: string } | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [loading, setLoading] = useState(false);

  const reloadAll = () => setRefreshTick((k) => k + 1);

  useEffect(() => {
    setLoading(true);
    Promise.all([api.health(), api.dashboard(), api.tasks(), api.workspaces()])
      .then(([h, d, tk, ws]) => {
        setHealth(h);
        setDashboard(d);
        setTasks(tk.tasks);
        setWorkspaces(ws.workspaces);
        if (!activeWs && ws.workspaces.length > 0) {
          const best =
            ws.workspaces.find((w) => w.survived > 0) ||
            ws.workspaces.find((w) => w.findings > 0) ||
            ws.workspaces[0];
          setActiveWs(best.ws_id);
        }
        // Keep open Task Room status synced
        setSelectedTask((prev) =>
          prev ? tk.tasks.find((x) => x.task_id === prev.task_id || x.ws_id === prev.ws_id) || prev : null
        );
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [refreshTick]);

  // Light auto-refresh every 6s when a task is actively running
  useEffect(() => {
    if ((dashboard?.stats.running_tasks || 0) === 0) return;
    const id = window.setInterval(reloadAll, 6000);
    return () => window.clearInterval(id);
  }, [dashboard?.stats.running_tasks]);

  const handleSelectTab = (tab: ViewTab) => {
    setActiveTab(tab);
    if (tab !== 'tasks') setSelectedTask(null);
    const url = new URL(window.location.href);
    url.searchParams.set('tab', tab);
    window.history.replaceState({}, '', url.toString());
  };

  const openTaskModal = (preset?: TaskDraftPreset) => {
    setModalPreset(preset || null);
    setModalOpen(true);
  };

  const openTaskRoomByWs = (wsId: string, taskId?: string) => {
    const found =
      tasks.find((tk) => (taskId && tk.task_id === taskId) || tk.ws_id === wsId) ||
      ({
        task_id: taskId || `ARCH-${wsId}`,
        title: wsId,
        kind: 'audit',
        repo: wsId,
        ws_id: wsId,
        config: {},
        status: 'completed',
        exit_code: 0,
        created_at: Date.now() / 1000,
        finished_at: null,
        origin: 'archive',
        metrics: {
          nodes: 0,
          covered: 0,
          repos: [],
          findings: 0,
          survived: 0,
          killed_fp: 0,
          telemetry_calls: 0,
          total_cost_usd: 0,
          wall_time_s: 0,
          trace_count: 0,
        },
      } as CombatTask);
    setSelectedTask(found);
    setActiveTab('tasks');
    const url = new URL(window.location.href);
    url.searchParams.set('tab', 'tasks');
    window.history.replaceState({}, '', url.toString());
  };

  const handleStopTask = async (taskId: string) => {
    await api.stopTask(taskId).catch(() => {});
    reloadAll();
  };

  const handleLaunchBisect = async (ws: string, finding: FindingItem) => {
    try {
      const task = await api.createTask({
        kind: 'bisect',
        repo: finding.repo,
        file_path: finding.file_path,
        line: finding.trigger_line,
        predicate: finding.root_predicate || finding.root_cause.slice(0, 180),
        ws_id: ws,
        title: `SemBisect L2 · ${finding.file_path.split('/').slice(-1)[0]}:${finding.trigger_line}`,
      });
      reloadAll();
      setSelectedTask(task);
      handleSelectTab('tasks');
    } catch {
      // ignore
    }
  };

  const handleDirectMap = async (repo: string, archetype: string) => {
    try {
      const task = await api.createTask({
        kind: 'map',
        repo,
        archetype,
        title: `TrustSLAM Map · ${repo}`,
      });
      reloadAll();
      setSelectedTask(task);
      handleSelectTab('tasks');
    } catch {
      // ignore
    }
  };

  const tabMeta: Record<ViewTab, { title: string; subtitle: string }> = {
    dashboard: { title: t('dashTitle'), subtitle: t('dashDesc') },
    chat: { title: t('chatTitle'), subtitle: t('chatDesc') },
    tasks: { title: t('tasksTitle'), subtitle: t('tasksDesc') },
    contest: { title: t('contestTitle'), subtitle: t('contestDesc') },
    repos: { title: t('reposTitle'), subtitle: t('reposDesc') },
    findings: { title: t('findTitle'), subtitle: t('findDesc') },
    settings: { title: t('setTitle'), subtitle: t('setDesc') },
  };
  const meta = tabMeta[activeTab];
  const configuredRepos = health?.configured_repos || [];

  return (
    <div className="flex min-h-screen bg-[#f2f5f4] text-[#121b1a]">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={handleSelectTab}
        health={health}
        dashboard={dashboard}
        onNewTask={() => openTaskModal({ modeType: 'prompt' })}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Clean Archival Top Header */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-[#d5dfdc] bg-[#f2f5f4]/95 px-6 py-3.5 backdrop-blur-xs">
          <div className="min-w-0">
            <h1 className="font-editorial text-xl font-bold tracking-tight text-[#121b1a]">
              {meta.title}
            </h1>
            <p className="truncate text-xs text-[#5f726e]">{meta.subtitle}</p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {/* Bilingual ZH / EN Toggle */}
            <div className="inline-flex rounded-md border border-[#c4d2ce] bg-[#e9efed] p-0.5 font-mono text-[11px]">
              <button
                onClick={() => setLang('zh')}
                className={`rounded px-2 py-0.5 transition ${
                  lang === 'zh'
                    ? 'bg-white font-semibold text-[#121b1a] shadow-2xs'
                    : 'text-[#5f726e] hover:text-[#121b1a]'
                }`}
              >
                中文
              </button>
              <button
                onClick={() => setLang('en')}
                className={`rounded px-2 py-0.5 transition ${
                  lang === 'en'
                    ? 'bg-white font-semibold text-[#121b1a] shadow-2xs'
                    : 'text-[#5f726e] hover:text-[#121b1a]'
                }`}
              >
                EN
              </button>
            </div>

            <button
              onClick={reloadAll}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#121b1a] hover:border-[#121b1a] transition"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-[#0f665d]' : 'text-[#495b58]'}`} />
              <span>{t('syncBtn')}</span>
            </button>
          </div>
        </header>

        {/* Main Workspace */}
        <main className="flex-1 p-5 lg:p-6">
          {activeTab === 'dashboard' ? (
            <DashboardView
              dashboard={dashboard}
              onQuickTask={(kind) =>
                openTaskModal({
                  modeType: '0day',
                  scope: kind === 'pr_delta' ? 'pr_delta' : 'full',
                })
              }
              onOpenTask={openTaskRoomByWs}
              onStopTask={handleStopTask}
              onJumpContest={(showApprovals) => {
                setContestSubTab(showApprovals ? 'approvals' : 'challenges');
                handleSelectTab('contest');
              }}
              onDeployChallenge={(ch, gid) =>
                openTaskModal({
                  modeType: 'nday',
                  scope: 'single',
                  game_id: gid,
                  challenge_id: ch.id,
                  repo: ch.local_repo || ch.repository || '',
                  subdir: ch.local_subdir || undefined,
                  archetype: ch.local_archetype || undefined,
                  live: false,
                  title: `Compete · #${ch.id} ${ch.title}`,
                })
              }
              onGoSettings={() => handleSelectTab('settings')}
            />
          ) : activeTab === 'chat' ? (
            <ChatView
              health={health}
              dashboard={dashboard}
              onOpenTask={openTaskRoomByWs}
              onOpenFinding={(wsId, findingId) => {
                setActiveWs(wsId);
                setFocusedFindingId(findingId);
                handleSelectTab('findings');
              }}
              onRefresh={reloadAll}
            />
          ) : activeTab === 'tasks' ? (
            <TasksView
              tasks={tasks}
              selectedTask={selectedTask}
              onSelectTask={setSelectedTask}
              onNewTask={() => openTaskModal({ modeType: 'prompt' })}
              onStopTask={handleStopTask}
              onSelectNode={(ws, nodeId) => setInspectedNode({ ws, nodeId })}
              onLaunchBisect={handleLaunchBisect}
              onRefresh={reloadAll}
            />
          ) : activeTab === 'contest' ? (
            <ContestArenaView
              initialSubTab={contestSubTab}
              onLaunchTask={(preset) => openTaskModal(preset)}
              onGoSettings={() => handleSelectTab('settings')}
              onApprovalsChanged={reloadAll}
              onOpenTask={openTaskRoomByWs}
            />
          ) : activeTab === 'repos' ? (
            <ReposView
              ws={activeWs}
              onLaunchTask={(preset) => openTaskModal(preset)}
              onDirectMap={handleDirectMap}
              onBrowseSurface={() => openTaskRoomByWs(activeWs)}
            />
          ) : activeTab === 'findings' ? (
            <FindingsWorkbench
              ws={activeWs}
              workspaces={workspaces}
              tasks={tasks}
              initialFindingId={focusedFindingId}
              onChangeWs={(nextWs) => {
                setFocusedFindingId(null);
                setActiveWs(nextWs);
              }}
              onLaunchBisect={(f) => handleLaunchBisect(f.ws_id || activeWs, f)}
              onApprovalEnqueued={reloadAll}
            />
          ) : (
            <SettingsView onSettingsSaved={reloadAll} />
          )}
        </main>
      </div>

      {/* New Task Wizard Modal */}
      <NewTaskModal
        open={modalOpen}
        preset={modalPreset}
        repos={configuredRepos}
        onClose={() => setModalOpen(false)}
        onLaunched={(task) => {
          reloadAll();
          setSelectedTask(task);
          setActiveTab('tasks');
        }}
      />

      {/* Surface Node Inspector Drawer */}
      <NodeInspectorDrawer
        ws={inspectedNode?.ws || activeWs}
        nodeId={inspectedNode?.nodeId || null}
        onClose={() => setInspectedNode(null)}
        onSelectFinding={() => handleSelectTab('findings')}
        onOpenTrace={() => openTaskRoomByWs(inspectedNode?.ws || activeWs)}
      />
    </div>
  );
}

export default App;
