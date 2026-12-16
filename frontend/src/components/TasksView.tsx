import React, { useEffect, useState } from 'react';
import { Archive, ArchiveRestore, ArrowLeft, ArrowUpRight, Loader2, Play, Plus, Square, Trash2 } from 'lucide-react';
import { api, fmtAgo, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask, FindingItem, GraphData, OverviewData } from '../types';
import { FindingsWorkbench } from './FindingsWorkbench';
import { FrontierView } from './FrontierView';
import { MainSessionPanel } from './MainSessionPanel';
import { MissionMonitor } from './MissionMonitor';
import { TopologyBoard } from './TopologyBoard';
import { TraceReplay } from './TraceReplay';

interface Props {
  tasks: CombatTask[];
  selectedTask: CombatTask | null;
  onSelectTask: (task: CombatTask | null) => void;
  onNewTask: () => void;
  onStopTask: (taskId: string) => void;
  onSelectNode: (ws: string, nodeId: string) => void;
  onLaunchBisect: (ws: string, finding: FindingItem) => void;
  onRefresh: () => void;
}

type TaskFilter = 'ALL' | 'RUNNING' | 'CONSOLE' | 'ARCHIVE';
type RoomTab = 'main' | 'progress' | 'report' | 'surface' | 'findings' | 'sessions';

export function TasksView({
  tasks,
  selectedTask,
  onSelectTask,
  onNewTask,
  onStopTask,
  onSelectNode,
  onLaunchBisect,
  onRefresh,
}: Props) {
  const { t, lang } = useI18n();
  const isZh = lang === 'zh';
  const [filter, setFilter] = useState<TaskFilter>('ALL');
  const [roomTab, setRoomTab] = useState<RoomTab>('main');
  const [logs, setLogs] = useState<string[]>([]);
  const [roomOverview, setRoomOverview] = useState<OverviewData | null>(null);
  const [roomGraph, setRoomGraph] = useState<GraphData | null>(null);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const [continuing, setContinuing] = useState(false);
  const [continueErr, setContinueErr] = useState<string | null>(null);
  const [streamNonce, setStreamNonce] = useState(0);
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedTask) return;
    setRoomTab('main');
    setLogs([]);
    setFocusedFindingId(null);
    setFocusedSessionId(null);
    setContinueErr(null);

    Promise.all([
      api.overview(selectedTask.ws_id),
      api.graph(selectedTask.ws_id, undefined, 130),
    ])
      .then(([ov, gr]) => {
        setRoomOverview(ov);
        setRoomGraph(gr);
      })
      .catch(() => {});
  }, [selectedTask?.task_id, selectedTask?.ws_id]);

  useEffect(() => {
    if (!selectedTask || selectedTask.origin !== 'console') return;
    const es = new EventSource(`/api/tasks/${encodeURIComponent(selectedTask.task_id)}/stream`);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'log') {
          setLogs((prev) => [...prev.slice(-1200), msg.line]);
        } else if (msg.type === 'status') {
          onRefresh();
          es.close();
        }
      } catch {
        // ignore
      }
    };
    es.onerror = () => es.close();
    return () => es.close();
  }, [selectedTask?.task_id, selectedTask?.origin, streamNonce]);

  const handleContinueExplore = async (targetNew = 10) => {
    if (!selectedTask || continuing) return;
    setContinuing(true);
    setContinueErr(null);
    try {
      await api.continueTask(selectedTask.task_id, {
        target_new_findings: targetNew,
        max_nodes: Math.max(30, targetNew * 3),
        reexplore_covered: true,
      });
      setStreamNonce((n) => n + 1);
      setRoomTab('progress');
      onRefresh();
    } catch (err) {
      setContinueErr(String(err));
    } finally {
      setContinuing(false);
    }
  };

  const handleArchiveToggle = async (tk: CombatTask) => {
    setBusyTaskId(tk.task_id);
    try {
      await api.archiveTask(tk.task_id, !tk.archived);
      onRefresh();
    } catch (err) {
      window.alert(String(err));
    } finally {
      setBusyTaskId(null);
    }
  };

  const handleDeleteTask = async (tk: CombatTask) => {
    const ok = window.confirm(
      isZh
        ? `确定要永久删除任务「${tk.title}」及其工作区数据吗？此操作不可撤销。`
        : `Permanently delete task "${tk.title}" and its workspace? This cannot be undone.`
    );
    if (!ok) return;
    setBusyTaskId(tk.task_id);
    try {
      await api.deleteTask(tk.task_id, true);
      if (selectedTask?.task_id === tk.task_id) {
        onSelectTask(null);
      }
      onRefresh();
    } catch (err) {
      window.alert(String(err));
    } finally {
      setBusyTaskId(null);
    }
  };

  // Inside Task Combat Room
  if (selectedTask) {
    const ws = selectedTask.ws_id;
    const repos = roomOverview?.coverage.map((c) => c.repo) || selectedTask.metrics.repos || [];
    const isRunning = selectedTask.status === 'running';

    return (
      <div className="space-y-4">
        {/* Combat Room Header */}
        <div className="studio-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <button
                onClick={() => onSelectTask(null)}
                className="inline-flex items-center gap-1 rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#495b58] hover:border-[#121b1a] hover:text-[#121b1a]"
              >
                <ArrowLeft className="h-3.5 w-3.5" /> {t('backToTasks')}
              </button>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  {selectedTask.seq_no != null && (
                    <span className="shrink-0 rounded bg-[#121b1a] px-1.5 py-0.5 font-mono text-xs font-bold text-[#f8fafa]">
                      #{selectedTask.seq_no}
                    </span>
                  )}
                  <h2 className="truncate font-editorial text-lg font-bold text-[#121b1a]">
                    {selectedTask.title}
                  </h2>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                      isRunning
                        ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                        : selectedTask.status === 'failed'
                        ? 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
                        : 'border-[#c4d2ce] bg-[#f2f5f4] text-[#495b58]'
                    }`}
                  >
                    {selectedTask.status}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#5f726e]">
                  {selectedTask.task_id} · ws://{ws} · {selectedTask.metrics.covered}/{selectedTask.metrics.nodes}{' '}
                  nodes · <strong className="text-[#147a57]">{selectedTask.metrics.survived} SURVIVED</strong> ·{' '}
                  <strong className="text-[#a36114]">{fmtUsd(selectedTask.metrics.total_cost_usd)}</strong>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {!isRunning &&
                selectedTask.origin === 'console' &&
                (selectedTask.kind === 'compete' || selectedTask.kind === 'audit') && (
                  <button
                    type="button"
                    disabled={continuing}
                    onClick={() => handleContinueExplore(10)}
                    title={
                      selectedTask.metrics.covered < selectedTask.metrics.nodes
                        ? isZh
                          ? `在原工作区继续深挖未审计入口（剩余 ${selectedTask.metrics.nodes - selectedTask.metrics.covered} 个），再找 10 个新 L1 候选`
                          : `Continue in same workspace (${selectedTask.metrics.nodes - selectedTask.metrics.covered} unvisited left) to find +10 L1 candidates`
                        : isZh
                        ? '全部入口已扫描，将自动排除已知点二次深挖，再找 10 个新 L1 候选'
                        : 'All nodes covered; deep re-explore excluding known findings for +10 L1 candidates'
                    }
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#1d4f8a] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#174072] disabled:opacity-50"
                  >
                    {continuing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                    {isZh ? '继续探索 L1 (+10)' : 'Continue Explore (+10 L1)'}
                  </button>
                )}

              {isRunning && (
                <button
                  onClick={() => onStopTask(selectedTask.task_id)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#c23b2b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#93271c]"
                >
                  <Square className="h-3 w-3" /> {t('stopTask')}
                </button>
              )}
            </div>
          </div>

          {continueErr && (
            <div className="rounded border border-[#edb9b3] bg-[#fceae8] px-3 py-1.5 font-mono text-[11px] text-[#a42f22]">
              {continueErr}
            </div>
          )}

          {/* 6 Inner Room Tabs (Progress & Report split cleanly) */}
          <div className="flex flex-wrap items-center gap-1 border-t border-[#e9efed] pt-3">
            {(
              [
                ['main', t('roomTabMain')],
                ['progress', isZh ? '作战进度' : 'Progress'],
                ['report', isZh ? `战报与提交 (${selectedTask.metrics.survived})` : `Report & Submit (${selectedTask.metrics.survived})`],
                ['surface', t('roomTabSurface')],
                ['findings', `${t('roomTabFindings')} (${selectedTask.metrics.findings})`],
                ['sessions', `${t('roomTabSessions')} (${selectedTask.metrics.trace_count})`],
              ] as [RoomTab, string][]
            ).map(([k, lbl]) => (
              <button
                key={k}
                onClick={() => setRoomTab(k)}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  roomTab === k
                    ? 'bg-[#121b1a] text-[#f8fafa]'
                    : 'bg-[#f2f5f4] text-[#495b58] hover:bg-[#d5dfdc] hover:text-[#121b1a]'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        {/* Inner Room Content */}
        {roomTab === 'main' ? (
          <MainSessionPanel
            ws={ws}
            taskId={selectedTask.origin === 'console' ? selectedTask.task_id : undefined}
            isRunning={isRunning}
            onOpenFinding={(fid) => {
              setFocusedFindingId(fid);
              setRoomTab('findings');
            }}
            onOpenNode={(nid) => onSelectNode(ws, nid)}
            onOpenMission={() => setRoomTab('report')}
          />
        ) : roomTab === 'progress' || roomTab === 'report' ? (
          <MissionMonitor
            ws={ws}
            taskId={selectedTask.origin === 'console' ? selectedTask.task_id : undefined}
            isRunning={isRunning}
            liveLogs={logs}
            section={roomTab}
            canContinue={
              !isRunning &&
              selectedTask.origin === 'console' &&
              (selectedTask.kind === 'compete' || selectedTask.kind === 'audit')
            }
            continuing={continuing}
            onContinueExplore={() => handleContinueExplore(10)}
            onOpenFinding={(fid) => {
              setFocusedFindingId(fid);
              setRoomTab('findings');
            }}
            onOpenNode={(nid) => onSelectNode(ws, nid)}
            onOpenSession={(sid) => {
              setFocusedSessionId(sid);
              setRoomTab('sessions');
            }}
          />
        ) : roomTab === 'surface' ? (
          <div className="space-y-4">
            <TopologyBoard
              data={roomGraph}
              onSelectNode={(nid) => onSelectNode(ws, nid)}
              onSelectFinding={(fid) => {
                setFocusedFindingId(fid);
                setRoomTab('findings');
              }}
            />
            <FrontierView ws={ws} repos={repos} onSelectNode={(nid) => onSelectNode(ws, nid)} />
          </div>
        ) : roomTab === 'findings' ? (
          <FindingsWorkbench
            ws={ws}
            initialFindingId={focusedFindingId}
            onOpenTrace={(sid) => {
              setFocusedSessionId(sid);
              setRoomTab('sessions');
            }}
            onLaunchBisect={(f) => onLaunchBisect(ws, f)}
          />
        ) : (
          <TraceReplay ws={ws} initialSessionId={focusedSessionId} />
        )}
      </div>
    );
  }

  // Task Center List View
  const filtered = tasks.filter((tk) => {
    const isArchived = Boolean(tk.archived || tk.origin === 'archive');
    if (filter === 'RUNNING') return tk.status === 'running';
    if (filter === 'CONSOLE') return tk.origin === 'console' && !tk.archived;
    if (filter === 'ARCHIVE') return isArchived;
    return !isArchived;
  });

  return (
    <div className="space-y-4">
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-3">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#c4d2ce] bg-[#edf2f0] p-0.5 text-xs">
          {(
            [
              ['ALL', t('filterAll')],
              ['RUNNING', t('filterRunning')],
              ['CONSOLE', t('filterConsole')],
              ['ARCHIVE', t('filterArchive')],
            ] as [TaskFilter, string][]
          ).map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setFilter(k)}
              className={`rounded px-2.5 py-1 font-medium transition ${
                filter === k ? 'bg-white text-[#121b1a] shadow-2xs' : 'text-[#5f726e] hover:text-[#121b1a]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <button
          onClick={onNewTask}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#121b1a] px-3.5 py-1.5 text-xs font-semibold text-[#f8fafa] hover:bg-[#1b2e2c]"
        >
          <Plus className="h-3.5 w-3.5" /> {t('newTaskBtn')}
        </button>
      </div>

      <div className="studio-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#d5dfdc] bg-[#f8fafa] font-mono text-[10px] text-[#5f726e] uppercase">
              <tr>
                <th className="w-16 px-4 py-2.5">{isZh ? '编号' : '#'}</th>
                <th className="px-3 py-2.5">{t('colTask')}</th>
                <th className="px-3 py-2.5">{t('colKind')}</th>
                <th className="px-3 py-2.5">{t('colRepo')}</th>
                <th className="px-3 py-2.5">{t('colStatus')}</th>
                <th className="px-3 py-2.5">{t('colProgress')}</th>
                <th className="px-3 py-2.5 text-right">{t('colCost')}</th>
                <th className="px-4 py-2.5 text-right">{t('colActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e9efed]">
              {filtered.map((tk, idx) => (
                <tr key={tk.task_id} className="hover:bg-[#f8fafa] transition">
                  <td className="px-4 py-3 font-mono text-xs font-bold text-[#121b1a]">
                    <span className="inline-flex items-center justify-center rounded border border-[#c4d2ce] bg-[#f2f5f4] px-2 py-0.5">
                      #{tk.seq_no ?? idx + 1}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    <div className="font-semibold text-[#121b1a]">{tk.title}</div>
                    <div className="font-mono text-[10px] text-[#7b8e8a]">
                      {tk.task_id} · {fmtAgo(tk.created_at)}
                    </div>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] uppercase text-[#495b58]">{tk.kind}</td>
                  <td className="max-w-[200px] truncate px-3 py-3 font-mono text-[11px] text-[#1d4f8a]">
                    {tk.repo}
                  </td>
                  <td className="px-3 py-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                        tk.status === 'running'
                          ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                          : tk.status === 'failed'
                          ? 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
                          : 'border-[#c4d2ce] bg-[#f2f5f4] text-[#495b58]'
                      }`}
                    >
                      {tk.status}
                    </span>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] text-[#495b58]">
                    {tk.metrics.covered}/{tk.metrics.nodes} ·{' '}
                    <span className="font-semibold text-[#147a57]">{tk.metrics.survived}✓</span>
                  </td>
                  <td className="px-3 py-3 text-right font-mono text-[11px] font-semibold text-[#a36114]">
                    {fmtUsd(tk.metrics.total_cost_usd)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={() => onSelectTask(tk)}
                        className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2.5 py-1 font-mono text-[10.5px] font-medium text-[#121b1a] hover:border-[#121b1a]"
                      >
                        {t('openRoom')} <ArrowUpRight className="h-3 w-3" />
                      </button>
                      {tk.status === 'running' ? (
                        <button
                          onClick={() => onStopTask(tk.task_id)}
                          className="rounded border border-[#edb9b3] bg-[#fceae8] px-2 py-1 font-mono text-[10.5px] font-semibold text-[#a42f22]"
                        >
                          {t('stopTask')}
                        </button>
                      ) : (
                        <>
                          {tk.origin === 'console' && (
                            <button
                              type="button"
                              disabled={busyTaskId === tk.task_id}
                              onClick={() => handleArchiveToggle(tk)}
                              className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2 py-1 text-[10.5px] font-medium text-[#495b58] hover:border-[#121b1a] hover:text-[#121b1a] disabled:opacity-45"
                            >
                              {tk.archived ? (
                                <ArchiveRestore className="h-3 w-3" />
                              ) : (
                                <Archive className="h-3 w-3" />
                              )}
                              {tk.archived ? (isZh ? '恢复' : 'Restore') : isZh ? '归档' : 'Archive'}
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={busyTaskId === tk.task_id}
                            onClick={() => handleDeleteTask(tk)}
                            className="inline-flex items-center gap-1 rounded border border-[#edb9b3] bg-[#fdf0ee] px-2 py-1 text-[10.5px] font-medium text-[#a42f22] hover:bg-[#f9dedb] disabled:opacity-45"
                          >
                            <Trash2 className="h-3 w-3" />
                            {isZh ? '删除' : 'Delete'}
                          </button>
                        </>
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
