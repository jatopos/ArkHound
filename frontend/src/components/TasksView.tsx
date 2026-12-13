import React, { useEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowUpRight, Plus, Square, Terminal } from 'lucide-react';
import { api, fmtAgo, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { CombatTask, FindingItem, GraphData, OverviewData } from '../types';
import { FindingsWorkbench } from './FindingsWorkbench';
import { FrontierView } from './FrontierView';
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
type RoomTab = 'stream' | 'surface' | 'findings' | 'sessions';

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
  const { t } = useI18n();
  const [filter, setFilter] = useState<TaskFilter>('ALL');
  const [roomTab, setRoomTab] = useState<RoomTab>('stream');
  const [logs, setLogs] = useState<string[]>([]);
  const [roomOverview, setRoomOverview] = useState<OverviewData | null>(null);
  const [roomGraph, setRoomGraph] = useState<GraphData | null>(null);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!selectedTask) return;
    setRoomTab(selectedTask.status === 'running' ? 'stream' : 'surface');
    setLogs([]);
    setFocusedFindingId(null);
    setFocusedSessionId(null);

    Promise.all([
      api.overview(selectedTask.ws_id),
      api.graph(selectedTask.ws_id, undefined, 130),
    ])
      .then(([ov, gr]) => {
        setRoomOverview(ov);
        setRoomGraph(gr);
      })
      .catch(() => {});

    if (selectedTask.origin === 'console') {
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
    }
  }, [selectedTask?.task_id, selectedTask?.ws_id]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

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
                className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
              >
                <ArrowLeft className="h-3.5 w-3.5" /> {t('backToTasks')}
              </button>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className="truncate font-editorial text-lg font-bold text-[#18181b]">
                    {selectedTask.title}
                  </h2>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                      isRunning
                        ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                        : selectedTask.status === 'failed'
                        ? 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                        : 'border-[#dcd7cb] bg-[#f4f2ec] text-[#57534e]'
                    }`}
                  >
                    {selectedTask.status}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#78716c]">
                  {selectedTask.task_id} · ws://{ws} · {selectedTask.metrics.covered}/{selectedTask.metrics.nodes}{' '}
                  nodes · <strong className="text-[#157a54]">{selectedTask.metrics.survived} SURVIVED</strong> ·{' '}
                  <strong className="text-[#9a5b13]">{fmtUsd(selectedTask.metrics.total_cost_usd)}</strong>
                </div>
              </div>
            </div>

            {isRunning && (
              <button
                onClick={() => onStopTask(selectedTask.task_id)}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#b83b24] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#992d19]"
              >
                <Square className="h-3 w-3" /> {t('stopTask')}
              </button>
            )}
          </div>

          {/* 4 Inner Room Tabs */}
          <div className="flex flex-wrap items-center gap-1 border-t border-[#ece8df] pt-3">
            {(
              [
                ['stream', t('roomTabStream')],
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
                    ? 'bg-[#18181b] text-[#faf8f4]'
                    : 'bg-[#f4f2ec] text-[#57534e] hover:bg-[#e8e4da] hover:text-[#18181b]'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        {/* Inner Room Content */}
        {roomTab === 'stream' ? (
          <div className="overflow-hidden rounded-lg border border-[#2e2c28] bg-[#1b1a18]">
            <div className="flex items-center justify-between border-b border-[#2e2c28] bg-[#24221f] px-4 py-2 font-mono text-[11px] text-[#d6cec0]">
              <span className="inline-flex items-center gap-2">
                <Terminal className="h-3.5 w-3.5 text-[#86efac]" />
                {selectedTask.origin === 'console' ? `SSE LIVE STREAM · ${selectedTask.task_id}` : `ARCHIVE · ${ws}`}
              </span>
              <span>{logs.length} lines</span>
            </div>
            <div className="h-[520px] overflow-auto p-4 font-mono text-[11.5px] leading-relaxed text-[#ece8df]">
              {logs.length === 0 ? (
                <div className="text-[#8a8478]">{t('streamWaiting')}</div>
              ) : (
                logs.map((ln, idx) => (
                  <div key={idx} className="whitespace-pre-wrap">
                    {ln}
                  </div>
                ))
              )}
              <div ref={logEndRef} />
            </div>
          </div>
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
    if (filter === 'RUNNING') return tk.status === 'running';
    if (filter === 'CONSOLE') return tk.origin === 'console';
    if (filter === 'ARCHIVE') return tk.origin === 'archive';
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-3">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-xs">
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
                filter === k ? 'bg-white text-[#18181b] shadow-2xs' : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <button
          onClick={onNewTask}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-3.5 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27]"
        >
          <Plus className="h-3.5 w-3.5" /> {t('newTaskBtn')}
        </button>
      </div>

      <div className="studio-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#e2ddd3] bg-[#faf8f4] font-mono text-[10px] text-[#78716c] uppercase">
              <tr>
                <th className="px-4 py-2.5">{t('colTask')}</th>
                <th className="px-3 py-2.5">{t('colKind')}</th>
                <th className="px-3 py-2.5">{t('colRepo')}</th>
                <th className="px-3 py-2.5">{t('colStatus')}</th>
                <th className="px-3 py-2.5">{t('colProgress')}</th>
                <th className="px-3 py-2.5 text-right">{t('colCost')}</th>
                <th className="px-4 py-2.5 text-right">{t('colActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ece8df]">
              {filtered.map((tk) => (
                <tr key={tk.task_id} className="hover:bg-[#faf8f4] transition">
                  <td className="px-4 py-3">
                    <div className="font-semibold text-[#18181b]">{tk.title}</div>
                    <div className="font-mono text-[10px] text-[#8c857b]">
                      {tk.task_id} · {fmtAgo(tk.created_at)}
                    </div>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] uppercase text-[#57534e]">{tk.kind}</td>
                  <td className="max-w-[200px] truncate px-3 py-3 font-mono text-[11px] text-[#1e40af]">
                    {tk.repo}
                  </td>
                  <td className="px-3 py-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                        tk.status === 'running'
                          ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                          : tk.status === 'failed'
                          ? 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                          : 'border-[#dcd7cb] bg-[#f4f2ec] text-[#57534e]'
                      }`}
                    >
                      {tk.status}
                    </span>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] text-[#57534e]">
                    {tk.metrics.covered}/{tk.metrics.nodes} ·{' '}
                    <span className="font-semibold text-[#157a54]">{tk.metrics.survived}✓</span>
                  </td>
                  <td className="px-3 py-3 text-right font-mono text-[11px] font-semibold text-[#9a5b13]">
                    {fmtUsd(tk.metrics.total_cost_usd)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={() => onSelectTask(tk)}
                        className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2.5 py-1 font-mono text-[10.5px] font-medium text-[#18181b] hover:border-[#18181b]"
                      >
                        {t('openRoom')} <ArrowUpRight className="h-3 w-3" />
                      </button>
                      {tk.status === 'running' && (
                        <button
                          onClick={() => onStopTask(tk.task_id)}
                          className="rounded border border-[#ecc3b8] bg-[#fbece8] px-2 py-1 font-mono text-[10.5px] font-semibold text-[#a6341f]"
                        >
                          {t('stopTask')}
                        </button>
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
