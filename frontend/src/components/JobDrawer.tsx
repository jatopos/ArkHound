import React, { useEffect, useRef, useState } from 'react';
import { Play, Square, Terminal, X } from 'lucide-react';
import { api } from '../api';
import type { FindingItem, JobSummary } from '../types';

interface Props {
  open: boolean;
  onClose: () => void;
  repos: string[];
  prefillBisect?: FindingItem | null;
  onJobsChanged: (runningCount: number) => void;
}

export function JobDrawer({ open, onClose, repos, prefillBisect, onJobsChanged }: Props) {
  const [action, setAction] = useState<'map' | 'audit' | 'bisect' | 'compete'>('map');
  const [repo, setRepo] = useState(repos[0] || 'account_os_account');
  const [mode, setMode] = useState<'onsite' | '0day'>('onsite');
  const [maxNodes, setMaxNodes] = useState(25);
  const [concurrency, setConcurrency] = useState(2);
  const [filePath, setFilePath] = useState('');
  const [line, setLine] = useState(1);
  const [predicate, setPredicate] = useState('');
  const [gameId, setGameId] = useState(2);
  const [challengeId, setChallengeId] = useState(141);

  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [jobStatus, setJobStatus] = useState<string>('idle');
  const [error, setError] = useState<string | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (prefillBisect) {
      setAction('bisect');
      setRepo(prefillBisect.repo);
      setFilePath(prefillBisect.file_path);
      setLine(prefillBisect.trigger_line);
      setPredicate(prefillBisect.root_predicate || prefillBisect.root_cause.slice(0, 180));
    }
  }, [prefillBisect]);

  useEffect(() => {
    if (!repo && repos.length > 0) setRepo(repos[0]);
  }, [repos]);

  const refreshJobs = () => {
    api
      .jobs()
      .then((res) => {
        setJobs(res.jobs);
        onJobsChanged(res.jobs.filter((j) => j.status === 'running').length);
      })
      .catch(() => {});
  };

  useEffect(() => {
    if (open) refreshJobs();
  }, [open]);

  useEffect(() => {
    if (!activeJobId) return;
    setLogs([]);
    setJobStatus('running');
    const es = new EventSource(`/api/jobs/${encodeURIComponent(activeJobId)}/stream`);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'log') {
          setLogs((prev) => [...prev.slice(-800), msg.line]);
        } else if (msg.type === 'status') {
          setJobStatus(msg.status);
          refreshJobs();
          es.close();
        }
      } catch {
        // ignore parse noise
      }
    };
    es.onerror = () => {
      es.close();
      refreshJobs();
    };
    return () => es.close();
  }, [activeJobId]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  if (!open) return null;

  const handleLaunch = async () => {
    setError(null);
    try {
      const payload: Record<string, unknown> = {
        action,
        repo,
        mode,
        max_nodes: maxNodes,
        concurrency,
      };
      if (action === 'bisect') {
        payload.file_path = filePath;
        payload.line = line;
        payload.predicate = predicate;
      } else if (action === 'compete') {
        payload.game_id = gameId;
        payload.challenge_id = challengeId;
        payload.live = false;
      }
      const res = await api.runJob(payload);
      setActiveJobId(res.job_id);
      refreshJobs();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleStop = async () => {
    if (!activeJobId) return;
    await api.stopJob(activeJobId).catch(() => {});
    refreshJobs();
  };

  return (
    <div className="fixed inset-x-0 bottom-0 z-50 border-t border-teal-400/40 bg-[#060a14]/98 shadow-[0_-18px_48px_rgba(0,0,0,0.8)] backdrop-blur-xl">
      <div className="mx-auto max-w-[1600px] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5 font-mono text-xs font-bold tracking-wider text-teal-300 uppercase">
            <Terminal className="h-4 w-4" />
            <span>ArkHound Live Execution Console (SSE Stream)</span>
            {activeJobId && (
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300">
                {activeJobId} · {jobStatus.toUpperCase()}
              </span>
            )}
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-700 p-1 text-slate-400 hover:border-teal-400/50 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Command Controls */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <select
            value={action}
            onChange={(e) => setAction(e.target.value as 'map' | 'audit' | 'bisect' | 'compete')}
            className="rounded-lg border border-slate-700 bg-[#0b1222] px-2.5 py-1.5 text-teal-200 font-semibold outline-none"
          >
            <option value="map">OH-TrustSLAM Map (0 Token)</option>
            <option value="audit">Cybernetic Audit Loop</option>
            <option value="bisect">SemBisect-Blame L2</option>
            <option value="compete">Compete Dry-Run</option>
          </select>

          <input
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="repo name"
            className="w-56 rounded-lg border border-slate-700 bg-[#0b1222] px-2.5 py-1.5 text-slate-100 outline-none focus:border-teal-400"
          />

          {(action === 'audit' || action === 'compete') && (
            <>
              {action === 'audit' && (
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as 'onsite' | '0day')}
                  className="rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-200"
                >
                  <option value="onsite">onsite</option>
                  <option value="0day">0day</option>
                </select>
              )}
              <input
                type="number"
                value={maxNodes}
                onChange={(e) => setMaxNodes(Number(e.target.value))}
                className="w-20 rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-200"
                title="max_nodes"
              />
              <input
                type="number"
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="w-16 rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-200"
                title="concurrency"
              />
            </>
          )}

          {action === 'compete' && (
            <>
              <input
                type="number"
                value={gameId}
                onChange={(e) => setGameId(Number(e.target.value))}
                className="w-20 rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-200"
                title="game_id"
              />
              <input
                type="number"
                value={challengeId}
                onChange={(e) => setChallengeId(Number(e.target.value))}
                className="w-24 rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-200"
                title="challenge_id"
              />
            </>
          )}

          {action === 'bisect' && (
            <>
              <input
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder="relative/file.cpp"
                className="w-56 rounded-lg border border-slate-700 bg-[#0b1222] px-2.5 py-1.5 text-slate-100"
              />
              <input
                type="number"
                value={line}
                onChange={(e) => setLine(Number(e.target.value))}
                className="w-20 rounded-lg border border-slate-700 bg-[#0b1222] px-2 py-1.5 text-slate-100"
              />
              <input
                value={predicate}
                onChange={(e) => setPredicate(e.target.value)}
                placeholder="root-cause predicate..."
                className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-[#0b1222] px-2.5 py-1.5 text-slate-100"
              />
            </>
          )}

          <button
            onClick={handleLaunch}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-400/50 bg-emerald-500/20 px-3.5 py-1.5 font-semibold text-emerald-200 hover:bg-emerald-500/30 transition"
          >
            <Play className="h-3.5 w-3.5" /> LAUNCH
          </button>

          {jobStatus === 'running' && (
            <button
              onClick={handleStop}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/50 bg-rose-500/20 px-3 py-1.5 font-semibold text-rose-200 hover:bg-rose-500/30 transition"
            >
              <Square className="h-3 w-3" /> STOP
            </button>
          )}
        </div>

        {error && (
          <div className="rounded border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 font-mono text-xs text-rose-200">
            {error}
          </div>
        )}

        {/* Terminal Stream */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
          <div className="lg:col-span-9 h-48 overflow-auto rounded-lg border border-slate-800 bg-[#03050a] p-3 font-mono text-[11px] leading-relaxed text-slate-300">
            {logs.length === 0 ? (
              <div className="text-slate-600">
                $ Ready. Launch an OH-TrustSLAM static map, Cybernetic Audit, or O(log k) SemBisect task above.
              </div>
            ) : (
              logs.map((ln, idx) => (
                <div key={idx} className="whitespace-pre-wrap">
                  {ln}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>

          <div className="lg:col-span-3 h-48 overflow-auto rounded-lg border border-slate-800 bg-[#080d1a] p-2.5 font-mono text-[10.5px] space-y-1.5">
            <div className="text-slate-500 uppercase text-[9.5px] font-semibold">Recent Jobs ({jobs.length})</div>
            {jobs.map((j) => (
              <button
                key={j.job_id}
                onClick={() => setActiveJobId(j.job_id)}
                className={`w-full rounded border px-2 py-1.5 text-left transition ${
                  j.job_id === activeJobId
                    ? 'border-teal-400/50 bg-teal-500/12 text-teal-200'
                    : 'border-slate-800 bg-[#050811] text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{j.action.toUpperCase()}</span>
                  <span
                    className={
                      j.status === 'completed'
                        ? 'text-emerald-300'
                        : j.status === 'failed'
                        ? 'text-rose-300'
                        : 'text-amber-300'
                    }
                  >
                    {j.status}
                  </span>
                </div>
                <div className="text-[9.5px] text-slate-500">
                  {j.job_id} · {j.line_count} lines
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
