import React, { useEffect, useRef, useState } from 'react';
import { Play, Square, Terminal, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { FindingItem, JobSummary } from '../types';

interface Props {
  open: boolean;
  onClose: () => void;
  repos: string[];
  prefillBisect?: FindingItem | null;
  onJobsChanged: (runningCount: number) => void;
}

export function JobDrawer({ open, onClose, repos, prefillBisect, onJobsChanged }: Props) {
  const { t } = useI18n();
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
        // ignore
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
    <div className="fixed inset-x-0 bottom-0 z-50 border-t border-[#d6d0c4] bg-[#faf8f4] shadow-[0_-12px_36px_rgba(24,24,27,0.12)]">
      <div className="mx-auto max-w-[1600px] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5 text-xs font-bold text-[#18181b]">
            <Terminal className="h-4 w-4 text-[#b83b24]" />
            <span>{t('taskDrawerTitle')}</span>
            {activeJobId && (
              <span className="rounded border border-[#dcd7cb] bg-white px-2 py-0.5 font-mono text-[10px] text-[#57534e]">
                {activeJobId} · {jobStatus.toUpperCase()}
              </span>
            )}
          </div>
          <button
            onClick={onClose}
            className="rounded-md border border-[#d6d0c4] bg-white p-1 text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <select
            value={action}
            onChange={(e) => setAction(e.target.value as 'map' | 'audit' | 'bisect' | 'compete')}
            className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-semibold text-[#18181b] outline-none"
          >
            <option value="map">{t('actMap')}</option>
            <option value="audit">{t('actAudit')}</option>
            <option value="bisect">{t('actBisect')}</option>
            <option value="compete">{t('actCompete')}</option>
          </select>

          <input
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="repo"
            className="w-56 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[#18181b] outline-none focus:border-[#18181b]"
          />

          {(action === 'audit' || action === 'compete') && (
            <>
              {action === 'audit' && (
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as 'onsite' | '0day')}
                  className="rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
                >
                  <option value="onsite">onsite</option>
                  <option value="0day">0day</option>
                </select>
              )}
              <input
                type="number"
                value={maxNodes}
                onChange={(e) => setMaxNodes(Number(e.target.value))}
                className="w-20 rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
                title="max_nodes"
              />
              <input
                type="number"
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="w-16 rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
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
                className="w-20 rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
                title="game_id"
              />
              <input
                type="number"
                value={challengeId}
                onChange={(e) => setChallengeId(Number(e.target.value))}
                className="w-24 rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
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
                className="w-56 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[#18181b]"
              />
              <input
                type="number"
                value={line}
                onChange={(e) => setLine(Number(e.target.value))}
                className="w-20 rounded-md border border-[#d6d0c4] bg-white px-2 py-1.5 text-[#18181b]"
              />
              <input
                value={predicate}
                onChange={(e) => setPredicate(e.target.value)}
                placeholder="root-cause predicate..."
                className="flex-1 min-w-[200px] rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-[#18181b]"
              />
            </>
          )}

          <button
            onClick={handleLaunch}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-3.5 py-1.5 font-semibold text-[#faf8f4] hover:bg-[#2c2a27] transition"
          >
            <Play className="h-3.5 w-3.5" /> {t('launchBtn')}
          </button>

          {jobStatus === 'running' && (
            <button
              onClick={handleStop}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#b83b24] px-3 py-1.5 font-semibold text-white hover:bg-[#992d19] transition"
            >
              <Square className="h-3 w-3" /> {t('stopBtn')}
            </button>
          )}
        </div>

        {error && (
          <div className="rounded border border-[#ecc3b8] bg-[#fbece8] px-3 py-1.5 font-mono text-xs text-[#a6341f]">
            {error}
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
          <div className="h-44 overflow-auto rounded-lg border border-[#2e2c28] bg-[#1b1a18] p-3 font-mono text-[11px] leading-relaxed text-[#e6e1d7] lg:col-span-9">
            {logs.length === 0 ? (
              <div className="text-[#8a8478]">$ {t('noJobsYet')}</div>
            ) : (
              logs.map((ln, idx) => (
                <div key={idx} className="whitespace-pre-wrap">
                  {ln}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>

          <div className="h-44 overflow-auto rounded-lg border border-[#e2ddd3] bg-white p-2.5 font-mono text-[10.5px] space-y-1.5 lg:col-span-3">
            <div className="text-[10px] font-semibold text-[#78716c] uppercase">
              {t('recentJobs')} ({jobs.length})
            </div>
            {jobs.map((j) => (
              <button
                key={j.job_id}
                onClick={() => setActiveJobId(j.job_id)}
                className={`w-full rounded border px-2 py-1.5 text-left transition ${
                  j.job_id === activeJobId
                    ? 'border-[#18181b] bg-[#faf8f4] text-[#18181b]'
                    : 'border-[#ece8df] bg-white text-[#57534e] hover:bg-[#faf8f4]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{j.action.toUpperCase()}</span>
                  <span
                    className={
                      j.status === 'completed'
                        ? 'text-[#157a54]'
                        : j.status === 'failed'
                        ? 'text-[#b83b24]'
                        : 'text-[#9a5b13]'
                    }
                  >
                    {j.status}
                  </span>
                </div>
                <div className="text-[9.5px] text-[#8c857b]">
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
