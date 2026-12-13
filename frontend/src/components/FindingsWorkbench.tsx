import React, { useEffect, useState } from 'react';
import {
  GitCommitHorizontal,
  Play,
  Scale,
  Search,
  ShieldCheck,
  ShieldX,
  Sparkles,
} from 'lucide-react';
import { api } from '../api';
import type { FindingDetail, FindingItem } from '../types';
import { ArchetypePill, SeverityBadge, VerdictBadge } from './Badge';
import { CodeViewer } from './CodeViewer';

interface Props {
  ws: string;
  initialFindingId?: string | null;
  onOpenTrace: (sessionId: string) => void;
  onLaunchBisect: (finding: FindingItem) => void;
}

export function FindingsWorkbench({ ws, initialFindingId, onOpenTrace, onLaunchBisect }: Props) {
  const [items, setItems] = useState<FindingItem[]>([]);
  const [verdict, setVerdict] = useState('ALL');
  const [sort, setSort] = useState('onsite');
  const [q, setQ] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(initialFindingId || null);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  useEffect(() => {
    if (initialFindingId) setSelectedId(initialFindingId);
  }, [initialFindingId]);

  useEffect(() => {
    let alive = true;
    api
      .findings(ws, { verdict, sort, q: q || undefined })
      .then((res) => {
        if (!alive) return;
        setItems(res.findings);
        if (!selectedId && res.findings.length > 0) {
          setSelectedId(res.findings[0].finding_id);
        } else if (selectedId && !res.findings.some((f) => f.finding_id === selectedId) && res.findings.length > 0) {
          setSelectedId(res.findings[0].finding_id);
        }
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [ws, verdict, sort, q]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let alive = true;
    setLoadingDetail(true);
    api
      .findingDetail(ws, selectedId)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch(() => {
        if (alive) setDetail(null);
      })
      .finally(() => {
        if (alive) setLoadingDetail(false);
      });
    return () => {
      alive = false;
    };
  }, [ws, selectedId]);

  const activeFinding = detail?.finding;

  return (
    <div className="space-y-4">
      {/* Top Filter & Ranker Controls */}
      <div className="instrument-panel flex flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'SURVIVED', 'KILLED_FP', 'NEEDS_CONTEXT', 'PENDING'] as const).map((v) => (
            <button
              key={v}
              onClick={() => setVerdict(v)}
              className={`rounded-md border px-2.5 py-1 font-mono text-[10.5px] font-semibold transition ${
                verdict === v
                  ? 'border-teal-400/50 bg-teal-500/20 text-teal-200'
                  : 'border-slate-800 bg-[#060a14] text-slate-400 hover:text-slate-200'
              }`}
            >
              {v}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search title, file, CWE..."
              className="w-52 rounded-lg border border-slate-700/80 bg-[#060a14] py-1.5 pr-3 pl-8 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-teal-400/60"
            />
          </div>
          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="rounded-lg border border-slate-700/80 bg-[#060a14] px-2.5 py-1.5 font-mono text-xs text-slate-200 outline-none focus:border-teal-400/60"
          >
            <option value="onsite">Rank: Onsite v0.9.1</option>
            <option value="confidence">Sort: Confidence</option>
            <option value="severity">Sort: Severity</option>
            <option value="recent">Sort: Recent</option>
          </select>
        </div>
      </div>

      {/* Split Forensic Workbench */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Left Ranked List */}
        <div className="instrument-panel xl:col-span-5 overflow-hidden flex flex-col max-h-[760px]">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2.5 bg-[#080d1a]/80">
            <span className="font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Grounded Findings ({items.length})
            </span>
            <span className="font-mono text-[10px] text-slate-500">Soft decay -0.03·rep</span>
          </div>
          <div className="divide-y divide-slate-800/70 overflow-y-auto flex-1">
            {items.length === 0 ? (
              <div className="p-8 text-center font-mono text-xs text-slate-500">
                No findings match the current filter.
              </div>
            ) : (
              items.map((f) => {
                const selected = f.finding_id === selectedId;
                return (
                  <button
                    key={f.finding_id}
                    onClick={() => setSelectedId(f.finding_id)}
                    className={`w-full px-4 py-3 text-left transition ${
                      selected
                        ? 'bg-teal-500/12 border-l-2 border-l-teal-400'
                        : 'border-l-2 border-l-transparent hover:bg-slate-800/35'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {f.onsite_rank && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                              f.onsite_rank === 1
                                ? 'border-amber-400/50 bg-amber-400/20 text-amber-200'
                                : f.onsite_rank <= 3
                                ? 'border-teal-400/40 bg-teal-500/15 text-teal-200'
                                : 'border-slate-700 bg-slate-800 text-slate-400'
                            }`}
                          >
                            #{f.onsite_rank}
                          </span>
                        )}
                        <SeverityBadge severity={f.severity_est} />
                        <span className="font-mono text-[10.5px] font-semibold text-amber-300">
                          {f.cwe_id || 'CWE-?'}
                        </span>
                      </div>
                      <VerdictBadge verdict={f.falsify_verdict} />
                    </div>
                    <div className="mt-1.5 line-clamp-2 text-xs font-semibold text-slate-100">{f.title}</div>
                    <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10.5px] text-slate-400">
                      <span className="truncate">
                        {f.file_path}:{f.trigger_line}
                      </span>
                      <span className="shrink-0 text-teal-300">
                        S={Number(f.onsite_decayed_score ?? f.onsite_score ?? 0).toFixed(2)} · C=
                        {Number(f.confidence).toFixed(2)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Forensic Inspector */}
        <div className="xl:col-span-7 space-y-4">
          {!activeFinding ? (
            <div className="instrument-panel flex h-80 items-center justify-center font-mono text-xs text-slate-500">
              {loadingDetail ? 'LOADING FORENSIC LEDGER...' : 'Select a finding to inspect evidence & baseline code.'}
            </div>
          ) : (
            <>
              {/* Title + Score Decomposition */}
              <div className="instrument-panel instrument-panel-reticle p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <VerdictBadge verdict={activeFinding.falsify_verdict} />
                      <SeverityBadge severity={activeFinding.severity_est} />
                      <span className="rounded border border-amber-400/35 bg-amber-500/12 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-amber-200">
                        {activeFinding.cwe_id || 'CWE-UNSET'}
                      </span>
                      {detail?.node && <ArchetypePill archetype={detail.node.archetype} />}
                      {activeFinding.platform_track && (
                        <span className="rounded border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-200">
                          TRACK {activeFinding.platform_track}
                        </span>
                      )}
                    </div>
                    <h2 className="text-base font-bold text-slate-100 leading-snug">{activeFinding.title}</h2>
                    <div className="font-mono text-xs text-teal-300">
                      {activeFinding.repo} :: {activeFinding.file_path}:{activeFinding.trigger_line}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => onLaunchBisect(activeFinding)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/15 px-3 py-1.5 font-mono text-[10.5px] font-semibold text-amber-200 hover:bg-amber-500/25 transition"
                    >
                      <GitCommitHorizontal className="h-3.5 w-3.5" />
                      SEMBISECT L2
                    </button>
                    {detail?.sessions && detail.sessions.length > 0 && (
                      <button
                        onClick={() => onOpenTrace(detail.sessions[0])}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-teal-400/40 bg-teal-500/15 px-3 py-1.5 font-mono text-[10.5px] font-semibold text-teal-200 hover:bg-teal-500/25 transition"
                      >
                        <Play className="h-3.5 w-3.5" />
                        REPLAY TRACE
                      </button>
                    )}
                  </div>
                </div>

                {/* Onsite v0.9.1 Precision Score Decomposition */}
                {activeFinding.score_breakdown && (
                  <div className="rounded-lg border border-slate-800/90 bg-[#060b16] p-3">
                    <div className="mb-2 flex items-center justify-between font-mono text-[10px] text-slate-400 uppercase">
                      <span className="inline-flex items-center gap-1.5">
                        <Sparkles className="h-3 w-3 text-teal-400" /> Onsite v0.9.1 Precision Score Decomposition
                      </span>
                      <span className="text-teal-300 font-bold">
                        TOTAL = {activeFinding.score_breakdown.total.toFixed(4)}
                      </span>
                    </div>
                    <div className="grid grid-cols-4 gap-2 font-mono text-[11px]">
                      <div className="rounded bg-slate-900/90 px-2.5 py-1.5 border border-slate-800">
                        <div className="text-[9.5px] text-slate-500">BASE CONF</div>
                        <div className="text-slate-100 font-semibold">
                          {activeFinding.score_breakdown.base_confidence.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded bg-slate-900/90 px-2.5 py-1.5 border border-slate-800">
                        <div className="text-[9.5px] text-slate-500">CWE PRIOR</div>
                        <div
                          className={
                            activeFinding.score_breakdown.cwe_delta >= 0
                              ? 'text-emerald-300 font-semibold'
                              : 'text-rose-300 font-semibold'
                          }
                        >
                          {activeFinding.score_breakdown.cwe_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.cwe_delta.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded bg-slate-900/90 px-2.5 py-1.5 border border-slate-800">
                        <div className="text-[9.5px] text-slate-500">TRUST BOUNDARY</div>
                        <div
                          className={
                            activeFinding.score_breakdown.boundary_delta >= 0
                              ? 'text-sky-300 font-semibold'
                              : 'text-rose-300 font-semibold'
                          }
                        >
                          {activeFinding.score_breakdown.boundary_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.boundary_delta.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded bg-slate-900/90 px-2.5 py-1.5 border border-slate-800">
                        <div className="text-[9.5px] text-slate-500">SEVERITY</div>
                        <div className="text-amber-300 font-semibold">
                          {activeFinding.score_breakdown.severity_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.severity_delta.toFixed(2)}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Auditor vs Cold-Start Falsifier Arena */}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="instrument-panel p-4 border-t-2 border-t-sky-400/70">
                  <div className="flex items-center gap-2 font-mono text-[10.5px] font-semibold tracking-wider text-sky-300 uppercase">
                    <Scale className="h-3.5 w-3.5" /> Tier-2 Deep Auditor Claim
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-200 whitespace-pre-wrap">
                    {activeFinding.root_cause}
                  </p>
                  {activeFinding.root_predicate && (
                    <div className="mt-3 rounded border border-slate-800 bg-[#050912] p-2.5 font-mono text-[10.5px] text-teal-200/90 break-words overflow-x-auto">
                      <div className="text-[9.5px] text-slate-500 uppercase mb-1">SemBisect Root Predicate</div>
                      {activeFinding.root_predicate}
                    </div>
                  )}
                </div>

                <div
                  className={`instrument-panel p-4 border-t-2 ${
                    activeFinding.falsify_verdict === 'SURVIVED'
                      ? 'border-t-emerald-400/80'
                      : activeFinding.falsify_verdict === 'KILLED_FP'
                      ? 'border-t-rose-400/80'
                      : 'border-t-amber-400/80'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="flex items-center gap-2 font-mono text-[10.5px] font-semibold tracking-wider text-amber-300 uppercase">
                      {activeFinding.falsify_verdict === 'KILLED_FP' ? (
                        <ShieldX className="h-3.5 w-3.5 text-rose-400" />
                      ) : (
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                      )}
                      Tier-3 Cold-Start Falsifier
                    </span>
                    <VerdictBadge verdict={activeFinding.falsify_verdict} />
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-200 whitespace-pre-wrap">
                    {activeFinding.falsify_reason || 'Pending independent zero-context falsification.'}
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                    <span className="rounded border border-slate-800 bg-[#050912] px-2 py-1 text-slate-300">
                      L2 Commit:{' '}
                      <span className="text-amber-300">
                        {activeFinding.intro_commit ? activeFinding.intro_commit.slice(0, 14) : 'LAZY / NOT RUN'}
                      </span>
                    </span>
                    <span className="rounded border border-slate-800 bg-[#050912] px-2 py-1 text-slate-300">
                      Upstream: <span className="text-sky-300">{activeFinding.upstream_status}</span>
                    </span>
                  </div>
                </div>
              </div>

              {/* Live Baseline Source Code Peek */}
              <CodeViewer snippet={detail?.source_snippet || null} verdict={activeFinding.falsify_verdict} />

              {/* Immutable Evidence Ledger */}
              {detail && detail.evidence.length > 0 && (
                <div className="instrument-panel p-4">
                  <div className="mb-2.5 flex items-center justify-between font-mono text-[11px] font-semibold tracking-wider text-slate-200 uppercase">
                    <span>Append-Only Evidence Ledger ({detail.evidence.length})</span>
                    <span className="text-[10px] text-slate-500">Zero Lossy Compression</span>
                  </div>
                  <div className="space-y-2 max-h-56 overflow-y-auto">
                    {detail.evidence.map((ev) => (
                      <div
                        key={ev.evidence_id}
                        className="rounded-lg border border-slate-800/80 bg-[#060a14] p-2.5 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-teal-300 font-semibold">{ev.evidence_type}</span>
                          <div className="flex items-center gap-2">
                            <span className="text-slate-500">{ev.raw_ref}</span>
                            {ev.worker_session && (
                              <button
                                onClick={() => onOpenTrace(ev.worker_session)}
                                className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-sky-300 hover:border-sky-400/50"
                              >
                                {ev.worker_session.slice(-8)} ↗
                              </button>
                            )}
                          </div>
                        </div>
                        <pre className="mt-1.5 overflow-x-auto text-[10.5px] text-slate-400 whitespace-pre-wrap">
                          {JSON.stringify(ev.structured_fact, null, 2).slice(0, 600)}
                        </pre>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
