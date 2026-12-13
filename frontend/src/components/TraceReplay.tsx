import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Cpu,
  Pause,
  Play,
  Search,
  TerminalSquare,
  Wrench,
} from 'lucide-react';
import { api, fmtDuration, fmtTokens, fmtUsd } from '../api';
import type { TraceDetail, TraceSummary } from '../types';

interface Props {
  ws: string;
  initialSessionId?: string | null;
}

export function TraceReplay({ ws, initialSessionId }: Props) {
  const [traces, setTraces] = useState<TraceSummary[]>([]);
  const [pattern, setPattern] = useState('ALL');
  const [q, setQ] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(initialSessionId || null);
  const [detail, setDetail] = useState<TraceDetail | null>(null);
  const [cursor, setCursor] = useState<number>(0);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    if (initialSessionId) setSelectedId(initialSessionId);
  }, [initialSessionId]);

  useEffect(() => {
    let alive = true;
    api
      .traces(ws, { pattern, q: q || undefined })
      .then((res) => {
        if (!alive) return;
        setTraces(res.traces);
        if (!selectedId && res.traces.length > 0) {
          setSelectedId(res.traces[0].session_id);
        }
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [ws, pattern, q]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let alive = true;
    setPlaying(false);
    api
      .traceDetail(ws, selectedId)
      .then((d) => {
        if (!alive) return;
        setDetail(d);
        setCursor(Math.max(0, d.events.length - 1));
      })
      .catch(() => {
        if (alive) setDetail(null);
      });
    return () => {
      alive = false;
    };
  }, [ws, selectedId]);

  useEffect(() => {
    if (!playing || !detail) return;
    if (cursor >= detail.events.length - 1) {
      setPlaying(false);
      return;
    }
    const id = window.setInterval(() => {
      setCursor((c) => {
        if (!detail || c >= detail.events.length - 1) {
          setPlaying(false);
          return c;
        }
        return c + 1;
      });
    }, 950);
    return () => window.clearInterval(id);
  }, [playing, detail, cursor]);

  const meterSeries = useMemo(() => {
    if (!detail) return [];
    let cumCost = 0;
    let cumTok = 0;
    return detail.events
      .map((ev, idx) => {
        if (ev.event === 'assistant_turn') {
          cumCost += Number(ev.cost_usd || 0);
          cumTok += Number(ev.input_tokens || 0) + Number(ev.output_tokens || 0);
        }
        return { idx, cumCost, cumTok, isTurn: ev.event === 'assistant_turn' };
      });
  }, [detail]);

  const visibleEvents = detail ? detail.events.slice(0, cursor + 1) : [];
  const maxCost = Math.max(0.0001, ...meterSeries.map((m) => m.cumCost));

  return (
    <div className="space-y-4">
      {/* Top Filter Bar */}
      <div className="instrument-panel flex flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'deep_audit', 'falsify', 'batch_triage', 'sem_bisect'] as const).map((p) => (
            <button
              key={p}
              onClick={() => setPattern(p)}
              className={`rounded-md border px-2.5 py-1 font-mono text-[10.5px] font-semibold transition ${
                pattern === p
                  ? 'border-teal-400/50 bg-teal-500/20 text-teal-200'
                  : 'border-slate-800 bg-[#060a14] text-slate-400 hover:text-slate-200'
              }`}
            >
              {p}
            </button>
          ))}
        </div>

        <div className="relative">
          <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter session, repo, file..."
            className="w-60 rounded-lg border border-slate-700/80 bg-[#060a14] py-1.5 pr-3 pl-8 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-teal-400/60"
          />
        </div>
      </div>

      {/* Split Observatory */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Session List */}
        <div className="instrument-panel xl:col-span-4 flex flex-col max-h-[760px] overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2.5 bg-[#080d1a]/80">
            <span className="font-mono text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Worker Sessions ({traces.length})
            </span>
            <span className="font-mono text-[10px] text-slate-500">JSONL</span>
          </div>
          <div className="divide-y divide-slate-800/70 overflow-y-auto flex-1">
            {traces.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-slate-500">
                No JSONL session logs in this workspace.
              </div>
            ) : (
              traces.map((t) => {
                const active = t.session_id === selectedId;
                const patColor =
                  t.pattern === 'falsify'
                    ? 'text-amber-300 bg-amber-500/15 border-amber-400/35'
                    : t.pattern === 'deep_audit'
                    ? 'text-teal-300 bg-teal-500/15 border-teal-400/35'
                    : 'text-sky-300 bg-sky-500/15 border-sky-400/35';
                return (
                  <button
                    key={t.session_id}
                    onClick={() => setSelectedId(t.session_id)}
                    className={`w-full px-3.5 py-3 text-left transition ${
                      active
                        ? 'bg-teal-500/12 border-l-2 border-l-teal-400'
                        : 'border-l-2 border-l-transparent hover:bg-slate-800/35'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${patColor}`}>
                        T{t.tier} · {t.pattern}
                      </span>
                      <span className="font-mono text-[10.5px] text-amber-300">{fmtUsd(t.cost_usd)}</span>
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[11px] font-medium text-slate-200">
                      {t.session_id}
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-slate-400">
                      <span>
                        {t.turns} turns · {t.tool_calls} tools · {fmtDuration(t.duration_s)}
                      </span>
                      <span className="text-teal-300/90">KV {(t.cache_hit_rate * 100).toFixed(0)}%</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Interactive Scrubber & Turn Timeline */}
        <div className="xl:col-span-8 space-y-4">
          {!detail ? (
            <div className="instrument-panel flex h-80 items-center justify-center font-mono text-xs text-slate-500">
              Select a JSONL worker session to scrub its reasoning &amp; tool trajectory.
            </div>
          ) : (
            <>
              {/* Playback Scrubber Console */}
              <div className="instrument-panel instrument-panel-reticle p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="font-mono text-xs font-bold text-slate-100">{detail.summary.session_id}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                      {detail.summary.model || 'LLM'} · {detail.summary.repo} · {detail.summary.turns} turns ·{' '}
                      {detail.summary.tool_calls} parallel tool calls · {fmtDuration(detail.summary.duration_s)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <span className="rounded border border-amber-400/35 bg-amber-500/12 px-2 py-1 text-amber-200">
                      {fmtUsd(detail.summary.cost_usd)}
                    </span>
                    <span className="rounded border border-teal-400/35 bg-teal-500/12 px-2 py-1 text-teal-200">
                      KV {(detail.summary.cache_hit_rate * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>

                {/* Scrubber Bar + Mini Meter Sparkline */}
                <div className="rounded-lg border border-slate-800/90 bg-[#050912] p-3 space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <button
                      onClick={() => {
                        setPlaying(false);
                        setCursor((c) => Math.max(0, c - 1));
                      }}
                      className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:border-teal-400/50 hover:text-teal-200"
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={() => {
                        if (cursor >= detail.events.length - 1) setCursor(0);
                        setPlaying((p) => !p);
                      }}
                      className="inline-flex items-center gap-1.5 rounded border border-teal-400/45 bg-teal-500/15 px-3 py-1.5 font-mono text-[10.5px] font-semibold text-teal-200 hover:bg-teal-500/25"
                    >
                      {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                      {playing ? 'PAUSE' : 'REPLAY'}
                    </button>
                    <button
                      onClick={() => {
                        setPlaying(false);
                        setCursor((c) => Math.min(detail.events.length - 1, c + 1));
                      }}
                      className="rounded border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:border-teal-400/50 hover:text-teal-200"
                    >
                      <ChevronRight className="h-3.5 w-3.5" />
                    </button>

                    <input
                      type="range"
                      min={0}
                      max={Math.max(0, detail.events.length - 1)}
                      value={cursor}
                      onChange={(e) => {
                        setPlaying(false);
                        setCursor(Number(e.target.value));
                      }}
                      className="flex-1 accent-teal-400 cursor-pointer"
                    />

                    <span className="w-24 text-right font-mono text-[11px] text-slate-300">
                      STEP {cursor + 1}/{detail.events.length}
                    </span>
                  </div>

                  {/* Live [METER] Cumulative Cost Curve */}
                  {meterSeries.length > 1 && (
                    <svg viewBox="0 0 600 44" className="h-11 w-full">
                      <polyline
                        fill="none"
                        stroke="#2dd4bf"
                        strokeWidth="1.8"
                        points={meterSeries
                          .map((m, i) => {
                            const x = (i / Math.max(1, meterSeries.length - 1)) * 590 + 5;
                            const y = 38 - (m.cumCost / maxCost) * 30;
                            return `${x.toFixed(1)},${y.toFixed(1)}`;
                          })
                          .join(' ')}
                      />
                      {(() => {
                        const cur = meterSeries[Math.min(cursor, meterSeries.length - 1)];
                        const cx = (cursor / Math.max(1, meterSeries.length - 1)) * 590 + 5;
                        const cy = 38 - (cur.cumCost / maxCost) * 30;
                        return (
                          <>
                            <line x1={cx} y1="2" x2={cx} y2="42" stroke="#fbbf24" strokeDasharray="3 3" strokeWidth="1" />
                            <circle cx={cx} cy={cy} r="4" fill="#fbbf24" stroke="#050912" strokeWidth="1.5" />
                          </>
                        );
                      })()}
                    </svg>
                  )}
                </div>
              </div>

              {/* Event Cards Stream */}
              <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
                {visibleEvents.map((ev) => {
                  if (ev.event === 'session_start') {
                    return (
                      <div
                        key={ev._idx}
                        className="rounded-lg border border-slate-800 bg-[#080e1c] px-3.5 py-2 font-mono text-[11px] text-slate-400 flex items-center justify-between"
                      >
                        <span className="text-teal-300 font-semibold">
                          ▶ SESSION_START · Tier {ev.tier} · {ev.pattern}
                        </span>
                        <span>native_tools={String(ev.native_tools)}</span>
                      </div>
                    );
                  }

                  if (ev.event === 'assistant_turn') {
                    const inT = Number(ev.input_tokens || 0);
                    const caT = Number(ev.cached_tokens || 0);
                    const outT = Number(ev.output_tokens || 0);
                    const cachePct = inT > 0 ? (100 * caT) / inT : 0;
                    return (
                      <div
                        key={ev._idx}
                        className="instrument-panel p-3.5 border-l-2 border-l-sky-400 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-sky-300">
                            <Cpu className="h-3.5 w-3.5" /> TURN {ev.turn} · {ev.model}
                          </span>
                          <div className="flex flex-wrap items-center gap-2 text-[10.5px]">
                            {Number(ev.native_tool_calls || 0) > 0 && (
                              <span className="rounded bg-teal-500/15 border border-teal-400/35 px-1.5 py-0.5 text-teal-200 font-semibold">
                                {ev.native_tool_calls}× PARALLEL TOOLS
                              </span>
                            )}
                            <span className="text-slate-400">
                              in {fmtTokens(inT)} (KV {cachePct.toFixed(0)}%) · out {fmtTokens(outT)}
                            </span>
                            <span className="text-amber-300 font-semibold">{fmtUsd(ev.cost_usd)}</span>
                          </div>
                        </div>
                        {ev.content && (
                          <details open={ev._idx === cursor}>
                            <summary className="cursor-pointer font-mono text-[10.5px] text-slate-400 hover:text-slate-200">
                              Model Response ({ev.content.length} chars)
                            </summary>
                            <pre className="mt-2 max-h-60 overflow-auto rounded border border-slate-800 bg-[#050811] p-2.5 font-mono text-[11px] leading-relaxed text-slate-200 whitespace-pre-wrap">
                              {ev.content}
                            </pre>
                          </details>
                        )}
                      </div>
                    );
                  }

                  if (ev.event === 'tool_result') {
                    return (
                      <div
                        key={ev._idx}
                        className="ml-5 rounded-lg border border-slate-800/90 bg-[#060b16] p-3 font-mono text-[11px] space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-teal-300">
                            <Wrench className="h-3 w-3" /> {ev.tool}
                          </span>
                          <span className="text-[10px] text-slate-500">
                            {JSON.stringify(ev.args || {}).slice(0, 120)}
                          </span>
                        </div>
                        {ev.result_preview && (
                          <pre className="max-h-40 overflow-auto rounded bg-[#04070e] p-2 text-[10.5px] text-slate-300/90 whitespace-pre-wrap">
                            {ev.result_preview}
                          </pre>
                        )}
                      </div>
                    );
                  }

                  if (ev.event === 'session_end') {
                    return (
                      <div
                        key={ev._idx}
                        className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 font-mono text-[11px] text-emerald-200 flex items-center justify-between"
                      >
                        <span className="inline-flex items-center gap-1.5 font-semibold">
                          <TerminalSquare className="h-3.5 w-3.5" /> SESSION_END · {ev.turns_used} turns ·{' '}
                          {ev.tool_calls_count} tools
                        </span>
                        <span className="font-bold">{fmtUsd(ev.total_cost_usd)}</span>
                      </div>
                    );
                  }

                  return null;
                })}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
