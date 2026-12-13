import React, { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Cpu, Pause, Play, Search, Wrench } from 'lucide-react';
import { api, fmtDuration, fmtTokens, fmtUsd } from '../api';
import { useI18n } from '../i18n';
import type { TraceDetail, TraceSummary } from '../types';

interface Props {
  ws: string;
  initialSessionId?: string | null;
}

export function TraceReplay({ ws, initialSessionId }: Props) {
  const { t } = useI18n();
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
    return detail.events.map((ev, idx) => {
      if (ev.event === 'assistant_turn') {
        cumCost += Number(ev.cost_usd || 0);
      }
      return { idx, cumCost };
    });
  }, [detail]);

  const visibleEvents = detail ? detail.events.slice(0, cursor + 1) : [];
  const maxCost = Math.max(0.0001, ...meterSeries.map((m) => m.cumCost));

  return (
    <div className="space-y-4">
      <div className="studio-card flex flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 font-mono text-[10.5px]">
          {(['ALL', 'deep_audit', 'falsify', 'batch_triage', 'sem_bisect'] as const).map((p) => (
            <button
              key={p}
              onClick={() => setPattern(p)}
              className={`rounded px-2.5 py-1 transition ${
                pattern === p
                  ? 'bg-white text-[#18181b] font-semibold shadow-2xs'
                  : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {p}
            </button>
          ))}
        </div>

        <div className="relative">
          <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#8c857b]" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('searchTracePlaceholder')}
            className="w-60 rounded-md border border-[#d6d0c4] bg-[#faf8f4] py-1.5 pr-3 pl-8 font-mono text-xs text-[#18181b] placeholder:text-[#a8a29e] outline-none focus:border-[#18181b] focus:bg-white"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Session List */}
        <div className="studio-card flex max-h-[760px] flex-col overflow-hidden xl:col-span-4">
          <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-semibold text-[#18181b]">
              {t('sessionsTitle')} ({traces.length})
            </span>
            <span className="font-mono text-[10px] text-[#8c857b]">JSONL</span>
          </div>
          <div className="flex-1 divide-y divide-[#ece8df] overflow-y-auto">
            {traces.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#78716c]">{t('noTraces')}</div>
            ) : (
              traces.map((tr) => {
                const active = tr.session_id === selectedId;
                const patColor =
                  tr.pattern === 'falsify'
                    ? 'bg-[#fdf4e3] text-[#945611] border-[#ecd5a7]'
                    : tr.pattern === 'deep_audit'
                    ? 'bg-[#eef2fb] text-[#1e40af] border-[#c7d4f2]'
                    : 'bg-[#f1efe9] text-[#57534e] border-[#dcd7cb]';
                return (
                  <button
                    key={tr.session_id}
                    onClick={() => setSelectedId(tr.session_id)}
                    className={`w-full px-3.5 py-3 text-left transition ${
                      active
                        ? 'bg-[#faf6ef] border-l-2 border-l-[#b83b24]'
                        : 'border-l-2 border-l-transparent hover:bg-[#faf8f4]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${patColor}`}>
                        T{tr.tier} · {tr.pattern}
                      </span>
                      <span className="font-mono text-[10.5px] font-semibold text-[#9a5b13]">{fmtUsd(tr.cost_usd)}</span>
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[11px] font-medium text-[#18181b]">
                      {tr.session_id}
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-[#78716c]">
                      <span>
                        {tr.turns}T · {tr.tool_calls} tools · {fmtDuration(tr.duration_s)}
                      </span>
                      <span className="text-[#157a54]">KV {(tr.cache_hit_rate * 100).toFixed(0)}%</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Scrubber & Events */}
        <div className="space-y-4 xl:col-span-8">
          {!detail ? (
            <div className="studio-card flex h-72 items-center justify-center text-xs text-[#78716c]">
              {t('selectTraceHint')}
            </div>
          ) : (
            <>
              <div className="studio-card p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="font-mono text-xs font-bold text-[#18181b]">{detail.summary.session_id}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#78716c]">
                      {detail.summary.model || 'LLM'} · {detail.summary.repo} · {detail.summary.turns} turns ·{' '}
                      {detail.summary.tool_calls} tools · {fmtDuration(detail.summary.duration_s)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <span className="rounded border border-[#ead2a2] bg-[#fdf4e3] px-2 py-0.5 font-semibold text-[#9a5b13]">
                      {fmtUsd(detail.summary.cost_usd)}
                    </span>
                    <span className="rounded border border-[#b7dfc8] bg-[#e8f5ee] px-2 py-0.5 font-semibold text-[#156a49]">
                      KV {(detail.summary.cache_hit_rate * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>

                {/* Scrubber */}
                <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3 space-y-2">
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => {
                        setPlaying(false);
                        setCursor((c) => Math.max(0, c - 1));
                      }}
                      className="rounded border border-[#d6d0c4] bg-white p-1.5 text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={() => {
                        if (cursor >= detail.events.length - 1) setCursor(0);
                        setPlaying((p) => !p);
                      }}
                      className="inline-flex items-center gap-1.5 rounded bg-[#18181b] px-3 py-1.5 text-[11px] font-semibold text-[#faf8f4] hover:bg-[#2c2a27]"
                    >
                      {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                      {playing ? t('btnPause') : t('btnReplayAuto')}
                    </button>
                    <button
                      onClick={() => {
                        setPlaying(false);
                        setCursor((c) => Math.min(detail.events.length - 1, c + 1));
                      }}
                      className="rounded border border-[#d6d0c4] bg-white p-1.5 text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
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
                      className="flex-1 accent-[#b83b24] cursor-pointer"
                    />

                    <span className="w-24 text-right font-mono text-[11px] text-[#57534e]">
                      {t('stepLabel')} {cursor + 1}/{detail.events.length}
                    </span>
                  </div>

                  {meterSeries.length > 1 && (
                    <svg viewBox="0 0 600 40" className="h-10 w-full">
                      <polyline
                        fill="none"
                        stroke="#1e40af"
                        strokeWidth="1.6"
                        points={meterSeries
                          .map((m, i) => {
                            const x = (i / Math.max(1, meterSeries.length - 1)) * 590 + 5;
                            const y = 35 - (m.cumCost / maxCost) * 28;
                            return `${x.toFixed(1)},${y.toFixed(1)}`;
                          })
                          .join(' ')}
                      />
                      {(() => {
                        const cur = meterSeries[Math.min(cursor, meterSeries.length - 1)];
                        const cx = (cursor / Math.max(1, meterSeries.length - 1)) * 590 + 5;
                        const cy = 35 - (cur.cumCost / maxCost) * 28;
                        return (
                          <>
                            <line x1={cx} y1="2" x2={cx} y2="38" stroke="#b83b24" strokeDasharray="3 2" strokeWidth="1" />
                            <circle cx={cx} cy={cy} r="3.8" fill="#b83b24" stroke="#ffffff" strokeWidth="1.5" />
                          </>
                        );
                      })()}
                    </svg>
                  )}
                </div>
              </div>

              {/* Event Cards */}
              <div className="max-h-[540px] space-y-2.5 overflow-y-auto pr-1">
                {visibleEvents.map((ev) => {
                  if (ev.event === 'session_start') {
                    return (
                      <div
                        key={ev._idx}
                        className="flex items-center justify-between rounded-md border border-[#e2ddd3] bg-[#faf8f4] px-3.5 py-2 font-mono text-[11px] text-[#57534e]"
                      >
                        <span className="font-semibold text-[#18181b]">
                          SESSION_START · Tier {ev.tier} · {ev.pattern}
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
                      <div key={ev._idx} className="studio-card border-l-2 border-l-[#1e40af] p-3.5 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-[#1e40af]">
                            <Cpu className="h-3.5 w-3.5" /> TURN {ev.turn} · {ev.model}
                          </span>
                          <div className="flex flex-wrap items-center gap-2 text-[10.5px]">
                            {Number(ev.native_tool_calls || 0) > 0 && (
                              <span className="rounded border border-[#c7d4f2] bg-[#eef2fb] px-1.5 py-0.5 font-semibold text-[#1e40af]">
                                {ev.native_tool_calls}× {t('parallelTools')}
                              </span>
                            )}
                            <span className="text-[#78716c]">
                              in {fmtTokens(inT)} (KV {cachePct.toFixed(0)}%) · out {fmtTokens(outT)}
                            </span>
                            <span className="font-semibold text-[#9a5b13]">{fmtUsd(ev.cost_usd)}</span>
                          </div>
                        </div>
                        {ev.content && (
                          <details open={ev._idx === cursor}>
                            <summary className="cursor-pointer font-mono text-[10.5px] text-[#78716c] hover:text-[#18181b]">
                              {t('modelResponse')} ({ev.content.length} {t('chars')})
                            </summary>
                            <pre className="mt-2 max-h-60 overflow-auto rounded-md border border-[#2e2c28] bg-[#1b1a18] p-3 font-mono text-[11px] leading-relaxed text-[#ece8df] whitespace-pre-wrap">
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
                        className="ml-5 rounded-md border border-[#e2ddd3] bg-[#faf8f4] p-3 font-mono text-[11px] space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-semibold text-[#18181b]">
                            <Wrench className="h-3 w-3 text-[#b83b24]" /> {ev.tool}
                          </span>
                          <span className="text-[10px] text-[#78716c] break-all">
                            {JSON.stringify(ev.args || {}).slice(0, 120)}
                          </span>
                        </div>
                        {ev.result_preview && (
                          <pre className="max-h-40 overflow-auto rounded border border-[#2e2c28] bg-[#1b1a18] p-2.5 text-[10.5px] text-[#e5e0d6] whitespace-pre-wrap">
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
                        className="flex items-center justify-between rounded-md border border-[#b7dfc8] bg-[#e8f5ee] px-3.5 py-2 font-mono text-[11px] text-[#156a49]"
                      >
                        <span className="font-semibold">
                          SESSION_END · {ev.turns_used} turns · {ev.tool_calls_count} tools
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
