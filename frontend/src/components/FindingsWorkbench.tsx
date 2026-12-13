import React, { useEffect, useState } from 'react';
import { Download, GitCommitHorizontal, Play, Search } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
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
  const { t } = useI18n();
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
      {/* Filter Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 font-mono text-[10.5px]">
          {(['ALL', 'SURVIVED', 'KILLED_FP', 'NEEDS_CONTEXT', 'PENDING'] as const).map((v) => (
            <button
              key={v}
              onClick={() => setVerdict(v)}
              className={`rounded px-2.5 py-1 transition ${
                verdict === v
                  ? 'bg-white text-[#18181b] font-semibold shadow-2xs'
                  : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {v}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#8c857b]" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={t('searchFindingPlaceholder')}
              className="w-56 rounded-md border border-[#d6d0c4] bg-[#faf8f4] py-1.5 pr-3 pl-8 font-mono text-xs text-[#18181b] placeholder:text-[#a8a29e] outline-none focus:border-[#18181b] focus:bg-white"
            />
          </div>
          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs text-[#18181b] outline-none focus:border-[#18181b]"
          >
            <option value="onsite">{t('sortOnsite')}</option>
            <option value="confidence">{t('sortConfidence')}</option>
            <option value="severity">{t('sortSeverity')}</option>
            <option value="recent">{t('sortRecent')}</option>
          </select>
        </div>
      </div>

      {/* Split Forensic Workbench */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left Ranked List */}
        <div className="studio-card flex max-h-[760px] flex-col overflow-hidden xl:col-span-5">
          <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-semibold text-[#18181b]">
              {t('groundedFindings')} ({items.length})
            </span>
            <span className="font-mono text-[10.5px] text-[#78716c]">{t('softDecayHint')}</span>
          </div>
          <div className="flex-1 divide-y divide-[#ece8df] overflow-y-auto">
            {items.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#78716c]">{t('noMatchingFindings')}</div>
            ) : (
              items.map((f) => {
                const selected = f.finding_id === selectedId;
                return (
                  <button
                    key={f.finding_id}
                    onClick={() => setSelectedId(f.finding_id)}
                    className={`w-full px-4 py-3 text-left transition ${
                      selected
                        ? 'bg-[#faf6ef] border-l-2 border-l-[#b83b24]'
                        : 'border-l-2 border-l-transparent hover:bg-[#faf8f4]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {f.onsite_rank && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                              f.onsite_rank === 1
                                ? 'border-[#b83b24]/40 bg-[#fbece8] text-[#b83b24]'
                                : f.onsite_rank <= 3
                                ? 'border-[#dcd7cb] bg-[#f4f2ec] text-[#18181b]'
                                : 'border-[#e6e2d8] bg-white text-[#78716c]'
                            }`}
                          >
                            #{f.onsite_rank}
                          </span>
                        )}
                        <SeverityBadge severity={f.severity_est} />
                        <span className="font-mono text-[10.5px] font-semibold text-[#9a5b13]">
                          {f.cwe_id || 'CWE-?'}
                        </span>
                      </div>
                      <VerdictBadge verdict={f.falsify_verdict} />
                    </div>
                    <div className="mt-1.5 line-clamp-2 text-[13px] font-semibold text-[#18181b] leading-snug">
                      {f.title}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10.5px] text-[#78716c]">
                      <span className="truncate">
                        {f.file_path}:{f.trigger_line}
                      </span>
                      <span className="shrink-0 font-semibold text-[#18181b]">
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

        {/* Right Forensic Detail */}
        <div className="space-y-4 xl:col-span-7">
          {!activeFinding ? (
            <div className="studio-card flex h-72 items-center justify-center text-xs text-[#78716c]">
              {loadingDetail ? 'Loading...' : t('selectFindingHint')}
            </div>
          ) : (
            <>
              <div className="studio-card p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <VerdictBadge verdict={activeFinding.falsify_verdict} />
                      <SeverityBadge severity={activeFinding.severity_est} />
                      <span className="rounded border border-[#ead2a2] bg-[#fdf4e3] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#9a5b13]">
                        {activeFinding.cwe_id || 'CWE-UNSET'}
                      </span>
                      {detail?.node && <ArchetypePill archetype={detail.node.archetype} />}
                      {activeFinding.platform_track && (
                        <span className="rounded border border-[#b7dfc8] bg-[#e8f5ee] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#156a49]">
                          TRACK {activeFinding.platform_track}
                        </span>
                      )}
                    </div>
                    <h2 className="font-editorial text-xl font-bold text-[#18181b] leading-snug">
                      {activeFinding.title}
                    </h2>
                    <div className="font-mono text-xs text-[#1e40af] break-all">
                      {activeFinding.repo} :: {activeFinding.file_path}:{activeFinding.trigger_line}
                    </div>
                  </div>
                </div>

                {/* Action Strip */}
                <div className="flex flex-wrap items-center gap-2 border-t border-[#ece8df] pt-3">
                  <button
                    onClick={() => onLaunchBisect(activeFinding)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#18181b] bg-[#18181b] px-3 py-1.5 text-xs font-medium text-[#faf8f4] hover:bg-[#2c2a27] transition"
                  >
                    <GitCommitHorizontal className="h-3.5 w-3.5" />
                    {t('btnBisect')}
                  </button>
                  {detail?.sessions && detail.sessions.length > 0 && (
                    <button
                      onClick={() => onOpenTrace(detail.sessions[0])}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 text-xs font-medium text-[#18181b] hover:bg-[#faf8f4] transition"
                    >
                      <Play className="h-3.5 w-3.5 text-[#1e40af]" />
                      {t('btnReplay')}
                    </button>
                  )}
                  <a
                    href={api.findingMarkdownUrl(ws, activeFinding.finding_id)}
                    download={`${activeFinding.finding_id}.md`}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 text-xs font-medium text-[#18181b] hover:bg-[#faf8f4] transition"
                  >
                    <Download className="h-3.5 w-3.5 text-[#57534e]" />
                    {t('btnExportMd')}
                  </a>
                </div>

                {/* Onsite Score Decomposition */}
                {activeFinding.score_breakdown && (
                  <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                    <div className="mb-2 flex items-center justify-between text-[11px]">
                      <span className="font-medium text-[#57534e]">{t('scoreBreakdownTitle')}</span>
                      <span className="font-mono font-bold text-[#18181b]">
                        TOTAL = {activeFinding.score_breakdown.total.toFixed(4)}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2 font-mono text-xs sm:grid-cols-4">
                      <div className="rounded border border-[#e6e2d8] bg-white px-2.5 py-1.5">
                        <div className="text-[10px] text-[#8c857b]">{t('baseConf')}</div>
                        <div className="font-semibold text-[#18181b]">
                          {activeFinding.score_breakdown.base_confidence.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded border border-[#e6e2d8] bg-white px-2.5 py-1.5">
                        <div className="text-[10px] text-[#8c857b]">{t('cwePrior')}</div>
                        <div
                          className={
                            activeFinding.score_breakdown.cwe_delta >= 0
                              ? 'font-semibold text-[#157a54]'
                              : 'font-semibold text-[#b83b24]'
                          }
                        >
                          {activeFinding.score_breakdown.cwe_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.cwe_delta.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded border border-[#e6e2d8] bg-white px-2.5 py-1.5">
                        <div className="text-[10px] text-[#8c857b]">{t('trustBoundary')}</div>
                        <div
                          className={
                            activeFinding.score_breakdown.boundary_delta >= 0
                              ? 'font-semibold text-[#1e40af]'
                              : 'font-semibold text-[#b83b24]'
                          }
                        >
                          {activeFinding.score_breakdown.boundary_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.boundary_delta.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded border border-[#e6e2d8] bg-white px-2.5 py-1.5">
                        <div className="text-[10px] text-[#8c857b]">{t('severityBonus')}</div>
                        <div className="font-semibold text-[#9a5b13]">
                          {activeFinding.score_breakdown.severity_delta >= 0 ? '+' : ''}
                          {activeFinding.score_breakdown.severity_delta.toFixed(2)}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Auditor Claim vs Cold-Start Falsifier Review */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="studio-card p-4 border-t-2 border-t-[#1e40af]">
                  <div className="text-xs font-semibold text-[#1e40af]">{t('auditorClaim')}</div>
                  <p className="mt-2 text-xs leading-relaxed text-[#27272a] whitespace-pre-wrap">
                    {activeFinding.root_cause}
                  </p>
                  {activeFinding.root_predicate && (
                    <div className="mt-3 rounded border border-[#e6e2d8] bg-[#faf8f4] p-2.5 font-mono text-[10.5px] text-[#44403c] break-words">
                      <div className="mb-1 text-[9.5px] font-semibold uppercase text-[#8c857b]">
                        {t('rootPredicate')}
                      </div>
                      {activeFinding.root_predicate}
                    </div>
                  )}
                </div>

                <div
                  className={`studio-card p-4 border-t-2 ${
                    activeFinding.falsify_verdict === 'SURVIVED'
                      ? 'border-t-[#157a54]'
                      : activeFinding.falsify_verdict === 'KILLED_FP'
                      ? 'border-t-[#b83b24]'
                      : 'border-t-[#9a5b13]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[#18181b]">{t('falsifierReview')}</span>
                    <VerdictBadge verdict={activeFinding.falsify_verdict} />
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-[#27272a] whitespace-pre-wrap">
                    {activeFinding.falsify_reason || t('falsifierPending')}
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1 text-[#57534e]">
                      L2:{' '}
                      <strong className="text-[#9a5b13]">
                        {activeFinding.intro_commit ? activeFinding.intro_commit.slice(0, 14) : 'LAZY'}
                      </strong>
                    </span>
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1 text-[#57534e]">
                      Upstream: <strong className="text-[#18181b]">{activeFinding.upstream_status}</strong>
                    </span>
                  </div>
                </div>
              </div>

              {/* Live C/C++ Baseline Code Viewer */}
              <CodeViewer snippet={detail?.source_snippet || null} verdict={activeFinding.falsify_verdict} />

              {/* Immutable Evidence Ledger */}
              {detail && detail.evidence.length > 0 && (
                <div className="studio-card p-4">
                  <div className="mb-2.5 flex items-center justify-between">
                    <span className="text-xs font-semibold text-[#18181b]">
                      {t('evidenceLedgerTitle')} ({detail.evidence.length})
                    </span>
                    <span className="font-mono text-[10.5px] text-[#8c857b]">{t('noCompressionHint')}</span>
                  </div>
                  <div className="max-h-56 space-y-2 overflow-y-auto">
                    {detail.evidence.map((ev) => (
                      <div
                        key={ev.evidence_id}
                        className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-2.5 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#18181b]">{ev.evidence_type}</span>
                          <div className="flex items-center gap-2">
                            <span className="text-[#78716c]">{ev.raw_ref}</span>
                            {ev.worker_session && (
                              <button
                                onClick={() => onOpenTrace(ev.worker_session)}
                                className="rounded border border-[#d6d0c4] bg-white px-1.5 py-0.5 text-[10px] text-[#1e40af] hover:border-[#1e40af]"
                              >
                                {ev.worker_session.slice(-8)} ↗
                              </button>
                            )}
                          </div>
                        </div>
                        <pre className="mt-1.5 overflow-x-auto text-[10.5px] text-[#57534e] whitespace-pre-wrap">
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
