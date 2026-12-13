import React, { useEffect, useState } from 'react';
import {
  Archive,
  Download,
  GitCommitHorizontal,
  Play,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { AdvisoryCheckResult, FindingDetail, FindingItem, WorkspaceSummary } from '../types';
import { ArchetypePill, SeverityBadge, VerdictBadge } from './Badge';
import { CodeViewer } from './CodeViewer';

interface Props {
  ws: string;
  workspaces?: WorkspaceSummary[];
  onChangeWs?: (ws: string) => void;
  initialFindingId?: string | null;
  onOpenTrace?: (sessionId: string) => void;
  onLaunchBisect: (finding: FindingItem) => void;
  onApprovalEnqueued?: () => void;
}

export function FindingsWorkbench({
  ws,
  workspaces,
  onChangeWs,
  initialFindingId,
  onOpenTrace,
  onLaunchBisect,
  onApprovalEnqueued,
}: Props) {
  const { t } = useI18n();
  const [items, setItems] = useState<FindingItem[]>([]);
  const [verdict, setVerdict] = useState('ALL');
  const [sort, setSort] = useState('onsite');
  const [q, setQ] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(initialFindingId || null);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Operational action states
  const [refalsifying, setRefalsifying] = useState(false);
  const [advisoryRes, setAdvisoryRes] = useState<AdvisoryCheckResult | null>(null);
  const [checkingAdv, setCheckingAdv] = useState(false);
  const [actionToast, setActionToast] = useState<string | null>(null);

  // Queue approval inline form
  const [showEnqueue, setShowEnqueue] = useState(false);
  const [enqGameId, setEnqGameId] = useState(2);
  const [enqChallengeId, setEnqChallengeId] = useState(141);
  const [enqLevel, setEnqLevel] = useState<1 | 2 | 3>(1);
  const [enqAnswer, setEnqAnswer] = useState('');
  const [enqTrackId, setEnqTrackId] = useState('');

  useEffect(() => {
    if (initialFindingId) setSelectedId(initialFindingId);
  }, [initialFindingId]);

  const reloadFindings = () => {
    if (!ws) return;
    api
      .findings(ws, { verdict, sort, q: q || undefined })
      .then((res) => {
        setItems(res.findings);
        if (!selectedId && res.findings.length > 0) {
          setSelectedId(res.findings[0].finding_id);
        } else if (selectedId && !res.findings.some((f) => f.finding_id === selectedId) && res.findings.length > 0) {
          setSelectedId(res.findings[0].finding_id);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    reloadFindings();
  }, [ws, verdict, sort, q]);

  const reloadDetail = (fid: string) => {
    setLoadingDetail(true);
    setAdvisoryRes(null);
    setShowEnqueue(false);
    setActionToast(null);
    api
      .findingDetail(ws, fid)
      .then((d) => {
        setDetail(d);
        setEnqAnswer(`${d.finding.file_path}:${d.finding.trigger_line}`);
        setEnqTrackId(d.finding.platform_track || '');
      })
      .catch(() => setDetail(null))
      .finally(() => setLoadingDetail(false));
  };

  useEffect(() => {
    if (!selectedId || !ws) {
      setDetail(null);
      return;
    }
    reloadDetail(selectedId);
  }, [ws, selectedId]);

  const activeFinding = detail?.finding;

  const handleRefalsify = async () => {
    if (!activeFinding) return;
    setRefalsifying(true);
    setActionToast(null);
    try {
      const res = await api.refalsifyFinding(ws, activeFinding.finding_id);
      setActionToast(`Re-Falsify -> ${res.verdict} (conf=${res.confidence.toFixed(2)})`);
      reloadFindings();
      reloadDetail(activeFinding.finding_id);
    } catch (e) {
      setActionToast(`Error: ${String(e)}`);
    } finally {
      setRefalsifying(false);
    }
  };

  const handleAdvisoryCheck = async () => {
    if (!activeFinding) return;
    setCheckingAdv(true);
    try {
      const res = await api.advisoryCheck(ws, activeFinding.finding_id);
      setAdvisoryRes(res);
    } catch (e) {
      setActionToast(`Advisory check failed: ${String(e)}`);
    } finally {
      setCheckingAdv(false);
    }
  };

  const handleEnqueueSubmit = async () => {
    if (!activeFinding) return;
    try {
      const rec = await api.createApproval({
        ws_id: ws,
        finding_id: activeFinding.finding_id,
        game_id: enqGameId,
        challenge_id: enqChallengeId,
        level: enqLevel,
        answer: enqAnswer,
        track_id: enqTrackId || undefined,
      });
      setShowEnqueue(false);
      setActionToast(`Queued ${rec.approval_id} -> Contest Arena Approval Gate`);
      onApprovalEnqueued?.();
    } catch (e) {
      setActionToast(`Queue failed: ${String(e)}`);
    }
  };

  return (
    <div className="space-y-4">
      {/* Filter & Optional Workspace Scope Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-2">
          {workspaces && onChangeWs && (
            <select
              value={ws}
              onChange={(e) => onChangeWs(e.target.value)}
              className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs font-medium text-[#18181b]"
            >
              {workspaces.map((w) => (
                <option key={w.ws_id} value={w.ws_id}>
                  {w.ws_id} ({w.survived}✓)
                </option>
              ))}
            </select>
          )}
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
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#8c857b]" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={t('searchFindingPlaceholder')}
              className="w-52 rounded-md border border-[#d6d0c4] bg-[#faf8f4] py-1.5 pr-3 pl-8 font-mono text-xs text-[#18181b] outline-none focus:border-[#18181b] focus:bg-white"
            />
          </div>
          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs text-[#18181b]"
          >
            <option value="onsite">{t('sortOnsite')}</option>
            <option value="confidence">{t('sortConfidence')}</option>
            <option value="severity">{t('sortSeverity')}</option>
            <option value="recent">{t('sortRecent')}</option>
          </select>
        </div>
      </div>

      {/* Split Forensic & Action Workbench */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left List */}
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
                        S={Number(f.onsite_decayed_score ?? f.onsite_score ?? 0).toFixed(2)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Disposal Panel */}
        <div className="space-y-4 xl:col-span-7">
          {!activeFinding ? (
            <div className="studio-card flex h-72 items-center justify-center text-xs text-[#78716c]">
              {loadingDetail ? 'Loading...' : t('selectFindingHint')}
            </div>
          ) : (
            <>
              <div className="studio-card p-5 space-y-3.5">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <VerdictBadge verdict={activeFinding.falsify_verdict} />
                    <SeverityBadge severity={activeFinding.severity_est} />
                    <span className="rounded border border-[#ead2a2] bg-[#fdf4e3] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#9a5b13]">
                      {activeFinding.cwe_id || 'CWE-UNSET'}
                    </span>
                    {detail?.node && <ArchetypePill archetype={detail.node.archetype} />}
                  </div>
                  <h2 className="font-editorial text-xl font-bold text-[#18181b] leading-snug">
                    {activeFinding.title}
                  </h2>
                  <div className="font-mono text-xs text-[#1e40af] break-all">
                    {activeFinding.repo} :: {activeFinding.file_path}:{activeFinding.trigger_line}
                  </div>
                </div>

                {/* 5 Combat Disposal Buttons */}
                <div className="flex flex-wrap items-center gap-2 border-t border-[#ece8df] pt-3">
                  <button
                    onClick={handleRefalsify}
                    disabled={refalsifying}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${refalsifying ? 'animate-spin' : ''}`} />
                    {refalsifying ? t('btnRefalsifying') : t('btnRefalsify')}
                  </button>
                  <button
                    onClick={() => onLaunchBisect(activeFinding)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 text-xs font-medium text-[#18181b] hover:border-[#18181b]"
                  >
                    <GitCommitHorizontal className="h-3.5 w-3.5 text-[#9a5b13]" />
                    {t('btnBisect')}
                  </button>
                  <button
                    onClick={handleAdvisoryCheck}
                    disabled={checkingAdv}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 text-xs font-medium text-[#18181b] hover:border-[#18181b]"
                  >
                    <ShieldCheck className="h-3.5 w-3.5 text-[#157a54]" />
                    {t('btnAdvisory')}
                  </button>
                  <button
                    onClick={() => setShowEnqueue((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#ecc3b8] bg-[#fbece8] px-3 py-1.5 text-xs font-semibold text-[#a6341f] hover:bg-[#f6dfd9]"
                  >
                    <Send className="h-3.5 w-3.5" />
                    {t('btnQueueSubmit')}
                  </button>
                  <a
                    href={api.findingMarkdownUrl(ws, activeFinding.finding_id)}
                    download={`${activeFinding.finding_id}.md`}
                    className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#57534e] hover:text-[#18181b]"
                  >
                    <Download className="h-3.5 w-3.5" /> {t('btnExportMd')}
                  </a>
                  <a
                    href={api.findingBundleUrl(ws, activeFinding.finding_id)}
                    download={`OH_audit_${activeFinding.finding_id}.zip`}
                    className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#57534e] hover:text-[#18181b]"
                  >
                    <Archive className="h-3.5 w-3.5" /> {t('btnExportZip')}
                  </a>
                  {onOpenTrace && detail?.sessions && detail.sessions.length > 0 && (
                    <button
                      onClick={() => onOpenTrace(detail.sessions[0])}
                      className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-medium text-[#1e40af]"
                    >
                      <Play className="h-3 w-3" /> Trace
                    </button>
                  )}
                </div>

                {actionToast && (
                  <div className="rounded-md border border-[#b7dfc8] bg-[#e8f5ee] px-3 py-2 font-mono text-[11px] text-[#156a49]">
                    {actionToast}
                  </div>
                )}

                {/* Queue for Platform Approval Popover */}
                {showEnqueue && (
                  <div className="rounded-lg border border-[#ecc3b8] bg-[#fdf6f4] p-3.5 space-y-2.5 font-mono text-xs">
                    <div className="font-sans text-xs font-bold text-[#a6341f]">
                      {t('queueApprovalModalTitle')}
                    </div>
                    <div className="grid grid-cols-3 gap-2">
                      <label className="block">
                        <span className="text-[10px] text-[#78716c]">game_id</span>
                        <input
                          type="number"
                          value={enqGameId}
                          onChange={(e) => setEnqGameId(Number(e.target.value))}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1"
                        />
                      </label>
                      <label className="block">
                        <span className="text-[10px] text-[#78716c]">challenge_id</span>
                        <input
                          type="number"
                          value={enqChallengeId}
                          onChange={(e) => setEnqChallengeId(Number(e.target.value))}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1"
                        />
                      </label>
                      <label className="block">
                        <span className="text-[10px] text-[#78716c]">level</span>
                        <select
                          value={enqLevel}
                          onChange={(e) => {
                            const lv = Number(e.target.value) as 1 | 2 | 3;
                            setEnqLevel(lv);
                            if (lv === 1) setEnqAnswer(`${activeFinding.file_path}:${activeFinding.trigger_line}`);
                            if (lv === 2) setEnqAnswer(activeFinding.intro_commit || '');
                            if (lv === 3) setEnqAnswer(activeFinding.cwe_id || '');
                          }}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1"
                        >
                          <option value={1}>L1 Location</option>
                          <option value={2}>L2 Commit</option>
                          <option value={3}>L3 CWE</option>
                        </select>
                      </label>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <input
                        value={enqAnswer}
                        onChange={(e) => setEnqAnswer(e.target.value)}
                        placeholder="answer"
                        className="sm:col-span-2 rounded border border-[#d6d0c4] bg-white px-2 py-1"
                      />
                      {enqLevel > 1 && (
                        <input
                          value={enqTrackId}
                          onChange={(e) => setEnqTrackId(e.target.value)}
                          placeholder="trackId (required L2/L3)"
                          className="rounded border border-[#d6d0c4] bg-white px-2 py-1"
                        />
                      )}
                    </div>
                    <div className="flex justify-end gap-2">
                      <button
                        onClick={() => setShowEnqueue(false)}
                        className="rounded border border-[#d6d0c4] bg-white px-2.5 py-1 text-[11px]"
                      >
                        Cancel
                      </button>
                      <button
                        onClick={handleEnqueueSubmit}
                        className="rounded bg-[#b83b24] px-3 py-1 text-[11px] font-semibold text-white"
                      >
                        {t('confirmEnqueue')}
                      </button>
                    </div>
                  </div>
                )}

                {/* Advisory Dedup Check Inline Result */}
                {advisoryRes && (
                  <div
                    className={`rounded-lg border p-3 font-mono text-[11px] ${
                      advisoryRes.likely_duplicate_0day
                        ? 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                        : 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                    }`}
                  >
                    {!advisoryRes.mirror_configured ? (
                      <div>{advisoryRes.message}</div>
                    ) : advisoryRes.matches.length === 0 ? (
                      <div>
                        Clean: 0 overlapping advisories across {advisoryRes.advisories_indexed} indexed records.
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <div className="font-bold">
                          {advisoryRes.likely_duplicate_0day ? 'WARNING: Likely Duplicate 0day!' : 'Partial Matches:'}
                        </div>
                        {advisoryRes.matches.map((m) => (
                          <div key={m.cve_id}>
                            • {m.cve_id} (score={m.score}) — {m.title}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Auditor vs Falsifier Cards */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="studio-card border-t-2 border-t-[#1e40af] p-4">
                  <div className="text-xs font-semibold text-[#1e40af]">{t('auditorClaim')}</div>
                  <p className="mt-2 whitespace-pre-wrap text-xs leading-relaxed text-[#27272a]">
                    {activeFinding.root_cause}
                  </p>
                  {activeFinding.root_predicate && (
                    <div className="mt-3 break-words rounded border border-[#e6e2d8] bg-[#faf8f4] p-2.5 font-mono text-[10.5px] text-[#44403c]">
                      <div className="mb-1 text-[9.5px] font-semibold uppercase text-[#8c857b]">
                        {t('rootPredicate')}
                      </div>
                      {activeFinding.root_predicate}
                    </div>
                  )}
                </div>

                <div
                  className={`studio-card border-t-2 p-4 ${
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
                  <p className="mt-2 whitespace-pre-wrap text-xs leading-relaxed text-[#27272a]">
                    {activeFinding.falsify_reason || t('falsifierPending')}
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1 text-[#57534e]">
                      L2:{' '}
                      <strong className="text-[#9a5b13]">
                        {activeFinding.intro_commit ? activeFinding.intro_commit.slice(0, 14) : 'NOT RUN'}
                      </strong>
                    </span>
                    <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-2 py-1 text-[#57534e]">
                      Upstream: <strong className="text-[#18181b]">{activeFinding.upstream_status}</strong>
                    </span>
                  </div>
                </div>
              </div>

              {/* Baseline C/C++ Source */}
              <CodeViewer snippet={detail?.source_snippet || null} verdict={activeFinding.falsify_verdict} />

              {/* Evidence Ledger */}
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
                          <span className="text-[#78716c]">{ev.raw_ref}</span>
                        </div>
                        <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap text-[10.5px] text-[#57534e]">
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
