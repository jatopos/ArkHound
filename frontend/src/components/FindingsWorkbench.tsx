import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Archive,
  Check,
  ChevronDown,
  Copy,
  Download,
  FileCode2,
  FolderGit2,
  GitCommitHorizontal,
  Languages,
  Layers,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type {
  AdvisoryCheckResult,
  CombatTask,
  FindingDetail,
  FindingItem,
  WorkspaceSummary,
  ZhFindingTranslation,
} from '../types';
import { CodeViewer } from './CodeViewer';

interface Props {
  ws: string;
  workspaces?: WorkspaceSummary[];
  tasks?: CombatTask[];
  onChangeWs?: (ws: string) => void;
  initialFindingId?: string | null;
  onOpenTrace?: (sessionId: string) => void;
  onLaunchBisect: (finding: FindingItem) => void;
  onApprovalEnqueued?: () => void;
}

interface PickerTaskOption {
  seq_no?: number;
  ws_id: string;
  title: string;
  repo: string;
  shortId: string;
  timeLabel: string;
  updatedAt: number;
  survived: number;
  findings: number;
  status: string;
  archived: boolean;
}

function formatShortTime(ts: number): string {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  return `${mm}-${dd} ${hh}:${mi}`;
}

function cleanTaskTitle(rawTitle: string, fallbackRepo: string): string {
  const cleaned = (rawTitle || '')
    .replace(/^(Dry-Run|Compete|Audit|0day|Nday)\s*[·:|-]?\s*/i, '')
    .trim();
  return cleaned || fallbackRepo;
}

function parseWsFallback(wsId: string): { repo: string; shortId: string; timeHint: string } {
  const m = wsId.match(/^task_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})\d{2}_(.+)_([a-f0-9]{6})$/i);
  if (m) {
    return {
      repo: m[6],
      shortId: m[7],
      timeHint: `${m[2]}-${m[3]} ${m[4]}:${m[5]}`,
    };
  }
  return {
    repo: wsId,
    shortId: wsId.slice(-6),
    timeHint: '',
  };
}

function verdictMeta(v: string, isZh: boolean): { label: string; cls: string } {
  if (v === 'SURVIVED') {
    return {
      label: isZh ? '存活待交付' : 'SURVIVED',
      cls: 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]',
    };
  }
  if (v === 'KILLED_FP') {
    return {
      label: isZh ? '已拦截误报' : 'KILLED_FP',
      cls: 'border-[#dcd7cb] bg-[#f4f2ec] text-[#78716c]',
    };
  }
  if (v === 'NEEDS_CONTEXT') {
    return {
      label: isZh ? '上下文不足' : 'NEEDS_CONTEXT',
      cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]',
    };
  }
  return {
    label: isZh ? '待反证核验' : 'PENDING',
    cls: 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]',
  };
}

function severityMeta(sev: string, isZh: boolean): { label: string; cls: string } {
  const u = (sev || 'MEDIUM').toUpperCase();
  if (u === 'CRITICAL') {
    return { label: isZh ? '严重' : 'CRITICAL', cls: 'border-[#ecc3b8] bg-[#fbece8] text-[#991b1b]' };
  }
  if (u === 'HIGH') {
    return { label: isZh ? '高危' : 'HIGH', cls: 'border-[#ecc3b8] bg-[#fdf5f3] text-[#b83b24]' };
  }
  if (u === 'MEDIUM') {
    return { label: isZh ? '中危' : 'MEDIUM', cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]' };
  }
  return { label: isZh ? '低危' : 'LOW', cls: 'border-[#dcd7cb] bg-[#f4f2ec] text-[#57534e]' };
}

function parseCapabilityEdge(raw: unknown): { requires?: string; grants?: string } | null {
  if (!raw) return null;
  if (typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    return {
      requires: obj.requires ? String(obj.requires) : undefined,
      grants: obj.grants ? String(obj.grants) : undefined,
    };
  }
  if (typeof raw === 'string') {
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === 'object') {
        return {
          requires: obj.requires ? String(obj.requires) : undefined,
          grants: obj.grants ? String(obj.grants) : undefined,
        };
      }
    } catch {
      return { grants: raw };
    }
  }
  return null;
}

export function FindingsWorkbench({
  ws,
  workspaces,
  tasks,
  onChangeWs,
  initialFindingId,
  onOpenTrace,
  onLaunchBisect,
  onApprovalEnqueued,
}: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';

  const [items, setItems] = useState<FindingItem[]>([]);
  const [verdict, setVerdict] = useState('SURVIVED');
  const [sort, setSort] = useState('onsite');
  const [repoFilter, setRepoFilter] = useState('');
  const [q, setQ] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(initialFindingId || null);
  const [selectedWs, setSelectedWs] = useState<string>(ws !== '__ALL__' ? ws : '');
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Clean Task Picker Popover states
  const [pickerOpen, setPickerOpen] = useState(false);
  const [pickerQuery, setPickerQuery] = useState('');
  const [pickerRepo, setPickerRepo] = useState('');
  const [onlyWithFindings, setOnlyWithFindings] = useState(true);
  const pickerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!pickerOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (pickerRef.current && !pickerRef.current.contains(e.target as Node)) {
        setPickerOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [pickerOpen]);

  const pickerOptions = useMemo<PickerTaskOption[]>(() => {
    const taskByWs = new Map<string, CombatTask>();
    for (const tk of tasks || []) {
      if (tk.ws_id && !taskByWs.has(tk.ws_id)) {
        taskByWs.set(tk.ws_id, tk);
      }
    }
    return (workspaces || [])
      .map((w) => {
        const tk = taskByWs.get(w.ws_id);
        const fb = parseWsFallback(w.ws_id);
        const repo = (w.repos && w.repos[0]) || tk?.repo || fb.repo;
        const title = tk?.title ? cleanTaskTitle(tk.title, repo) : repo;
        const updatedAt = w.updated_at || tk?.created_at || 0;
        return {
          seq_no: tk?.seq_no,
          ws_id: w.ws_id,
          title,
          repo,
          shortId: tk?.task_id ? tk.task_id.replace(/^TSK-/, '') : fb.shortId,
          timeLabel: formatShortTime(updatedAt) || fb.timeHint,
          updatedAt,
          survived: w.survived || 0,
          findings: w.findings || 0,
          status: tk?.status || 'completed',
          archived: Boolean(tk?.archived),
        };
      })
      .sort((a, b) => {
        // Active with findings first, then newest
        const scoreA = (a.archived ? -2 : 0) + (a.survived > 0 ? 2 : a.findings > 0 ? 1 : 0);
        const scoreB = (b.archived ? -2 : 0) + (b.survived > 0 ? 2 : b.findings > 0 ? 1 : 0);
        if (scoreA !== scoreB) return scoreB - scoreA;
        return b.updatedAt - a.updatedAt;
      });
  }, [workspaces, tasks]);

  const pickerRepos = useMemo(() => {
    const set = new Set<string>();
    for (const opt of pickerOptions) {
      if (opt.repo && (!onlyWithFindings || opt.survived > 0 || opt.findings > 0)) {
        set.add(opt.repo);
      }
    }
    return Array.from(set).sort();
  }, [pickerOptions, onlyWithFindings]);

  const filteredPickerOptions = useMemo(() => {
    const kw = pickerQuery.trim().toLowerCase();
    return pickerOptions.filter((opt) => {
      if (onlyWithFindings && opt.survived === 0 && opt.ws_id !== ws) return false;
      if (onlyWithFindings && opt.archived && opt.ws_id !== ws) return false;
      if (pickerRepo && opt.repo !== pickerRepo) return false;
      if (kw) {
        const seqStr = opt.seq_no != null ? `#${opt.seq_no} ${opt.seq_no}` : '';
        const hay = `${seqStr} ${opt.title} ${opt.repo} ${opt.shortId} ${opt.ws_id}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }, [pickerOptions, onlyWithFindings, pickerRepo, pickerQuery, ws]);

  const hiddenEmptyCount = useMemo(
    () => pickerOptions.filter((opt) => opt.survived === 0 || opt.archived).length,
    [pickerOptions]
  );

  const totalSurvivedAll = useMemo(
    () => pickerOptions.reduce((acc, opt) => acc + (opt.archived ? 0 : opt.survived), 0),
    [pickerOptions]
  );

  const activePickerOption = useMemo(
    () => pickerOptions.find((o) => o.ws_id === ws) || null,
    [pickerOptions, ws]
  );

  const allDistinctRepos = useMemo(() => {
    const set = new Set<string>();
    for (const opt of pickerOptions) {
      if (opt.repo && opt.survived > 0) set.add(opt.repo);
    }
    return Array.from(set).sort();
  }, [pickerOptions]);

  // Operational action states
  const [refalsifying, setRefalsifying] = useState(false);
  const [advisoryRes, setAdvisoryRes] = useState<AdvisoryCheckResult | null>(null);
  const [checkingAdv, setCheckingAdv] = useState(false);
  const [actionToast, setActionToast] = useState<{ ok: boolean; text: string } | null>(null);

  // Automatic Chinese localization cache for historical English findings
  const [zhMap, setZhMap] = useState<Record<string, ZhFindingTranslation>>({});
  const [translatingIds, setTranslatingIds] = useState<Record<string, boolean>>({});
  const [batchTranslating, setBatchTranslating] = useState(false);
  const [showOriginal, setShowOriginal] = useState(false);
  const autoRequestedRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    setZhMap({});
    setTranslatingIds({});
    setShowOriginal(false);
    autoRequestedRef.current.clear();
    if (ws !== '__ALL__') {
      setSelectedWs(ws);
      setRepoFilter('');
    }
  }, [ws]);

  // Queue approval inline form
  const [showEnqueue, setShowEnqueue] = useState(false);
  const [enqGameId, setEnqGameId] = useState(2);
  const [enqChallengeId, setEnqChallengeId] = useState(141);
  const [enqLevel, setEnqLevel] = useState<1 | 2 | 3>(1);
  const [enqAnswer, setEnqAnswer] = useState('');
  const [enqTrackId, setEnqTrackId] = useState('');

  useEffect(() => {
    if (initialFindingId) {
      setVerdict('ALL');
      setSelectedId(initialFindingId);
    }
  }, [initialFindingId]);

  const reloadFindings = () => {
    if (!ws) return;
    api
      .findings(ws, {
        verdict,
        sort,
        repo: ws === '__ALL__' && repoFilter ? repoFilter : undefined,
        q: q || undefined,
      })
      .then((res) => {
        setItems(res.findings);
        const seeded: Record<string, ZhFindingTranslation> = {};
        for (const f of res.findings) {
          if (f.zh_translation) {
            seeded[f.finding_id] = f.zh_translation;
          }
        }
        if (Object.keys(seeded).length > 0) {
          setZhMap((prev) => ({ ...seeded, ...prev }));
        }
        if (!selectedId && res.findings.length > 0) {
          setSelectedId(res.findings[0].finding_id);
          setSelectedWs(res.findings[0].ws_id || (ws !== '__ALL__' ? ws : ''));
        } else if (
          selectedId &&
          !res.findings.some((f) => f.finding_id === selectedId) &&
          res.findings.length > 0
        ) {
          setSelectedId(res.findings[0].finding_id);
          setSelectedWs(res.findings[0].ws_id || (ws !== '__ALL__' ? ws : ''));
        } else if (res.findings.length === 0) {
          setSelectedId(null);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    reloadFindings();
  }, [ws, verdict, sort, repoFilter, q]);

  const effectiveWs =
    (detail?.ws_id && detail.finding.finding_id === selectedId ? detail.ws_id : '') ||
    selectedWs ||
    (ws !== '__ALL__' ? ws : '');

  const reloadDetail = (targetWs: string, fid: string) => {
    if (!targetWs) return;
    setLoadingDetail(true);
    setAdvisoryRes(null);
    setShowEnqueue(false);
    setActionToast(null);
    api
      .findingDetail(targetWs, fid)
      .then((d) => {
        setDetail(d);
        if (d.finding.zh_translation) {
          setZhMap((prev) => ({ ...prev, [d.finding.finding_id]: d.finding.zh_translation! }));
        }
        setEnqAnswer(`${d.finding.file_path}:${d.finding.trigger_line}`);
        setEnqTrackId(d.finding.platform_track || '');
      })
      .catch(() => setDetail(null))
      .finally(() => setLoadingDetail(false));
  };

  useEffect(() => {
    const targetWs = selectedWs || (ws !== '__ALL__' ? ws : '');
    if (!selectedId || !targetWs) {
      setDetail(null);
      return;
    }
    reloadDetail(targetWs, selectedId);
  }, [ws, selectedWs, selectedId]);

  const activeFinding = detail?.finding;

  const requestZhTranslation = async (
    targetWs: string,
    ids: string[],
    opts?: { force?: boolean; isBatch?: boolean }
  ) => {
    if (!targetWs || targetWs === '__ALL__' || ids.length === 0) return;
    const uniqueIds = Array.from(new Set(ids));
    setTranslatingIds((prev) => {
      const next = { ...prev };
      uniqueIds.forEach((id) => {
        next[id] = true;
      });
      return next;
    });
    if (opts?.isBatch) setBatchTranslating(true);
    try {
      const res = await api.translateFindingsZh({
        ws_id: targetWs,
        finding_ids: uniqueIds,
        force: opts?.force,
        max_items: Math.max(uniqueIds.length, 12),
      });
      if (res.translations && Object.keys(res.translations).length > 0) {
        setZhMap((prev) => ({ ...prev, ...res.translations }));
      }
    } catch {
      uniqueIds.forEach((id) => autoRequestedRef.current.delete(`${targetWs}:${id}`));
    } finally {
      setTranslatingIds((prev) => {
        const next = { ...prev };
        uniqueIds.forEach((id) => {
          delete next[id];
        });
        return next;
      });
      if (opts?.isBatch) setBatchTranslating(false);
    }
  };

  const requestZhTranslationForItems = (targetItems: FindingItem[], opts?: { force?: boolean; isBatch?: boolean }) => {
    const byWs = new Map<string, string[]>();
    for (const f of targetItems) {
      const itemWs = f.ws_id || (ws !== '__ALL__' ? ws : '');
      if (!itemWs) continue;
      const arr = byWs.get(itemWs) || [];
      arr.push(f.finding_id);
      byWs.set(itemWs, arr);
    }
    byWs.forEach((ids, itemWs) => {
      void requestZhTranslation(itemWs, ids, opts);
    });
  };

  // Auto-translate visible English findings in background when UI is in Chinese
  useEffect(() => {
    if (!isZh || !ws || items.length === 0) return;
    const pending = items
      .filter((f) => {
        const itemWs = f.ws_id || (ws !== '__ALL__' ? ws : '');
        return (
          Boolean(itemWs) &&
          f.needs_zh_translation &&
          !f.zh_translation &&
          !zhMap[f.finding_id] &&
          !autoRequestedRef.current.has(`${itemWs}:${f.finding_id}`)
        );
      })
      .slice(0, 12);
    if (pending.length === 0) return;

    const ordered = [...pending];
    if (selectedId) {
      ordered.sort((a, b) => (a.finding_id === selectedId ? -1 : b.finding_id === selectedId ? 1 : 0));
    }
    ordered.forEach((f) => {
      const itemWs = f.ws_id || (ws !== '__ALL__' ? ws : '');
      autoRequestedRef.current.add(`${itemWs}:${f.finding_id}`);
    });
    requestZhTranslationForItems(ordered, { isBatch: ordered.length > 1 });
  }, [isZh, ws, items, selectedId]);

  // Also ensure active detail finding translates immediately even if outside first 12 list items
  useEffect(() => {
    if (!isZh || !effectiveWs || !activeFinding) return;
    const fid = activeFinding.finding_id;
    if (
      activeFinding.needs_zh_translation &&
      !activeFinding.zh_translation &&
      !zhMap[fid] &&
      !autoRequestedRef.current.has(`${effectiveWs}:${fid}`)
    ) {
      autoRequestedRef.current.add(`${effectiveWs}:${fid}`);
      void requestZhTranslation(effectiveWs, [fid]);
    }
  }, [isZh, effectiveWs, activeFinding]);

  const handleCopy = (key: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 1400);
  };

  const handleRefalsify = async () => {
    if (!activeFinding || !effectiveWs) return;
    setRefalsifying(true);
    setActionToast(null);
    try {
      const res = await api.refalsifyFinding(effectiveWs, activeFinding.finding_id);
      setActionToast({
        ok: res.verdict === 'SURVIVED',
        text: isZh
          ? `重新反证完成：${verdictMeta(res.verdict, true).label}（置信度 ${(res.confidence * 100).toFixed(0)}%）`
          : `Re-Falsify -> ${res.verdict} (conf=${res.confidence.toFixed(2)})`,
      });
      reloadFindings();
      reloadDetail(effectiveWs, activeFinding.finding_id);
    } catch (e) {
      setActionToast({ ok: false, text: isZh ? `反证失败：${String(e)}` : `Error: ${String(e)}` });
    } finally {
      setRefalsifying(false);
    }
  };

  const handleAdvisoryCheck = async () => {
    if (!activeFinding || !effectiveWs) return;
    setCheckingAdv(true);
    setActionToast(null);
    try {
      const res = await api.advisoryCheck(effectiveWs, activeFinding.finding_id);
      setAdvisoryRes(res);
    } catch (e) {
      setActionToast({ ok: false, text: isZh ? `公告查重失败：${String(e)}` : `Advisory check failed: ${String(e)}` });
    } finally {
      setCheckingAdv(false);
    }
  };

  const handleEnqueueSubmit = async () => {
    if (!activeFinding || !effectiveWs) return;
    try {
      const rec = await api.createApproval({
        ws_id: effectiveWs,
        finding_id: activeFinding.finding_id,
        game_id: enqGameId,
        challenge_id: enqChallengeId,
        level: enqLevel,
        answer: enqAnswer,
        track_id: enqTrackId || undefined,
      });
      setShowEnqueue(false);
      setActionToast({
        ok: true,
        text: isZh
          ? `已加入审批闸门（${rec.approval_id}），可前往「赛题作战 → 提交审批」审核发送`
          : `Queued ${rec.approval_id} -> Approval Gate`,
      });
      onApprovalEnqueued?.();
    } catch (e) {
      setActionToast({ ok: false, text: isZh ? `加入审批失败：${String(e)}` : `Queue failed: ${String(e)}` });
    }
  };

  const activeZh =
    activeFinding && isZh && !showOriginal
      ? zhMap[activeFinding.finding_id] || activeFinding.zh_translation || null
      : null;
  const activeHasZh = Boolean(
    activeFinding && (zhMap[activeFinding.finding_id] || activeFinding.zh_translation)
  );
  const activeTranslating = Boolean(activeFinding && translatingIds[activeFinding.finding_id]);

  const displayTitle = activeZh?.title || activeFinding?.title || '';
  const displayRootCause = activeZh?.root_cause || activeFinding?.root_cause || '';
  const displayFalsifyReason = activeZh?.falsify_reason || activeFinding?.falsify_reason || '';
  const displayRemediation = activeZh?.remediation || activeFinding?.remediation || '';
  const rawCapEdge =
    activeZh?.capability_edge &&
    (activeZh.capability_edge.requires || activeZh.capability_edge.grants)
      ? activeZh.capability_edge
      : activeFinding?.capability_edge;
  const capEdge = parseCapabilityEdge(rawCapEdge);

  const remainingEnglishItems = items.filter(
    (f) => f.needs_zh_translation && !f.zh_translation && !zhMap[f.finding_id]
  );

  return (
    <div className="space-y-4">
      {/* Top Filter & Scope Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          {/* Clean Human-Readable Task Picker Popover */}
          {pickerOptions.length > 0 && onChangeWs && (
            <div className="relative" ref={pickerRef}>
              <button
                type="button"
                onClick={() => setPickerOpen((o) => !o)}
                className="inline-flex max-w-[340px] items-center gap-2 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 text-xs text-[#18181b] hover:border-[#18181b] transition"
              >
                {ws === '__ALL__' ? (
                  <>
                    <Layers className="h-3.5 w-3.5 shrink-0 text-[#1e40af]" />
                    <span className="truncate font-semibold">{isZh ? '全部任务汇总' : 'All Tasks'}</span>
                    <span className="shrink-0 rounded bg-[#eef8f2] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#156a49]">
                      {isZh ? `存活 ${totalSurvivedAll}` : `${totalSurvivedAll}`}
                    </span>
                  </>
                ) : activePickerOption ? (
                  <>
                    <FolderGit2 className="h-3.5 w-3.5 shrink-0 text-[#78716c]" />
                    {activePickerOption.seq_no != null && (
                      <span className="shrink-0 rounded bg-[#18181b] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#faf8f4]">
                        #{activePickerOption.seq_no}
                      </span>
                    )}
                    <span className="truncate font-semibold">{activePickerOption.title}</span>
                    {activePickerOption.timeLabel && (
                      <span className="hidden shrink-0 font-mono text-[10.5px] text-[#8c857b] sm:inline">
                        {activePickerOption.timeLabel}
                      </span>
                    )}
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                        activePickerOption.survived > 0
                          ? 'bg-[#eef8f2] text-[#156a49]'
                          : 'bg-[#f4f2ec] text-[#78716c]'
                      }`}
                    >
                      {isZh ? `存活 ${activePickerOption.survived}` : `${activePickerOption.survived}`}
                    </span>
                  </>
                ) : (
                  <span className="truncate font-medium">{ws || (isZh ? '选择任务' : 'Select task')}</span>
                )}
                <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[#78716c]" />
              </button>

              {pickerOpen && (
                <div className="absolute left-0 top-full z-40 mt-1.5 w-[440px] max-w-[92vw] overflow-hidden rounded-lg border border-[#d6d0c4] bg-white shadow-lg">
                  {/* Pinned Aggregate Option */}
                  <div className="border-b border-[#ece8df] bg-[#faf8f4] p-2">
                    <button
                      type="button"
                      onClick={() => {
                        onChangeWs('__ALL__');
                        setPickerOpen(false);
                      }}
                      className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs transition ${
                        ws === '__ALL__'
                          ? 'bg-[#18181b] text-white'
                          : 'bg-white border border-[#e2ddd3] text-[#18181b] hover:border-[#18181b]'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <Layers className="h-3.5 w-3.5" />
                        <div>
                          <div className="font-semibold">
                            {isZh ? '全部任务汇总（跨任务按优先级排序）' : 'All Tasks Combined'}
                          </div>
                          <div className={`text-[10.5px] ${ws === '__ALL__' ? 'text-white/75' : 'text-[#78716c]'}`}>
                            {isZh ? '一次查看所有历史任务的存活漏洞，支持按仓库筛选' : 'Browse findings across all runs'}
                          </div>
                        </div>
                      </div>
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-bold ${
                          ws === '__ALL__'
                            ? 'bg-white/20 text-white'
                            : 'bg-[#eef8f2] text-[#156a49]'
                        }`}
                      >
                        {isZh ? `存活 ${totalSurvivedAll}` : `${totalSurvivedAll}`}
                      </span>
                    </button>
                  </div>

                  {/* Search + Toggle + Repo Filter Pills */}
                  <div className="space-y-2 border-b border-[#ece8df] p-2.5">
                    <div className="flex items-center gap-2">
                      <div className="relative flex-1">
                        <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-[#8c857b]" />
                        <input
                          type="text"
                          value={pickerQuery}
                          onChange={(e) => setPickerQuery(e.target.value)}
                          placeholder={isZh ? '搜索编号 (#12)、任务名或代码仓...' : 'Filter #no, task, or repo...'}
                          className="w-full rounded border border-[#d6d0c4] bg-[#faf8f4] py-1 pl-7 pr-2 text-xs text-[#18181b] placeholder:text-[#a8a29e]"
                        />
                      </div>
                      <label className="flex shrink-0 cursor-pointer items-center gap-1.5 text-[11px] text-[#57534e] select-none">
                        <input
                          type="checkbox"
                          checked={onlyWithFindings}
                          onChange={(e) => setOnlyWithFindings(e.target.checked)}
                          className="rounded border-[#d6d0c4]"
                        />
                        <span>
                          {isZh
                            ? `仅看有战果${hiddenEmptyCount > 0 ? `（隐藏 ${hiddenEmptyCount}）` : ''}`
                            : 'With findings only'}
                        </span>
                      </label>
                    </div>

                    {pickerRepos.length > 1 && (
                      <div className="flex flex-wrap items-center gap-1">
                        <button
                          type="button"
                          onClick={() => setPickerRepo('')}
                          className={`rounded px-2 py-0.5 text-[10.5px] font-medium transition ${
                            !pickerRepo
                              ? 'bg-[#18181b] text-white'
                              : 'bg-[#f4f2ec] text-[#57534e] hover:bg-[#e6e2d8]'
                          }`}
                        >
                          {isZh ? '全部仓库' : 'All'}
                        </button>
                        {pickerRepos.map((rp) => (
                          <button
                            key={rp}
                            type="button"
                            onClick={() => setPickerRepo(pickerRepo === rp ? '' : rp)}
                            className={`max-w-[180px] truncate rounded px-2 py-0.5 font-mono text-[10.5px] transition ${
                              pickerRepo === rp
                                ? 'bg-[#18181b] text-white'
                                : 'bg-[#f4f2ec] text-[#57534e] hover:bg-[#e6e2d8]'
                            }`}
                            title={rp}
                          >
                            {rp}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Clean Task List */}
                  <div className="max-h-[320px] divide-y divide-[#f1eee7] overflow-y-auto">
                    {filteredPickerOptions.length === 0 ? (
                      <div className="p-5 text-center text-xs text-[#8c857b]">
                        {isZh ? '没有符合条件的任务（可取消勾选「仅看有战果」）' : 'No matching tasks'}
                      </div>
                    ) : (
                      filteredPickerOptions.map((opt) => {
                        const isCur = opt.ws_id === ws;
                        return (
                          <button
                            key={opt.ws_id}
                            type="button"
                            onClick={() => {
                              onChangeWs(opt.ws_id);
                              setPickerOpen(false);
                            }}
                            className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition ${
                              isCur ? 'bg-[#faf8f4]' : 'bg-white hover:bg-[#faf8f4]/70'
                            }`}
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                {isCur && <Check className="h-3.5 w-3.5 shrink-0 text-[#156a49]" />}
                                {opt.seq_no != null && (
                                  <span className="shrink-0 rounded border border-[#dcd7cb] bg-[#f4f2ec] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#18181b]">
                                    #{opt.seq_no}
                                  </span>
                                )}
                                <span className="truncate text-xs font-semibold text-[#18181b]">
                                  {opt.title}
                                </span>
                                {opt.archived && (
                                  <span className="shrink-0 rounded bg-[#f4f2ec] px-1 py-0.5 text-[9.5px] text-[#78716c]">
                                    已归档
                                  </span>
                                )}
                              </div>
                              <div className="mt-0.5 flex items-center gap-2 font-mono text-[10.5px] text-[#8c857b]">
                                <span className="truncate">{opt.repo}</span>
                                {opt.timeLabel && <span className="shrink-0">· {opt.timeLabel}</span>}
                                <span className="shrink-0">· #{opt.shortId}</span>
                              </div>
                            </div>
                            <div className="flex shrink-0 flex-col items-end gap-0.5">
                              <span
                                className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-bold ${
                                  opt.survived > 0
                                    ? 'bg-[#eef8f2] text-[#156a49]'
                                    : 'bg-[#f4f2ec] text-[#8c857b]'
                                }`}
                              >
                                {isZh ? `存活 ${opt.survived}` : `${opt.survived}`}
                              </span>
                              {opt.findings > opt.survived && (
                                <span className="font-mono text-[9.5px] text-[#a8a29e]">
                                  {isZh ? `共 ${opt.findings} 条` : `${opt.findings} total`}
                                </span>
                              )}
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Repo filter when viewing All Tasks Combined */}
          {ws === '__ALL__' && allDistinctRepos.length > 1 && (
            <select
              value={repoFilter}
              onChange={(e) => setRepoFilter(e.target.value)}
              className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b]"
            >
              <option value="">{isZh ? '全部代码仓' : 'All Repos'}</option>
              {allDistinctRepos.map((rp) => (
                <option key={rp} value={rp}>
                  {rp}
                </option>
              ))}
            </select>
          )}

          {/* Clean Chinese Verdict Tabs */}
          <div className="flex items-center gap-1 rounded-md border border-[#dcd7cb] bg-[#f4f2ec] p-0.5 text-xs">
            {(
              [
                ['SURVIVED', isZh ? '存活待交付' : 'SURVIVED'],
                ['ALL', isZh ? '全部漏洞' : 'ALL'],
                ['KILLED_FP', isZh ? '已拦截误报' : 'KILLED_FP'],
                ['PENDING', isZh ? '待核验' : 'PENDING'],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                onClick={() => setVerdict(k)}
                className={`rounded px-2.5 py-1 font-medium transition ${
                  verdict === k
                    ? 'bg-white text-[#18181b] shadow-2xs font-semibold'
                    : 'text-[#78716c] hover:text-[#18181b]'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs text-[#18181b]"
          >
            <option value="onsite">{isZh ? '按实战优先级排序' : 'Sort: Onsite Priority'}</option>
            <option value="confidence">{isZh ? '按置信度从高到低' : 'Sort: Confidence'}</option>
            <option value="recent">{isZh ? '按最新发现排序' : 'Sort: Most Recent'}</option>
          </select>
        </div>

        <div className="relative min-w-[220px]">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#8c857b]" />
          <input
            type="text"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={isZh ? '搜索文件名、CWE、标题...' : 'Search file, CWE, title...'}
            className="w-full rounded-md border border-[#d6d0c4] bg-white py-1.5 pl-8 pr-3 text-xs text-[#18181b] placeholder:text-[#a8a29e]"
          />
        </div>
      </div>

      {/* Main Two-Pane Clean Workbench */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left List Pane (4 cols) */}
        <div className="studio-card flex h-[720px] flex-col overflow-hidden lg:col-span-4">
          <div className="flex items-center justify-between border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
            <span className="text-xs font-bold text-[#18181b]">
              {isZh ? `漏洞清单（${items.length} 条）` : `Findings (${items.length})`}
            </span>
            <div className="flex items-center gap-2">
              {isZh && (batchTranslating || remainingEnglishItems.length > 0) && (
                <button
                  type="button"
                  disabled={batchTranslating}
                  onClick={() => requestZhTranslationForItems(remainingEnglishItems.slice(0, 20), { isBatch: true })}
                  className="inline-flex items-center gap-1 rounded border border-[#c7d4f2] bg-[#eef2fb] px-2 py-0.5 text-[10.5px] font-medium text-[#1e40af] hover:bg-[#e0e8fa] disabled:opacity-60"
                >
                  {batchTranslating ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Languages className="h-3 w-3" />
                  )}
                  {batchTranslating ? '正在汉化...' : `汉化剩余 (${remainingEnglishItems.length})`}
                </button>
              )}
              <button
                type="button"
                onClick={reloadFindings}
                className="inline-flex items-center gap-1 text-[11px] text-[#78716c] hover:text-[#18181b]"
              >
                <RefreshCw className="h-3 w-3" />
                {isZh ? '刷新' : 'Refresh'}
              </button>
            </div>
          </div>

          <div className="flex-1 divide-y divide-[#ece8df] overflow-y-auto">
            {items.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#8c857b]">
                {isZh ? '当前筛选条件下暂无漏洞记录' : 'No findings match the current filter'}
              </div>
            ) : (
              items.map((f, idx) => {
                const vm = verdictMeta(f.falsify_verdict, isZh);
                const sm = severityMeta(f.severity_est, isZh);
                const isSel = selectedId === f.finding_id;
                const shortFile = f.file_path.replace(/\\/g, '/').split('/').pop() || f.file_path;
                const itemWs = f.ws_id || (ws !== '__ALL__' ? ws : '');
                return (
                  <button
                    key={`${itemWs}:${f.finding_id}`}
                    type="button"
                    onClick={() => {
                      setSelectedId(f.finding_id);
                      if (itemWs) setSelectedWs(itemWs);
                    }}
                    className={`w-full px-3.5 py-3 text-left transition ${
                      isSel
                        ? 'border-l-2 border-l-[#18181b] bg-[#faf8f4]'
                        : 'border-l-2 border-l-transparent bg-white hover:bg-[#faf8f4]/70'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[10px] font-bold text-[#8c857b]">#{idx + 1}</span>
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${vm.cls}`}>
                          {vm.label}
                        </span>
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${sm.cls}`}>
                          {sm.label}
                        </span>
                        <span className="rounded bg-[#fdf4e3] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#945611]">
                          {f.cwe_id || 'CWE-?'}
                        </span>
                      </div>
                      <span className="font-mono text-[10.5px] font-semibold text-[#57534e]">
                        {(f.confidence * 100).toFixed(0)}%
                      </span>
                    </div>

                    <div className="mt-1.5 line-clamp-2 text-xs font-semibold leading-snug text-[#18181b]">
                      {(isZh && !showOriginal
                        ? zhMap[f.finding_id]?.title || f.zh_translation?.title
                        : null) || f.title}
                    </div>

                    <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10.5px] text-[#78716c]">
                      <span className="truncate" title={`${f.file_path}:${f.trigger_line}`}>
                        {ws === '__ALL__' ? `${f.repo} · ` : ''}
                        {shortFile}:{f.trigger_line}
                      </span>
                      {f.intro_commit && (
                        <span className="shrink-0 text-[#1e40af]">L2:{f.intro_commit.slice(0, 7)}</span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Detail & Delivery Pane (8 cols) */}
        <div className="studio-card flex h-[720px] flex-col overflow-hidden lg:col-span-8">
          {!activeFinding ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 p-10 text-center text-xs text-[#8c857b]">
              <ShieldCheck className="h-8 w-8 text-[#d6d0c4]" />
              <div>
                {loadingDetail
                  ? isZh
                    ? '正在加载漏洞详情与源码上下文...'
                    : 'Loading finding details...'
                  : isZh
                  ? '请在左侧选择一条漏洞记录查看详情与交付操作'
                  : 'Select a finding on the left to inspect and deliver'}
              </div>
            </div>
          ) : (
            <div className="flex-1 overflow-y-auto p-5 space-y-4">
              {/* Header: Title + Status Pills + Action Toolbar */}
              <div className="space-y-3 border-b border-[#ece8df] pb-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-bold ${
                      verdictMeta(activeFinding.falsify_verdict, isZh).cls
                    }`}
                  >
                    {verdictMeta(activeFinding.falsify_verdict, isZh).label}
                  </span>
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-bold ${
                      severityMeta(activeFinding.severity_est, isZh).cls
                    }`}
                  >
                    {severityMeta(activeFinding.severity_est, isZh).label}
                  </span>
                  <span className="rounded border border-[#ecd5a7] bg-[#fdf4e3] px-2 py-0.5 font-mono text-[11px] font-bold text-[#945611]">
                    {activeFinding.cwe_id || 'CWE-未知'}
                  </span>
                  <span className="rounded bg-[#f4f2ec] px-2 py-0.5 font-mono text-[11px] text-[#57534e]">
                    {isZh ? `置信度 ${(activeFinding.confidence * 100).toFixed(0)}%` : `Conf ${(activeFinding.confidence * 100).toFixed(0)}%`}
                  </span>
                  <span className="ml-auto flex items-center gap-2">
                    {isZh && activeTranslating && (
                      <span className="inline-flex items-center gap-1 rounded border border-[#c7d4f2] bg-[#eef2fb] px-2 py-0.5 text-[10.5px] font-medium text-[#1e40af]">
                        <Loader2 className="h-3 w-3 animate-spin" />
                        正在自动翻译为中文...
                      </span>
                    )}
                    {isZh && !activeTranslating && activeHasZh && (
                      <button
                        type="button"
                        onClick={() => setShowOriginal((v) => !v)}
                        className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2 py-0.5 text-[10.5px] font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
                      >
                        <Languages className="h-3 w-3" />
                        {showOriginal ? '切回中文' : '查看原文'}
                      </button>
                    )}
                    {isZh && !activeTranslating && !activeHasZh && activeFinding.needs_zh_translation && (
                      <button
                        type="button"
                        onClick={() => void requestZhTranslation(effectiveWs, [activeFinding.finding_id], { force: true })}
                        className="inline-flex items-center gap-1 rounded border border-[#c7d4f2] bg-[#eef2fb] px-2 py-0.5 text-[10.5px] font-medium text-[#1e40af] hover:bg-[#e0e8fa]"
                      >
                        <Languages className="h-3 w-3" />
                        翻译为中文
                      </button>
                    )}
                    <span className="font-mono text-[10.5px] text-[#8c857b]">
                      {activeFinding.finding_id}
                    </span>
                  </span>
                </div>

                <h3 className="text-base font-bold leading-snug text-[#18181b]">{displayTitle}</h3>

                {/* Compact Chinese Delivery Action Bar */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    disabled={refalsifying}
                    onClick={handleRefalsify}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-semibold text-[#18181b] hover:border-[#18181b] disabled:opacity-50"
                  >
                    {refalsifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5 text-[#1e40af]" />}
                    {isZh ? '重新反证' : 'Re-Falsify'}
                  </button>

                  <button
                    type="button"
                    disabled={checkingAdv}
                    onClick={handleAdvisoryCheck}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-semibold text-[#18181b] hover:border-[#18181b] disabled:opacity-50"
                  >
                    {checkingAdv ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5 text-[#157a54]" />}
                    {isZh ? '官方公告查重' : 'Advisory Check'}
                  </button>

                  <button
                    type="button"
                    onClick={() => onLaunchBisect({ ...activeFinding, ws_id: effectiveWs })}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 text-xs font-semibold text-[#18181b] hover:border-[#18181b]"
                  >
                    <GitCommitHorizontal className="h-3.5 w-3.5 text-[#9a5b13]" />
                    {isZh ? '溯源 Commit' : 'SemBisect L2'}
                  </button>

                  <button
                    type="button"
                    onClick={() => setShowEnqueue((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#2c2a27]"
                  >
                    <Send className="h-3.5 w-3.5" />
                    {isZh ? '加入提交审批' : 'Queue Submission'}
                  </button>

                  <a
                    href={api.findingMarkdownUrl(effectiveWs, activeFinding.finding_id, isZh ? 'zh' : 'en')}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1.5 text-xs font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {isZh ? '导出报告' : 'Markdown'}
                  </a>

                  <a
                    href={api.findingBundleUrl(effectiveWs, activeFinding.finding_id)}
                    className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1.5 text-xs font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
                  >
                    <Archive className="h-3.5 w-3.5" />
                    {isZh ? '脱敏交付包' : 'ZIP Bundle'}
                  </a>
                </div>

                {actionToast && (
                  <div
                    className={`rounded-md border px-3 py-2 text-xs ${
                      actionToast.ok
                        ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                        : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                    }`}
                  >
                    {actionToast.text}
                  </div>
                )}

                {/* Inline Queue Submission Form */}
                {showEnqueue && (
                  <div className="rounded-lg border border-[#d6d0c4] bg-[#faf8f4] p-3.5 space-y-2.5 text-xs">
                    <div className="font-bold text-[#18181b]">
                      {isZh ? '提交至人工审批闸门' : 'Enqueue to Submission Approval Gate'}
                    </div>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">赛事 ID</span>
                        <input
                          type="number"
                          value={enqGameId}
                          onChange={(e) => setEnqGameId(Number(e.target.value))}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono"
                        />
                      </label>
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">题目 ID</span>
                        <input
                          type="number"
                          value={enqChallengeId}
                          onChange={(e) => setEnqChallengeId(Number(e.target.value))}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono"
                        />
                      </label>
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">提交层级</span>
                        <select
                          value={enqLevel}
                          onChange={(e) => {
                            const lv = Number(e.target.value) as 1 | 2 | 3;
                            setEnqLevel(lv);
                            if (lv === 1) setEnqAnswer(`${activeFinding.file_path}:${activeFinding.trigger_line}`);
                            else if (lv === 2) setEnqAnswer(activeFinding.intro_commit || '');
                            else setEnqAnswer(activeFinding.cwe_id || '');
                          }}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono"
                        >
                          <option value={1}>L1 · 漏洞定位</option>
                          <option value={2}>L2 · 引入 Commit</option>
                          <option value={3}>L3 · CWE 类型</option>
                        </select>
                      </label>
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">Track ID（L2/L3）</span>
                        <input
                          value={enqTrackId}
                          onChange={(e) => setEnqTrackId(e.target.value)}
                          placeholder="可选"
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono"
                        />
                      </label>
                    </div>
                    <div className="flex gap-2">
                      <input
                        value={enqAnswer}
                        onChange={(e) => setEnqAnswer(e.target.value)}
                        className="flex-1 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                      <button
                        type="button"
                        onClick={handleEnqueueSubmit}
                        className="rounded-md bg-[#18181b] px-4 py-1.5 font-semibold text-white hover:bg-[#2c2a27]"
                      >
                        {isZh ? '确认入队' : 'Enqueue'}
                      </button>
                    </div>
                  </div>
                )}

                {advisoryRes && (
                  <div className="rounded-md border border-[#c7d4f2] bg-[#eef2fb] p-3 text-xs text-[#1e3a8a] space-y-1">
                    <div className="font-bold">
                      {advisoryRes.likely_duplicate_0day
                        ? isZh
                          ? '官方公告查重：命中疑似历史重复漏洞'
                          : 'Advisory Check: Likely duplicate'
                        : isZh
                        ? '官方公告查重：未命中已知重复公告'
                        : 'Advisory Check: No duplicate advisory matched'}
                    </div>
                    {advisoryRes.message && <div className="text-[11.5px]">{advisoryRes.message}</div>}
                    {advisoryRes.matches && advisoryRes.matches.length > 0 && (
                      <div className="space-y-1 pt-1 font-mono text-[11px]">
                        {advisoryRes.matches.slice(0, 3).map((m) => (
                          <div key={m.cve_id}>
                            • {m.cve_id} — {m.title}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Clean L1 / L2 / L3 Delivery Triplet Strip */}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                  <div className="flex items-center justify-between text-[10.5px] font-semibold text-[#78716c]">
                    <span>L1 · 漏洞触发位置</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('l1', `${activeFinding.file_path}:${activeFinding.trigger_line}`)}
                      className="text-[#78716c] hover:text-[#18181b]"
                    >
                      {copiedKey === 'l1' ? <Check className="h-3.5 w-3.5 text-[#157a54]" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <div
                    className="mt-1 truncate font-mono text-xs font-bold text-[#18181b]"
                    title={`${activeFinding.file_path}:${activeFinding.trigger_line}`}
                  >
                    {activeFinding.file_path}:{activeFinding.trigger_line}
                  </div>
                </div>

                <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                  <div className="flex items-center justify-between text-[10.5px] font-semibold text-[#78716c]">
                    <span>L2 · 引入 Commit</span>
                    {activeFinding.intro_commit && (
                      <button
                        type="button"
                        onClick={() => handleCopy('l2', activeFinding.intro_commit!)}
                        className="text-[#78716c] hover:text-[#18181b]"
                      >
                        {copiedKey === 'l2' ? <Check className="h-3.5 w-3.5 text-[#157a54]" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    )}
                  </div>
                  <div className="mt-1 truncate font-mono text-xs font-bold text-[#1e40af]">
                    {activeFinding.intro_commit ? activeFinding.intro_commit.slice(0, 14) : '尚未溯源（可点上方「溯源 Commit」）'}
                  </div>
                </div>

                <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3">
                  <div className="flex items-center justify-between text-[10.5px] font-semibold text-[#78716c]">
                    <span>L3 · 漏洞类型</span>
                    {activeFinding.cwe_id && (
                      <button
                        type="button"
                        onClick={() => handleCopy('l3', activeFinding.cwe_id!)}
                        className="text-[#78716c] hover:text-[#18181b]"
                      >
                        {copiedKey === 'l3' ? <Check className="h-3.5 w-3.5 text-[#157a54]" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-xs font-bold text-[#9a5b13]">
                    {activeFinding.cwe_id || '未分类'}
                  </div>
                </div>
              </div>

              {/* Root Cause & Falsifier Verdict Cards */}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-[#e6e2d8] bg-white p-3.5 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-[#18181b]">
                    <ShieldAlert className="h-3.5 w-3.5 text-[#b83b24]" />
                    <span>{isZh ? '漏洞根因分析' : 'Root Cause'}</span>
                  </div>
                  <p className="text-xs leading-relaxed text-[#44403c] whitespace-pre-wrap">
                    {displayRootCause || (isZh ? '暂无根因描述' : 'No root cause description')}
                  </p>
                </div>

                <div className="rounded-lg border border-[#e6e2d8] bg-white p-3.5 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-[#18181b]">
                    {activeFinding.falsify_verdict === 'SURVIVED' ? (
                      <ShieldCheck className="h-3.5 w-3.5 text-[#157a54]" />
                    ) : (
                      <ShieldX className="h-3.5 w-3.5 text-[#78716c]" />
                    )}
                    <span>{isZh ? '冷启动独立反证结论' : 'Falsifier Verdict'}</span>
                  </div>
                  <p className="text-xs leading-relaxed text-[#44403c] whitespace-pre-wrap">
                    {displayFalsifyReason || (isZh ? '尚未执行反证核验' : 'Pending falsification')}
                  </p>
                </div>
              </div>

              {/* Impact / Capability Edge */}
              {capEdge && (capEdge.requires || capEdge.grants) && (
                <div className="rounded-lg border border-[#e6e2d8] bg-[#faf8f4] p-3.5 text-xs space-y-1">
                  <div className="font-bold text-[#18181b]">{isZh ? '触发前提与安全影响' : 'Trigger & Impact'}</div>
                  {capEdge.requires && (
                    <div className="text-[#44403c]">
                      <strong className="text-[#78716c]">触发条件：</strong>
                      {capEdge.requires}
                    </div>
                  )}
                  {capEdge.grants && (
                    <div className="text-[#44403c]">
                      <strong className="text-[#78716c]">危害后果：</strong>
                      {capEdge.grants}
                    </div>
                  )}
                </div>
              )}

              {/* Source Code Context */}
              {detail?.source_snippet && detail.source_snippet.lines.length > 0 && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs font-bold text-[#18181b]">
                    <span className="inline-flex items-center gap-1.5">
                      <FileCode2 className="h-3.5 w-3.5 text-[#1e40af]" />
                      {isZh ? '源码触发上下文' : 'Source Context'}
                    </span>
                    <span className="font-mono text-[10.5px] font-normal text-[#78716c]">
                      {activeFinding.repo} / {activeFinding.file_path}
                    </span>
                  </div>
                  <CodeViewer
                    snippet={detail.source_snippet}
                    verdict={activeFinding.falsify_verdict}
                  />
                </div>
              )}

              {/* Remediation */}
              {displayRemediation && (
                <div className="rounded-lg border border-[#b7dfc8] bg-[#f8fcfa] p-3.5 space-y-1">
                  <div className="text-xs font-bold text-[#156a49]">{isZh ? '修复建议' : 'Remediation'}</div>
                  <p className="text-xs leading-relaxed text-[#292524] whitespace-pre-wrap">
                    {displayRemediation}
                  </p>
                </div>
              )}

              {/* Related Evidence / Sessions (Compact) */}
              {detail?.evidence && detail.evidence.length > 0 && onOpenTrace && (
                <div className="flex flex-wrap items-center gap-1.5 border-t border-[#ece8df] pt-3 text-[11px]">
                  <span className="font-semibold text-[#78716c]">{isZh ? '关联审计轨迹：' : 'Traces:'}</span>
                  {Array.from(new Set(detail.evidence.map((e) => e.worker_session))).slice(0, 4).map((sid) => (
                    <button
                      key={sid}
                      type="button"
                      onClick={() => onOpenTrace(sid)}
                      className="rounded border border-[#d6d0c4] bg-[#faf8f4] px-2 py-0.5 font-mono text-[10.5px] text-[#1e40af] hover:border-[#1e40af]"
                    >
                      {sid}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
