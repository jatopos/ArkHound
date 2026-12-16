import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Send,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { fmtAgo } from '../api';
import { useI18n } from '../i18n';
import type { SubmissionRecord } from '../types';

interface Props {
  records: SubmissionRecord[];
  compact?: boolean;
  onOpenFinding?: (findingId: string) => void;
  onOpenTask?: (wsId: string, taskId?: string) => void;
}

function statusMeta(status: string, isZh: boolean): { label: string; cls: string; rail: string } {
  switch (status) {
    case 'ACCEPTED':
      return {
        label: isZh ? '命中通过' : 'Accepted',
        cls: 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]',
        rail: 'border-l-[#147a57]',
      };
    case 'PARTIAL':
      return {
        label: isZh ? '部分命中' : 'Partial Hit',
        cls: 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]',
        rail: 'border-l-[#147a57]',
      };
    case 'BLOCKED':
      return {
        label: isZh ? '风控拦截' : 'Blocked',
        cls: 'border-[#e8cfa3] bg-[#fbf1e1] text-[#925510]',
        rail: 'border-l-[#d97706]',
      };
    case 'WRONG':
      return {
        label: isZh ? '未命中' : 'Wrong Answer',
        cls: 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]',
        rail: 'border-l-[#c23b2b]',
      };
    case 'DRY_RUN':
      return {
        label: isZh ? '待人工提交' : 'Manual Ready',
        cls: 'border-[#b3cdee] bg-[#e6eff9] text-[#1d4f8a]',
        rail: 'border-l-[#1d4f8a]',
      };
    case 'REJECTED':
      return {
        label: isZh ? '已驳回' : 'Rejected',
        cls: 'border-[#c4d2ce] bg-[#f2f5f4] text-[#5f726e]',
        rail: 'border-l-[#8fa29e]',
      };
    case 'PENDING':
      return {
        label: isZh ? '待审批' : 'Pending',
        cls: 'border-[#e8cfa3] bg-[#fbf1e1] text-[#925510]',
        rail: 'border-l-[#d97706]',
      };
    default:
      return {
        label: isZh ? '已提交' : 'Submitted',
        cls: 'border-[#c4d2ce] bg-[#f8fafa] text-[#495b58]',
        rail: 'border-l-[#5f726e]',
      };
  }
}

export function SubmissionRecordsList({ records, compact = false, onOpenFinding, onOpenTask }: Props) {
  const { lang } = useI18n();
  const isZh = lang === 'zh';
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = (key: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 1400);
  };

  if (!records.length) {
    return (
      <div className="p-8 text-center text-xs text-[#5f726e]">
        {isZh
          ? '暂无平台提交记录。运行赛题作战任务或通过审批闸门提交后将在此展示完整 L1/L2/L3 提交明细。'
          : 'No platform submission records yet.'}
      </div>
    );
  }

  return (
    <div className="divide-y divide-[#e9efed]">
      {records.map((rec) => {
        const meta = statusMeta(rec.status, isZh);
        return (
          <div key={rec.submission_id} className={`border-l-2 bg-white px-4 py-3.5 ${meta.rail}`}>
            {/* Top Row: Status + Source + Challenge + Finding + Timestamp */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${meta.cls}`}>
                  {rec.status === 'ACCEPTED' || rec.status === 'PARTIAL' ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : rec.status === 'BLOCKED' ? (
                    <ShieldAlert className="h-3 w-3" />
                  ) : rec.status === 'WRONG' ? (
                    <XCircle className="h-3 w-3" />
                  ) : (
                    <Send className="h-3 w-3" />
                  )}
                  {meta.label}
                </span>

                <span className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-1.5 py-0.5 font-mono text-[10px] text-[#495b58]">
                  {rec.source === 'approval_gate'
                    ? isZh
                      ? '人工提交'
                      : 'Manual Submit'
                    : rec.dry_run
                    ? isZh
                      ? '人工模式候选'
                      : 'Manual Candidate'
                    : isZh
                    ? '自动提交'
                    : 'Auto Submit'}
                </span>

                {(rec.game_id || rec.challenge_id) && (
                  <span className="font-mono text-xs font-bold text-[#121b1a]">
                    {rec.game_id ? `Game #${rec.game_id}` : ''}
                    {rec.challenge_id ? ` · #${rec.challenge_id}` : ''}
                  </span>
                )}

                {rec.repo && (
                  <span className="font-mono text-[11px] text-[#1d4f8a]">{rec.repo}</span>
                )}

                {rec.onsite_score !== null && rec.onsite_score !== undefined && (
                  <span className="rounded bg-[#f2f5f4] px-1.5 py-0.5 font-mono text-[10.5px] text-[#495b58]">
                    score {Number(rec.onsite_score).toFixed(2)}
                  </span>
                )}

                {rec.track_id && (
                  <span className="rounded border border-[#a7dfc8] bg-[#e2f4ec] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0f664b]">
                    track: {rec.track_id}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2 font-mono text-[10.5px] text-[#5f726e]">
                {rec.finding_id && onOpenFinding && (
                  <button
                    onClick={() => onOpenFinding(rec.finding_id!)}
                    className="inline-flex items-center gap-0.5 rounded border border-[#b3cdee] bg-[#e6eff9] px-2 py-0.5 font-semibold text-[#1d4f8a] hover:border-[#1d4f8a]"
                  >
                    {rec.finding_id} <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
                {!compact && onOpenTask && (
                  <button
                    onClick={() => onOpenTask(rec.ws_id, rec.task_id || undefined)}
                    className="inline-flex items-center gap-0.5 rounded border border-[#c4d2ce] bg-white px-2 py-0.5 text-[#121b1a] hover:border-[#121b1a]"
                  >
                    {rec.task_id || rec.ws_id.slice(0, 14)} <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
                <span>{fmtAgo(rec.ts)}</span>
              </div>
            </div>

            {/* L1 / L2 / L3 Payload Grid */}
            <div className="mt-2.5 grid grid-cols-1 gap-2 lg:grid-cols-12">
              <div className="flex items-center justify-between gap-2 rounded-md border border-[#d5dfdc] bg-[#f8fafa] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-6">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#5f726e]">L1</span>
                  <span className="text-[#121b1a]" title={rec.l1 || ''}>
                    {rec.l1 || '—'}
                  </span>
                </div>
                {rec.l1 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l1`, rec.l1!)}
                    className="shrink-0 text-[#5f726e] hover:text-[#121b1a]"
                    title="Copy L1"
                  >
                    {copiedKey === `${rec.submission_id}-l1` ? (
                      <Check className="h-3.5 w-3.5 text-[#147a57]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 rounded-md border border-[#d5dfdc] bg-[#f8fafa] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-4">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#5f726e]">L2</span>
                  <span className="text-[#121b1a]" title={rec.l2 || ''}>
                    {rec.l2 ? rec.l2.slice(0, 14) : '—'}
                  </span>
                </div>
                {rec.l2 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l2`, rec.l2!)}
                    className="shrink-0 text-[#5f726e] hover:text-[#121b1a]"
                    title="Copy L2"
                  >
                    {copiedKey === `${rec.submission_id}-l2` ? (
                      <Check className="h-3.5 w-3.5 text-[#147a57]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 rounded-md border border-[#d5dfdc] bg-[#f8fafa] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-2">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#5f726e]">L3</span>
                  <span className="font-semibold text-[#a36114]">{rec.l3 || '—'}</span>
                </div>
                {rec.l3 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l3`, rec.l3!)}
                    className="shrink-0 text-[#5f726e] hover:text-[#121b1a]"
                    title="Copy L3"
                  >
                    {copiedKey === `${rec.submission_id}-l3` ? (
                      <Check className="h-3.5 w-3.5 text-[#147a57]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>
            </div>

            {/* Blocked Reason Banner */}
            {rec.blocked_reason && (
              <div className="mt-2 flex items-center gap-2 rounded-md border border-[#e8cfa3] bg-[#f8fafa] px-3 py-1.5 font-mono text-[11px] text-[#925510]">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#d97706]" />
                <span className="break-all">{rec.blocked_reason}</span>
              </div>
            )}

            {/* Per-Level Platform Receipts */}
            {rec.level_results && rec.level_results.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10.5px]">
                {rec.level_results.map((lr, idx) => {
                  const ok = lr.status === 'Accepted' || lr.status === 'FlagSubmitted';
                  const pillCls = lr.ban_detected
                    ? 'border-[#edb9b3] bg-[#fceae8] text-[#a42f22]'
                    : ok
                    ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                    : lr.dry_run
                    ? 'border-[#b3cdee] bg-[#e6eff9] text-[#1d4f8a]'
                    : 'border-[#d5dfdc] bg-[#f8fafa] text-[#495b58]';
                  return (
                    <span key={idx} className={`rounded border px-2 py-0.5 ${pillCls}`}>
                      L{lr.level}: <strong>{lr.status}</strong>
                      {lr.message && lr.message !== lr.status ? ` · ${lr.message.slice(0, 60)}` : ''}
                    </span>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
