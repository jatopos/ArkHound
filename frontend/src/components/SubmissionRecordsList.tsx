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
        cls: 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]',
        rail: 'border-l-[#157a54]',
      };
    case 'PARTIAL':
      return {
        label: isZh ? '部分命中' : 'Partial Hit',
        cls: 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]',
        rail: 'border-l-[#157a54]',
      };
    case 'BLOCKED':
      return {
        label: isZh ? '风控拦截' : 'Blocked',
        cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]',
        rail: 'border-l-[#d97706]',
      };
    case 'WRONG':
      return {
        label: isZh ? '未命中' : 'Wrong Answer',
        cls: 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]',
        rail: 'border-l-[#b83b24]',
      };
    case 'DRY_RUN':
      return {
        label: isZh ? '待人工提交' : 'Manual Ready',
        cls: 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]',
        rail: 'border-l-[#1e40af]',
      };
    case 'REJECTED':
      return {
        label: isZh ? '已驳回' : 'Rejected',
        cls: 'border-[#dcd7cb] bg-[#f4f2ec] text-[#78716c]',
        rail: 'border-l-[#a8a29e]',
      };
    case 'PENDING':
      return {
        label: isZh ? '待审批' : 'Pending',
        cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]',
        rail: 'border-l-[#d97706]',
      };
    default:
      return {
        label: isZh ? '已提交' : 'Submitted',
        cls: 'border-[#dcd7cb] bg-[#faf8f4] text-[#57534e]',
        rail: 'border-l-[#78716c]',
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
      <div className="p-8 text-center text-xs text-[#78716c]">
        {isZh
          ? '暂无平台提交记录。运行赛题作战任务或通过审批闸门提交后将在此展示完整 L1/L2/L3 提交明细。'
          : 'No platform submission records yet.'}
      </div>
    );
  }

  return (
    <div className="divide-y divide-[#ece8df]">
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

                <span className="rounded border border-[#e6e2d8] bg-[#faf8f4] px-1.5 py-0.5 font-mono text-[10px] text-[#57534e]">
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
                  <span className="font-mono text-xs font-bold text-[#18181b]">
                    {rec.game_id ? `Game #${rec.game_id}` : ''}
                    {rec.challenge_id ? ` · #${rec.challenge_id}` : ''}
                  </span>
                )}

                {rec.repo && (
                  <span className="font-mono text-[11px] text-[#1e40af]">{rec.repo}</span>
                )}

                {rec.onsite_score !== null && rec.onsite_score !== undefined && (
                  <span className="rounded bg-[#f4f2ec] px-1.5 py-0.5 font-mono text-[10.5px] text-[#57534e]">
                    score {Number(rec.onsite_score).toFixed(2)}
                  </span>
                )}

                {rec.track_id && (
                  <span className="rounded border border-[#b7dfc8] bg-[#eef8f2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#156a49]">
                    track: {rec.track_id}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2 font-mono text-[10.5px] text-[#78716c]">
                {rec.finding_id && onOpenFinding && (
                  <button
                    onClick={() => onOpenFinding(rec.finding_id!)}
                    className="inline-flex items-center gap-0.5 rounded border border-[#c7d4f2] bg-[#eef2fb] px-2 py-0.5 font-semibold text-[#1e40af] hover:border-[#1e40af]"
                  >
                    {rec.finding_id} <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
                {!compact && onOpenTask && (
                  <button
                    onClick={() => onOpenTask(rec.ws_id, rec.task_id || undefined)}
                    className="inline-flex items-center gap-0.5 rounded border border-[#d6d0c4] bg-white px-2 py-0.5 text-[#18181b] hover:border-[#18181b]"
                  >
                    {rec.task_id || rec.ws_id.slice(0, 14)} <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
                <span>{fmtAgo(rec.ts)}</span>
              </div>
            </div>

            {/* L1 / L2 / L3 Payload Grid */}
            <div className="mt-2.5 grid grid-cols-1 gap-2 lg:grid-cols-12">
              <div className="flex items-center justify-between gap-2 rounded-md border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-6">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#78716c]">L1</span>
                  <span className="text-[#18181b]" title={rec.l1 || ''}>
                    {rec.l1 || '—'}
                  </span>
                </div>
                {rec.l1 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l1`, rec.l1!)}
                    className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                    title="Copy L1"
                  >
                    {copiedKey === `${rec.submission_id}-l1` ? (
                      <Check className="h-3.5 w-3.5 text-[#157a54]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 rounded-md border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-4">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#78716c]">L2</span>
                  <span className="text-[#18181b]" title={rec.l2 || ''}>
                    {rec.l2 ? rec.l2.slice(0, 14) : '—'}
                  </span>
                </div>
                {rec.l2 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l2`, rec.l2!)}
                    className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                    title="Copy L2"
                  >
                    {copiedKey === `${rec.submission_id}-l2` ? (
                      <Check className="h-3.5 w-3.5 text-[#157a54]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 rounded-md border border-[#e6e2d8] bg-[#faf8f4] px-2.5 py-1.5 font-mono text-[11px] lg:col-span-2">
                <div className="min-w-0 truncate">
                  <span className="mr-1.5 font-bold text-[#78716c]">L3</span>
                  <span className="font-semibold text-[#9a5b13]">{rec.l3 || '—'}</span>
                </div>
                {rec.l3 && (
                  <button
                    type="button"
                    onClick={() => copyText(`${rec.submission_id}-l3`, rec.l3!)}
                    className="shrink-0 text-[#78716c] hover:text-[#18181b]"
                    title="Copy L3"
                  >
                    {copiedKey === `${rec.submission_id}-l3` ? (
                      <Check className="h-3.5 w-3.5 text-[#157a54]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                )}
              </div>
            </div>

            {/* Blocked Reason Banner */}
            {rec.blocked_reason && (
              <div className="mt-2 flex items-center gap-2 rounded-md border border-[#ecd5a7] bg-[#fffcf5] px-3 py-1.5 font-mono text-[11px] text-[#945611]">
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
                    ? 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                    : ok
                    ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                    : lr.dry_run
                    ? 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]'
                    : 'border-[#e6e2d8] bg-[#faf8f4] text-[#57534e]';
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
