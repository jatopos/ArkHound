import React, { useEffect, useState } from 'react';
import { ArrowUpRight, Play, X } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { NodeDetail } from '../types';
import { ArchetypePill, NodeStatusBadge, VerdictBadge } from './Badge';
import { CodeViewer } from './CodeViewer';

interface Props {
  ws: string;
  nodeId: string | null;
  onClose: () => void;
  onSelectFinding: (findingId: string) => void;
  onOpenTrace: (sessionId: string) => void;
}

export function NodeInspectorDrawer({ ws, nodeId, onClose, onSelectFinding, onOpenTrace }: Props) {
  const { t } = useI18n();
  const [detail, setDetail] = useState<NodeDetail | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!nodeId) {
      setDetail(null);
      return;
    }
    let alive = true;
    setLoading(true);
    api
      .nodeDetail(ws, nodeId)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch(() => {
        if (alive) setDetail(null);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [ws, nodeId]);

  if (!nodeId) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-[#121b1a]/35 backdrop-blur-[1px]" onClick={onClose}>
      <div
        className="flex h-full w-full max-w-2xl flex-col border-l border-[#c4d2ce] bg-[#f2f5f4] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#d5dfdc] bg-[#f8fafa] px-5 py-3.5">
          <div className="min-w-0">
            <div className="text-[11px] font-medium text-[#5f726e]">{t('nodeInspectorTitle')}</div>
            <div className="truncate font-mono text-sm font-bold text-[#121b1a]">
              {detail?.node.symbol || nodeId}
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-md border border-[#c4d2ce] bg-white p-1.5 text-[#495b58] hover:border-[#121b1a] hover:text-[#121b1a]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {loading || !detail ? (
            <div className="py-12 text-center font-mono text-xs text-[#5f726e]">Loading...</div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <NodeStatusBadge status={detail.node.status} />
                <ArchetypePill archetype={detail.node.archetype} />
                <span className="rounded border border-[#c4d2ce] bg-white px-2 py-0.5 font-mono text-[10.5px] font-bold text-[#121b1a]">
                  P={detail.node.priority_score.toFixed(1)}
                </span>
                {detail.node.pre_auth_reads > 0 && (
                  <span className="rounded border border-[#b3cdee] bg-[#e6eff9] px-2 py-0.5 font-mono text-[10.5px] font-medium text-[#1d4f8a]">
                    PRE-AUTH ×{detail.node.pre_auth_reads}
                  </span>
                )}
                {detail.node.privilege_delta && (
                  <span className="rounded border border-[#e8cfa3] bg-[#fbf1e1] px-2 py-0.5 font-mono text-[10.5px] font-medium text-[#925510]">
                    PRIVILEGE DELTA
                  </span>
                )}
              </div>

              <div className="studio-card p-3.5 font-mono text-xs space-y-1">
                <div className="font-semibold text-[#121b1a] break-all">
                  {detail.node.repo} :: {detail.node.file_path}:{detail.node.start_line}-{detail.node.end_line}
                </div>
                <div className="text-[11px] text-[#5f726e]">
                  module_group: {detail.node.module_group}
                  {detail.node.ipc_code ? ` · ipc_code: ${detail.node.ipc_code}` : ''}
                </div>
                {detail.node.selinux_callers.length > 0 && (
                  <div className="pt-1 text-[10.5px] text-[#1d4f8a]">
                    SELinux Callers: {detail.node.selinux_callers.join(', ')}
                  </div>
                )}
              </div>

              {detail.findings.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[#495b58]">
                    {t('linkedFindings')} ({detail.findings.length})
                  </div>
                  {detail.findings.map((f) => (
                    <button
                      key={f.finding_id}
                      onClick={() => {
                        onClose();
                        onSelectFinding(f.finding_id);
                      }}
                      className="studio-card flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left hover:border-[#121b1a] transition"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-[#121b1a]">{f.title}</div>
                        <div className="font-mono text-[10.5px] text-[#5f726e]">
                          {f.file_path}:{f.trigger_line} · {f.cwe_id || 'CWE-?'}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <VerdictBadge verdict={f.falsify_verdict} />
                        <ArrowUpRight className="h-3.5 w-3.5 text-[#1d4f8a]" />
                      </div>
                    </button>
                  ))}
                </div>
              )}

              {detail.sessions.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-[#495b58]">{t('linkedTraces')}:</span>
                  {detail.sessions.map((sid) => (
                    <button
                      key={sid}
                      onClick={() => {
                        onClose();
                        onOpenTrace(sid);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2 py-1 font-mono text-[10.5px] text-[#1d4f8a] hover:border-[#1d4f8a]"
                    >
                      <Play className="h-3 w-3" /> {sid}
                    </button>
                  ))}
                </div>
              )}

              <CodeViewer snippet={detail.source_snippet} />

              {Object.keys(detail.node.auth_summary || {}).length > 0 && (
                <div className="studio-card p-3.5">
                  <div className="mb-1.5 text-[11px] font-semibold text-[#5f726e]">{t('staticAuthMeta')}</div>
                  <pre className="overflow-x-auto font-mono text-[10.5px] text-[#374744]">
                    {JSON.stringify(detail.node.auth_summary, null, 2)}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
