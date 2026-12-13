import React, { useEffect, useState } from 'react';
import { ArrowUpRight, Play, X } from 'lucide-react';
import { api } from '../api';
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
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs" onClick={onClose}>
      <div
        className="flex h-full w-full max-w-2xl flex-col border-l border-teal-400/30 bg-[#070b15] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5 bg-[#0a1020]">
          <div className="min-w-0">
            <div className="font-mono text-[10px] font-semibold tracking-wider text-teal-400 uppercase">
              Surface Node Tactical Inspector
            </div>
            <div className="truncate font-mono text-sm font-bold text-slate-100">
              {detail?.node.symbol || nodeId}
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:border-teal-400/50 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {loading || !detail ? (
            <div className="py-12 text-center font-mono text-xs text-slate-500">LOADING NODE TELEMETRY...</div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <NodeStatusBadge status={detail.node.status} />
                <ArchetypePill archetype={detail.node.archetype} />
                <span className="rounded border border-teal-400/35 bg-teal-500/12 px-2 py-0.5 font-mono text-[10.5px] font-bold text-teal-300">
                  PRIORITY {detail.node.priority_score.toFixed(1)}
                </span>
                {detail.node.pre_auth_reads > 0 && (
                  <span className="rounded border border-sky-400/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[10.5px] text-sky-200">
                    PRE-AUTH READS ×{detail.node.pre_auth_reads}
                  </span>
                )}
                {detail.node.privilege_delta && (
                  <span className="rounded border border-amber-400/35 bg-amber-500/15 px-2 py-0.5 font-mono text-[10.5px] text-amber-200">
                    PRIVILEGE DELTA
                  </span>
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#050811] p-3 font-mono text-xs space-y-1">
                <div className="text-slate-200">
                  {detail.node.repo} :: {detail.node.file_path}:{detail.node.start_line}-{detail.node.end_line}
                </div>
                <div className="text-[11px] text-slate-500">
                  module_group: {detail.node.module_group}
                  {detail.node.ipc_code ? ` · ipc_code: ${detail.node.ipc_code}` : ''}
                </div>
                {detail.node.selinux_callers.length > 0 && (
                  <div className="pt-1 text-[10.5px] text-sky-300">
                    SELinux Callers: {detail.node.selinux_callers.join(', ')}
                  </div>
                )}
              </div>

              {/* Linked Findings */}
              {detail.findings.length > 0 && (
                <div className="space-y-2">
                  <div className="font-mono text-[10.5px] font-semibold text-slate-400 uppercase">
                    Linked Findings ({detail.findings.length})
                  </div>
                  {detail.findings.map((f) => (
                    <button
                      key={f.finding_id}
                      onClick={() => {
                        onClose();
                        onSelectFinding(f.finding_id);
                      }}
                      className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#090f1d] px-3 py-2.5 text-left hover:border-teal-400/50 transition"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-slate-100">{f.title}</div>
                        <div className="font-mono text-[10.5px] text-slate-400">
                          {f.file_path}:{f.trigger_line} · {f.cwe_id || 'CWE-?'}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <VerdictBadge verdict={f.falsify_verdict} />
                        <ArrowUpRight className="h-3.5 w-3.5 text-teal-400" />
                      </div>
                    </button>
                  ))}
                </div>
              )}

              {/* Sessions */}
              {detail.sessions.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[10.5px] text-slate-400 uppercase">Traces:</span>
                  {detail.sessions.map((sid) => (
                    <button
                      key={sid}
                      onClick={() => {
                        onClose();
                        onOpenTrace(sid);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-teal-400/35 bg-teal-500/12 px-2 py-1 font-mono text-[10.5px] text-teal-200 hover:bg-teal-500/25"
                    >
                      <Play className="h-3 w-3" /> {sid}
                    </button>
                  ))}
                </div>
              )}

              {/* Source Code Peek */}
              <CodeViewer snippet={detail.source_snippet} />

              {/* Auth Summary JSON */}
              {Object.keys(detail.node.auth_summary || {}).length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-[#050811] p-3">
                  <div className="mb-1 font-mono text-[10px] text-slate-500 uppercase">
                    Static Auth &amp; Sink Metadata
                  </div>
                  <pre className="overflow-x-auto font-mono text-[10.5px] text-slate-300">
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
