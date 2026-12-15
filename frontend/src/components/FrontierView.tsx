import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  FileCode2,
  FolderOpen,
  Layers,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { NodesResponse, SurfaceNodeRow } from '../types';

interface Props {
  ws: string;
  repos: string[];
  onSelectNode: (nodeId: string) => void;
}

type FocusTab = 'hits' | 'audited' | 'unvisited' | 'all';

interface FileGroup {
  filePath: string;
  fileName: string;
  dirPath: string;
  repo: string;
  nodes: SurfaceNodeRow[];
  hitsCount: number;
  auditedCount: number;
  preAuthCount: number;
  maxPriority: number;
}

function splitPath(fp: string): { fileName: string; dirPath: string } {
  const norm = fp.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  if (idx < 0) return { fileName: norm, dirPath: '' };
  return { fileName: norm.slice(idx + 1), dirPath: norm.slice(0, idx) };
}

function humanStatus(status: string, isZh: boolean): { label: string; cls: string } {
  switch (status) {
    case 'CONFIRMED':
      return {
        label: isZh ? '已确认漏洞' : 'Confirmed',
        cls: 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]',
      };
    case 'CANDIDATE':
      return {
        label: isZh ? '疑似待复核' : 'Candidate',
        cls: 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]',
      };
    case 'FALSIFIED':
      return {
        label: isZh ? '证伪已排除' : 'Falsified',
        cls: 'border-[#dcd7cb] bg-[#f4f2ec] text-[#78716c]',
      };
    case 'AUDITED_CLEAN':
      return {
        label: isZh ? '已审无异常' : 'Audited Clean',
        cls: 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]',
      };
    case 'TRIAGED':
      return {
        label: isZh ? '已初筛' : 'Triaged',
        cls: 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]',
      };
    default:
      return {
        label: isZh ? '待审计' : 'Unvisited',
        cls: 'border-[#e2ddd3] bg-white text-[#78716c]',
      };
  }
}

function humanArchetype(archetype: string, isZh: boolean): string {
  const mapZh: Record<string, string> = {
    SA_IPC: 'IPC 服务端',
    DSOFTBUS_NET: '软总线网络',
    MEDIA_PARSER: '媒体解析',
    ENGINE_SUBDIR: '引擎子模块',
    NATIVE_SINK: '原生 Sink',
  };
  const mapEn: Record<string, string> = {
    SA_IPC: 'SA IPC Service',
    DSOFTBUS_NET: 'DSoftBus Net',
    MEDIA_PARSER: 'Media Parser',
    ENGINE_SUBDIR: 'Engine Module',
    NATIVE_SINK: 'Native Sink',
  };
  return (isZh ? mapZh : mapEn)[archetype] || archetype;
}

function priorityTier(score: number, isZh: boolean): { label: string; cls: string } {
  if (score >= 70) {
    return {
      label: isZh ? `高危热点 · ${score.toFixed(0)}` : `Hotspot · ${score.toFixed(0)}`,
      cls: 'border-[#ecc3b8] bg-[#fdf5f3] text-[#b83b24]',
    };
  }
  if (score >= 45) {
    return {
      label: isZh ? `重点入口 · ${score.toFixed(0)}` : `Priority · ${score.toFixed(0)}`,
      cls: 'border-[#c7d4f2] bg-[#eef2fb] text-[#1e40af]',
    };
  }
  return {
    label: isZh ? `常规 · ${score.toFixed(0)}` : `Normal · ${score.toFixed(0)}`,
    cls: 'border-[#e2ddd3] bg-[#faf8f4] text-[#57534e]',
  };
}

export function FrontierView({ ws, repos, onSelectNode }: Props) {
  const { lang, t } = useI18n();
  const isZh = lang === 'zh';

  const [data, setData] = useState<NodesResponse | null>(null);
  const [focus, setFocus] = useState<FocusTab>('audited');
  const [repo, setRepo] = useState('');
  const [preAuth, setPreAuth] = useState(false);
  const [q, setQ] = useState('');
  const [loading, setLoading] = useState(false);

  const [expandedFiles, setExpandedFiles] = useState<Record<string, boolean>>({});
  const [visibleFileCount, setVisibleFileCount] = useState(8);
  const autoFallbackWsRef = useRef<string | null>(null);

  // Reset pagination & auto-fallback when switching workspace
  useEffect(() => {
    autoFallbackWsRef.current = null;
    setVisibleFileCount(8);
    setFocus('audited');
  }, [ws]);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .nodes(ws, {
        repo: repo || undefined,
        focus,
        pre_auth: preAuth || undefined,
        q: q || undefined,
        limit: 240,
      })
      .then((res) => {
        if (!alive) return;
        // If workspace was only statically mapped (0 audited nodes yet), smoothly switch to 'all' once
        if (
          focus === 'audited' &&
          autoFallbackWsRef.current !== ws &&
          res.status_counts &&
          res.status_counts.audited === 0 &&
          res.status_counts.all > 0
        ) {
          autoFallbackWsRef.current = ws;
          setFocus('all');
          return;
        }
        setData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [ws, repo, focus, preAuth, q]);

  // Group nodes cleanly by source file so humans browse files -> entry functions instead of a 160-row wall
  const fileGroups = useMemo<FileGroup[]>(() => {
    const map = new Map<string, FileGroup>();
    for (const n of data?.nodes || []) {
      const existing = map.get(n.file_path);
      const isHit = n.status === 'CONFIRMED' || n.status === 'CANDIDATE' || (n.survived_count || 0) > 0;
      const isAudited = n.status !== 'UNVISITED';
      if (existing) {
        existing.nodes.push(n);
        if (isHit) existing.hitsCount += 1;
        if (isAudited) existing.auditedCount += 1;
        if (n.pre_auth_reads > 0) existing.preAuthCount += 1;
        existing.maxPriority = Math.max(existing.maxPriority, n.priority_score);
      } else {
        const { fileName, dirPath } = splitPath(n.file_path);
        map.set(n.file_path, {
          filePath: n.file_path,
          fileName,
          dirPath,
          repo: n.repo,
          nodes: [n],
          hitsCount: isHit ? 1 : 0,
          auditedCount: isAudited ? 1 : 0,
          preAuthCount: n.pre_auth_reads > 0 ? 1 : 0,
          maxPriority: n.priority_score,
        });
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      if (a.hitsCount !== b.hitsCount) return b.hitsCount - a.hitsCount;
      if (a.auditedCount !== b.auditedCount) return b.auditedCount - a.auditedCount;
      return b.maxPriority - a.maxPriority;
    });
  }, [data?.nodes]);

  // Auto-expand only the top 2 highest-signal files so the view stays airy and readable
  useEffect(() => {
    const next: Record<string, boolean> = {};
    fileGroups.slice(0, 2).forEach((g) => {
      next[g.filePath] = true;
    });
    setExpandedFiles(next);
    setVisibleFileCount(8);
  }, [fileGroups]);

  const counts = data?.status_counts || {
    all: data?.total ?? 0,
    hits: 0,
    audited: 0,
    unvisited: 0,
  };

  const visibleGroups = fileGroups.slice(0, visibleFileCount);
  const allVisibleExpanded =
    visibleGroups.length > 0 && visibleGroups.every((g) => Boolean(expandedFiles[g.filePath]));

  const toggleAllVisible = () => {
    const next: Record<string, boolean> = { ...expandedFiles };
    const target = !allVisibleExpanded;
    visibleGroups.forEach((g) => {
      next[g.filePath] = target;
    });
    setExpandedFiles(next);
  };

  const tabs: { key: FocusTab; label: string; count: number; accent?: boolean }[] = [
    { key: 'hits', label: isZh ? '漏洞命中' : 'Hits', count: counts.hits, accent: counts.hits > 0 },
    { key: 'audited', label: isZh ? '已审计' : 'Audited', count: counts.audited },
    { key: 'unvisited', label: isZh ? '待挖掘队列' : 'Unvisited', count: counts.unvisited },
    { key: 'all', label: isZh ? '全部入口' : 'All Entries', count: counts.all },
  ];

  return (
    <div className="space-y-4">
      {/* Calm Semantic Filter Bar */}
      <div className="studio-card space-y-3 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {/* 4 Human-Friendly Focus Tabs */}
          <div className="inline-flex flex-wrap rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 text-xs">
            {tabs.map((tb) => (
              <button
                key={tb.key}
                onClick={() => setFocus(tb.key)}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-medium transition ${
                  focus === tb.key
                    ? 'bg-white font-semibold text-[#18181b] shadow-2xs'
                    : 'text-[#57534e] hover:text-[#18181b]'
                }`}
              >
                <span>{tb.label}</span>
                <span
                  className={`rounded-full px-1.5 py-0.2 font-mono text-[10.5px] ${
                    tb.accent
                      ? 'bg-[#fbece8] font-bold text-[#b83b24]'
                      : focus === tb.key
                      ? 'bg-[#f4f2ec] text-[#18181b]'
                      : 'text-[#8c857b]'
                  }`}
                >
                  {tb.count}
                </span>
              </button>
            ))}
          </div>

          {/* Summary & Expand/Collapse */}
          <div className="flex items-center gap-2 text-xs text-[#78716c]">
            <span className="font-mono text-[11px]">
              {isZh
                ? `共 ${fileGroups.length} 个源码文件 · ${data?.total ?? 0} 个入口`
                : `${fileGroups.length} source files · ${data?.total ?? 0} entries`}
            </span>
            {visibleGroups.length > 0 && (
              <button
                onClick={toggleAllVisible}
                className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1 text-[11px] font-medium text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]"
              >
                {allVisibleExpanded
                  ? isZh
                    ? '全部折叠'
                    : 'Collapse All'
                  : isZh
                  ? '全部展开'
                  : 'Expand All'}
              </button>
            )}
          </div>
        </div>

        {/* Search + Pre-Auth + Optional Repo Selector */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-[#8c857b]" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={
                isZh
                  ? '按文件名或函数名搜索（例如 audio_service / HandleRequest）...'
                  : 'Search file name or function symbol...'
              }
              className="w-full rounded-md border border-[#d6d0c4] bg-[#faf8f4] py-1.5 pr-3 pl-8 text-xs text-[#18181b] placeholder:text-[#a8a29e] outline-none focus:border-[#18181b] focus:bg-white"
            />
          </div>

          {repos.length > 1 && (
            <select
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              className="rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs text-[#18181b] outline-none focus:border-[#18181b]"
            >
              <option value="">{t('allRepos')}</option>
              {repos.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          )}

          <button
            onClick={() => setPreAuth((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition ${
              preAuth
                ? 'border-[#1e40af] bg-[#eef2fb] text-[#1e40af]'
                : 'border-[#d6d0c4] bg-white text-[#57534e] hover:border-[#18181b] hover:text-[#18181b]'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            {isZh ? '仅看鉴权前高危入口' : 'Pre-Auth Hotspots Only'}
          </button>
        </div>
      </div>

      {/* File-Grouped Collapsible Surface Explorer */}
      {loading && !data ? (
        <div className="studio-card p-10 text-center font-mono text-xs text-[#78716c]">
          {isZh ? '正在整理攻击面文件分组...' : 'Organizing attack surface by source file...'}
        </div>
      ) : fileGroups.length === 0 ? (
        <div className="studio-card flex flex-col items-center justify-center gap-2 p-10 text-center">
          <FolderOpen className="h-6 w-6 text-[#a8a29e]" />
          <div className="text-xs font-medium text-[#57534e]">
            {focus === 'hits'
              ? isZh
                ? '当前筛选范围内还没有已命中或待复核漏洞。'
                : 'No confirmed or candidate hits in this scope.'
              : isZh
              ? '当前筛选条件下没有匹配的攻击面入口。'
              : 'No attack surface entries match your filter.'}
          </div>
          {focus !== 'all' && (
            <button
              onClick={() => setFocus('all')}
              className="mt-1 rounded-md border border-[#d6d0c4] bg-white px-3 py-1 text-xs font-medium text-[#18181b] hover:border-[#18181b]"
            >
              {isZh ? '查看全部入口' : 'Show All Entries'}
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {visibleGroups.map((group) => {
            const isOpen = Boolean(expandedFiles[group.filePath]);
            const pct = Math.round((group.auditedCount / Math.max(1, group.nodes.length)) * 100);

            return (
              <div key={group.filePath} className="studio-card overflow-hidden">
                {/* Clean File Group Header */}
                <button
                  type="button"
                  onClick={() =>
                    setExpandedFiles((prev) => ({ ...prev, [group.filePath]: !prev[group.filePath] }))
                  }
                  className="flex w-full flex-wrap items-center justify-between gap-3 bg-[#faf8f4] px-4 py-3 text-left transition hover:bg-[#f4f1ea]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 shrink-0 text-[#57534e]" />
                    ) : (
                      <ChevronRight className="h-4 w-4 shrink-0 text-[#8c857b]" />
                    )}
                    <FileCode2
                      className={`h-4 w-4 shrink-0 ${
                        group.hitsCount > 0 ? 'text-[#b83b24]' : 'text-[#1e40af]'
                      }`}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-bold text-[#18181b]">{group.fileName}</span>
                        {group.hitsCount > 0 && (
                          <span className="rounded border border-[#ecc3b8] bg-[#fbece8] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#a6341f]">
                            {group.hitsCount} {isZh ? '处命中' : 'hits'}
                          </span>
                        )}
                        {group.preAuthCount > 0 && (
                          <span className="rounded border border-[#c7d4f2] bg-[#eef2fb] px-1.5 py-0.5 text-[10.5px] font-medium text-[#1e40af]">
                            {isZh ? `鉴权前入口 ×${group.preAuthCount}` : `Pre-auth ×${group.preAuthCount}`}
                          </span>
                        )}
                      </div>
                      {group.dirPath && (
                        <div className="mt-0.5 truncate font-mono text-[11px] text-[#78716c]">
                          {group.dirPath}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Right File Progress Pill */}
                  <div className="flex shrink-0 items-center gap-3">
                    <div className="w-28">
                      <div className="flex items-center justify-between font-mono text-[10.5px] text-[#57534e]">
                        <span>
                          {group.auditedCount}/{group.nodes.length} {isZh ? '已审' : 'audited'}
                        </span>
                        <span>P{group.maxPriority.toFixed(0)}</span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-[#e6e2d8]">
                        <div
                          className={`h-full rounded-full ${
                            group.hitsCount > 0 ? 'bg-[#b83b24]' : 'bg-[#157a54]'
                          }`}
                          style={{ width: `${Math.min(100, pct)}%` }}
                        />
                      </div>
                    </div>
                  </div>
                </button>

                {/* Expanded Spacious Entry Cards */}
                {isOpen && (
                  <div className="divide-y divide-[#ece8df] border-t border-[#e2ddd3] bg-white">
                    {group.nodes.map((n) => {
                      const st = humanStatus(n.status, isZh);
                      const pri = priorityTier(n.priority_score, isZh);
                      const hasFinding = (n.finding_count || 0) > 0;

                      return (
                        <div
                          key={n.node_id}
                          onClick={() => onSelectNode(n.node_id)}
                          className="group flex cursor-pointer flex-col gap-2 px-5 py-3.5 transition hover:bg-[#faf8f4]"
                        >
                          {/* Line 1: Status + Function Name + Line Range + Priority */}
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex min-w-0 flex-wrap items-center gap-2">
                              <span
                                className={`shrink-0 rounded border px-2 py-0.5 text-[11px] font-semibold ${st.cls}`}
                              >
                                {st.label}
                              </span>
                              <span
                                className="truncate font-mono text-[13px] font-bold text-[#18181b]"
                                title={n.symbol}
                              >
                                {n.symbol}
                              </span>
                              <span className="font-mono text-[11.5px] text-[#78716c]">
                                L{n.start_line}–{n.end_line}
                              </span>
                              {hasFinding && (
                                <span className="rounded bg-[#fdf5f3] px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#b83b24]">
                                  {n.finding_count} {isZh ? '条发现' : 'findings'}
                                </span>
                              )}
                            </div>

                            <span
                              className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${pri.cls}`}
                            >
                              {pri.label}
                            </span>
                          </div>

                          {/* Line 2: Human-Readable Risk Explanations + Action Cue */}
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
                            <div className="flex flex-wrap items-center gap-2 text-[#57534e]">
                              <span className="inline-flex items-center gap-1 rounded bg-[#f4f2ec] px-2 py-0.5 text-[11px] text-[#57534e]">
                                <Layers className="h-3 w-3 text-[#78716c]" />
                                {humanArchetype(n.archetype, isZh)}
                              </span>
                              {n.ipc_code && (
                                <span className="font-mono text-[11px] text-[#57534e]">
                                  IPC: {n.ipc_code}
                                </span>
                              )}
                              {n.pre_auth_reads > 0 && (
                                <span className="rounded bg-[#eef2fb] px-2 py-0.5 text-[11px] font-medium text-[#1e40af]">
                                  {isZh
                                    ? `鉴权前读取输入 ${n.pre_auth_reads} 处`
                                    : `${n.pre_auth_reads} pre-auth input reads`}
                                </span>
                              )}
                              {n.privilege_delta && (
                                <span className="rounded bg-[#fdf4e3] px-2 py-0.5 text-[11px] font-medium text-[#945611]">
                                  {isZh ? '跨权限边界调用' : 'Cross-privilege boundary'}
                                </span>
                              )}
                              {n.selinux_callers.length > 0 && (
                                <span className="text-[11px] text-[#78716c]">
                                  {isZh
                                    ? `${n.selinux_callers.length} 个 SELinux 调用域`
                                    : `${n.selinux_callers.length} SELinux caller domains`}
                                </span>
                              )}
                            </div>

                            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#78716c] transition group-hover:text-[#18181b]">
                              {isZh ? '查看源码与证据' : 'Inspect source & evidence'}
                              <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}

          {/* Calm Pagination Footer */}
          {fileGroups.length > visibleFileCount && (
            <div className="flex justify-center pt-1">
              <button
                onClick={() => setVisibleFileCount((n) => n + 8)}
                className="rounded-md border border-[#d6d0c4] bg-white px-4 py-2 text-xs font-semibold text-[#18181b] shadow-2xs transition hover:border-[#18181b] hover:bg-[#faf8f4]"
              >
                {isZh
                  ? `展开更多文件（剩余 ${fileGroups.length - visibleFileCount} 个文件）`
                  : `Show More Files (${fileGroups.length - visibleFileCount} remaining)`}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
