import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n';
import type { GraphData, GraphFinding, GraphNode } from '../types';

interface Props {
  data: GraphData | null;
  onSelectNode: (nodeId: string) => void;
  onSelectFinding: (findingId: string) => void;
}

type FilterMode = 'ALL' | 'AUDITED' | 'SURVIVED' | 'PRE_AUTH';

export function TopologyBoard({ data, onSelectNode, onSelectFinding }: Props) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<FilterMode>('ALL');
  const [hoverText, setHoverText] = useState<string>('');

  const W = 940;
  const H = 430;

  const diagram = useMemo(() => {
    if (!data) {
      return {
        repos: [] as { name: string; x: number; y: number }[],
        modules: [] as { id: string; repo: string; label: string; count: number; survived: number; x: number; y: number }[],
        nodes: [] as { node: GraphNode; x: number; y: number; mx: number; my: number }[],
        findings: [] as { f: GraphFinding; x: number; y: number; nx: number; ny: number }[],
      };
    }

    const repoNames = Array.from(new Set(data.clusters.map((c) => c.repo))).slice(0, 4);
    const repoMap = new Map<string, { x: number; y: number }>();
    const repos = repoNames.map((name, i) => {
      const y = repoNames.length === 1 ? H / 2 : 76 + (i / Math.max(1, repoNames.length - 1)) * (H - 152);
      repoMap.set(name, { x: 86, y });
      return { name, x: 86, y };
    });

    const topModules = data.clusters.slice(0, 8);
    const modMap = new Map<string, { x: number; y: number }>();
    const modules = topModules.map((c, i) => {
      const y = topModules.length === 1 ? H / 2 : 56 + (i / Math.max(1, topModules.length - 1)) * (H - 112);
      modMap.set(c.cluster_id, { x: 288, y });
      return {
        id: c.cluster_id,
        repo: c.repo,
        label: c.module_group.split('/').slice(-1)[0] || c.module_group,
        count: c.node_count,
        survived: c.survived_count,
        x: 288,
        y,
      };
    });

    const filteredNodes = data.nodes
      .filter((n) => {
        if (!modMap.has(n.cluster_id)) return false;
        if (filter === 'AUDITED') return n.status !== 'UNVISITED';
        if (filter === 'SURVIVED') return n.best_verdict === 'SURVIVED';
        if (filter === 'PRE_AUTH') return n.pre_auth_reads > 0 || n.privilege_delta;
        return true;
      })
      .slice(0, 14);

    const nodeMap = new Map<string, { x: number; y: number }>();
    const nodes = filteredNodes.map((node, i) => {
      const y = filteredNodes.length === 1 ? H / 2 : 44 + (i / Math.max(1, filteredNodes.length - 1)) * (H - 88);
      const mp = modMap.get(node.cluster_id) || { x: 288, y: H / 2 };
      nodeMap.set(node.node_id, { x: 545, y });
      return { node, x: 545, y, mx: mp.x, my: mp.y };
    });

    const filteredFindings = data.findings
      .filter((f) => {
        if (filter === 'SURVIVED' && f.falsify_verdict !== 'SURVIVED') return false;
        return nodeMap.has(f.node_id);
      })
      .slice(0, 10);

    const findings = filteredFindings.map((f, i) => {
      const y = filteredFindings.length === 1 ? H / 2 : 54 + (i / Math.max(1, filteredFindings.length - 1)) * (H - 108);
      const np = nodeMap.get(f.node_id) || { x: 545, y: H / 2 };
      return { f, x: 805, y, nx: np.x, ny: np.y };
    });

    return { repos, modules, nodes, findings };
  }, [data, filter]);

  const bezier = (x1: number, y1: number, x2: number, y2: number) => {
    const cx = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
  };

  return (
    <div className="studio-card overflow-hidden">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2ddd3] bg-[#faf8f4] px-4 py-2.5">
        <div>
          <div className="text-xs font-semibold text-[#18181b]">{t('topoTitle')}</div>
          <div className="font-mono text-[10.5px] text-[#78716c]">{t('topoSub')}</div>
        </div>
        <div className="flex items-center gap-1 rounded-md border border-[#dcd7cb] bg-[#f2efe8] p-0.5 font-mono text-[10.5px]">
          {(
            [
              ['ALL', 'ALL'],
              ['AUDITED', 'AUDITED'],
              ['SURVIVED', 'SURVIVED'],
              ['PRE_AUTH', 'PRE-AUTH'],
            ] as [FilterMode, string][]
          ).map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setFilter(k)}
              className={`rounded px-2 py-0.5 transition ${
                filter === k
                  ? 'bg-white text-[#18181b] font-semibold shadow-2xs'
                  : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {/* Architectural Blueprint Flow SVG */}
      <div className="drafting-canvas relative w-full overflow-x-auto">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-[430px] w-full min-w-[780px] select-none">
          {/* Column Guides & Micro Labels */}
          <g className="font-mono" fontSize="9.5" fill="#8c857b" fontWeight="600" letterSpacing="1">
            <text x="86" y="22" textAnchor="middle">01 · REPOSITORY</text>
            <text x="288" y="22" textAnchor="middle">02 · MODULES</text>
            <text x="545" y="22" textAnchor="middle">03 · SURFACE (∀)</text>
            <text x="805" y="22" textAnchor="middle">04 · FINDINGS (∃)</text>
          </g>

          {/* Edges: Repo -> Modules */}
          {diagram.modules.map((m) => {
            const rp = diagram.repos.find((r) => r.name === m.repo);
            if (!rp) return null;
            return (
              <path
                key={`rm-${m.id}`}
                d={bezier(rp.x + 68, rp.y, m.x - 68, m.y)}
                fill="none"
                stroke={m.survived > 0 ? '#1e40af' : '#d6d0c4'}
                strokeWidth={m.survived > 0 ? 1.4 : 1}
                opacity={m.survived > 0 ? 0.55 : 0.8}
              />
            );
          })}

          {/* Edges: Modules -> Surface Nodes */}
          {diagram.nodes.map((pn) => (
            <path
              key={`mn-${pn.node.node_id}`}
              d={bezier(pn.mx + 68, pn.my, pn.x - 95, pn.y)}
              fill="none"
              stroke={
                pn.node.best_verdict === 'SURVIVED'
                  ? '#157a54'
                  : pn.node.pre_auth_reads > 0
                  ? '#1e40af'
                  : '#d6d0c4'
              }
              strokeWidth={pn.node.best_verdict === 'SURVIVED' ? 1.5 : 1}
              opacity={pn.node.status === 'UNVISITED' ? 0.55 : 0.85}
            />
          ))}

          {/* Edges: Surface Nodes -> Findings */}
          {diagram.findings.map((pf) => {
            const survived = pf.f.falsify_verdict === 'SURVIVED';
            const killed = pf.f.falsify_verdict === 'KILLED_FP';
            return (
              <path
                key={`nf-${pf.f.finding_id}`}
                d={bezier(pf.nx + 95, pf.ny, pf.x - 102, pf.y)}
                fill="none"
                stroke={survived ? '#157a54' : killed ? '#b83b24' : '#9a5b13'}
                strokeWidth={survived ? 1.9 : 1.2}
                strokeDasharray={killed ? '4 3' : undefined}
                opacity={survived ? 0.9 : 0.7}
              />
            );
          })}

          {/* Column 1: Repo Blocks */}
          {diagram.repos.map((r) => (
            <g key={r.name} transform={`translate(${r.x - 68}, ${r.y - 18})`}>
              <rect width="136" height="36" rx="6" fill="#18181b" />
              <text x="68" y="21" textAnchor="middle" className="font-mono" fontSize="10" fontWeight="600" fill="#f4f2ec">
                {r.name.length > 18 ? r.name.slice(0, 17) + '…' : r.name}
              </text>
            </g>
          ))}

          {/* Column 2: Module Cards */}
          {diagram.modules.map((m) => (
            <g key={m.id} transform={`translate(${m.x - 68}, ${m.y - 16})`}>
              <rect
                width="136"
                height="32"
                rx="6"
                fill="#ffffff"
                stroke={m.survived > 0 ? '#1e40af' : '#d6d0c4'}
                strokeWidth={m.survived > 0 ? 1.4 : 1}
              />
              <text x="10" y="19.5" className="font-mono" fontSize="10" fontWeight="600" fill="#18181b">
                {m.label.length > 14 ? m.label.slice(0, 13) + '…' : m.label}
              </text>
              <text x="126" y="19.5" textAnchor="end" className="font-mono" fontSize="9.5" fill="#78716c">
                {m.count}
              </text>
            </g>
          ))}

          {/* Column 3: Surface Nodes (∀) */}
          {diagram.nodes.map(({ node, x, y }) => {
            const preAuth = node.pre_auth_reads > 0 || node.privilege_delta;
            const survived = node.best_verdict === 'SURVIVED';
            return (
              <g
                key={node.node_id}
                transform={`translate(${x - 95}, ${y - 12})`}
                className="cursor-pointer"
                onClick={() => onSelectNode(node.node_id)}
                onMouseEnter={() =>
                  setHoverText(
                    `${node.symbol} · ${node.file_path}:${node.start_line}-${node.end_line} · P=${node.priority_score.toFixed(1)}`
                  )
                }
                onMouseLeave={() => setHoverText('')}
              >
                <rect
                  width="190"
                  height="24"
                  rx="5"
                  fill="#ffffff"
                  stroke={survived ? '#157a54' : preAuth ? '#1e40af' : '#dcd7cb'}
                  strokeWidth={survived || preAuth ? 1.3 : 1}
                />
                <circle
                  cx="10"
                  cy="12"
                  r="3.2"
                  fill={survived ? '#157a54' : preAuth ? '#1e40af' : '#a8a29e'}
                />
                <text x="19" y="15.5" className="font-mono" fontSize="9.5" fill="#18181b">
                  {node.symbol.length > 20 ? node.symbol.slice(0, 19) + '…' : node.symbol}
                </text>
                <text x="183" y="15.5" textAnchor="end" className="font-mono" fontSize="9" fill="#78716c">
                  {node.priority_score.toFixed(0)}
                </text>
              </g>
            );
          })}

          {/* Column 4: Findings (∃) */}
          {diagram.findings.map(({ f, x, y }) => {
            const survived = f.falsify_verdict === 'SURVIVED';
            const killed = f.falsify_verdict === 'KILLED_FP';
            const shortLoc = `${f.file_path.split('/').slice(-1)[0]}:${f.trigger_line}`;
            return (
              <g
                key={f.finding_id}
                transform={`translate(${x - 102}, ${y - 14})`}
                className="cursor-pointer"
                onClick={() => onSelectFinding(f.finding_id)}
                onMouseEnter={() => setHoverText(`[${f.falsify_verdict}] ${f.title} (${f.file_path}:${f.trigger_line})`)}
                onMouseLeave={() => setHoverText('')}
              >
                <rect
                  width="204"
                  height="28"
                  rx="6"
                  fill={survived ? '#eef8f2' : killed ? '#fdf0ed' : '#fdf7eb'}
                  stroke={survived ? '#157a54' : killed ? '#b83b24' : '#b45309'}
                  strokeWidth="1.2"
                />
                <text
                  x="10"
                  y="12.5"
                  className="font-mono"
                  fontSize="9"
                  fontWeight="700"
                  fill={survived ? '#156a49' : killed ? '#a6341f' : '#945611'}
                >
                  {survived ? '✓' : killed ? '×' : '·'} {f.cwe_id || 'CWE-?'} · {f.onsite_score.toFixed(2)}
                </text>
                <text x="10" y="23" className="font-mono" fontSize="9" fill="#44403c">
                  {shortLoc.length > 26 ? shortLoc.slice(0, 25) + '…' : shortLoc}
                </text>
                {f.intro_commit && (
                  <circle cx="192" cy="14" r="3.5" fill="#9a5b13" />
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Footer Status & Legend Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#e2ddd3] bg-[#faf8f4] px-4 py-2 font-mono text-[10.5px] text-[#78716c]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#157a54]" /> {t('topoLegendSurvived')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#b83b24]" /> {t('topoLegendKilled')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#1e40af]" /> {t('topoLegendPreAuth')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#9a5b13]" /> {t('topoLegendBisect')}
          </span>
        </div>
        <div className="truncate max-w-md text-[#44403c]">{hoverText || `${data?.nodes.length ?? 0} nodes · ${data?.findings.length ?? 0} findings`}</div>
      </div>
    </div>
  );
}
