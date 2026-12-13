import React, { useMemo, useRef, useState } from 'react';
import { Crosshair, Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import type { GraphData, GraphFinding, GraphNode } from '../types';

interface Props {
  data: GraphData | null;
  onSelectNode: (nodeId: string) => void;
  onSelectFinding: (findingId: string) => void;
}

interface PositionedNode {
  node: GraphNode;
  x: number;
  y: number;
  r: number;
  cx: number;
  cy: number;
}

interface PositionedFinding {
  finding: GraphFinding;
  x: number;
  y: number;
  px: number;
  py: number;
  bisectX?: number;
  bisectY?: number;
}

type FilterMode = 'ALL' | 'AUDITED' | 'SURVIVED' | 'PRE_AUTH';

export function ConstellationCanvas({ data, onSelectNode, onSelectFinding }: Props) {
  const [filter, setFilter] = useState<FilterMode>('ALL');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragOrigin = useRef({ x: 0, y: 0, panX: 0, panY: 0 });
  const [hover, setHover] = useState<
    | { kind: 'node'; item: GraphNode; x: number; y: number }
    | { kind: 'finding'; item: GraphFinding; x: number; y: number }
    | null
  >(null);

  const W = 960;
  const H = 560;
  const CX = 465;
  const CY = 285;

  const layout = useMemo(() => {
    if (!data) {
      return {
        clusters: [] as { id: string; label: string; x: number; y: number; survived: number; total: number }[],
        nodes: [] as PositionedNode[],
        findings: [] as PositionedFinding[],
      };
    }

    const activeClusters = data.clusters.slice(0, 14);
    const clusterPos = new Map<string, { x: number; y: number; angle: number }>();
    const positionedClusters = activeClusters.map((c, idx) => {
      const n = Math.max(1, activeClusters.length);
      const angle = (idx / n) * Math.PI * 2 - Math.PI / 2;
      const ringR = idx % 2 === 0 ? 132 : 178;
      const x = CX + Math.cos(angle) * ringR * 1.38;
      const y = CY + Math.sin(angle) * ringR * 0.96;
      clusterPos.set(c.cluster_id, { x, y, angle });
      return {
        id: c.cluster_id,
        label: c.module_group.split('/').slice(-1)[0] || c.module_group,
        x,
        y,
        survived: c.survived_count,
        total: c.node_count,
      };
    });

    const filteredNodes = data.nodes.filter((n) => {
      if (filter === 'AUDITED') return n.status !== 'UNVISITED';
      if (filter === 'SURVIVED') return n.best_verdict === 'SURVIVED';
      if (filter === 'PRE_AUTH') return n.pre_auth_reads > 0 || n.privilege_delta;
      return true;
    });

    const groupCounter = new Map<string, number>();
    const nodePosMap = new Map<string, PositionedNode>();
    const positionedNodes: PositionedNode[] = [];

    for (const node of filteredNodes) {
      const cpos = clusterPos.get(node.cluster_id) || { x: CX + 220, y: CY, angle: 0 };
      const idx = groupCounter.get(node.cluster_id) || 0;
      groupCounter.set(node.cluster_id, idx + 1);
      // Golden-angle orbital spiral around module cluster
      const a = cpos.angle + idx * 2.3999632;
      const dist = 20 + Math.sqrt(idx + 1) * 14.5;
      const x = cpos.x + Math.cos(a) * dist * 1.1;
      const y = cpos.y + Math.sin(a) * dist * 0.88;
      const r = Math.max(3.6, Math.min(8.2, 3.2 + (node.priority_score / 100) * 4.2));
      const pn: PositionedNode = { node, x, y, r, cx: cpos.x, cy: cpos.y };
      nodePosMap.set(node.node_id, pn);
      positionedNodes.push(pn);
    }

    const fCounter = new Map<string, number>();
    const positionedFindings: PositionedFinding[] = [];
    for (const f of data.findings) {
      if (filter === 'SURVIVED' && f.falsify_verdict !== 'SURVIVED') continue;
      const parent = nodePosMap.get(f.node_id);
      if (!parent) continue;
      const k = fCounter.get(f.node_id) || 0;
      fCounter.set(f.node_id, k + 1);
      const outAngle = Math.atan2(parent.y - CY, parent.x - CX) + (k - 0.5) * 0.34;
      const leap = f.falsify_verdict === 'SURVIVED' ? 66 + k * 14 : 38 + k * 10;
      const fx = Math.max(36, Math.min(W - 44, parent.x + Math.cos(outAngle) * leap));
      const fy = Math.max(36, Math.min(H - 36, parent.y + Math.sin(outAngle) * leap));
      const item: PositionedFinding = {
        finding: f,
        x: fx,
        y: fy,
        px: parent.x,
        py: parent.y,
      };
      if (f.intro_commit) {
        item.bisectX = fx + Math.cos(outAngle - 0.55) * 28;
        item.bisectY = fy + Math.sin(outAngle - 0.55) * 28;
      }
      positionedFindings.push(item);
    }

    return { clusters: positionedClusters, nodes: positionedNodes, findings: positionedFindings };
  }, [data, filter]);

  const onMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    setDragging(true);
    dragOrigin.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
  };

  const onMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!dragging) return;
    setPan({
      x: dragOrigin.current.panX + (e.clientX - dragOrigin.current.x),
      y: dragOrigin.current.panY + (e.clientY - dragOrigin.current.y),
    });
  };

  const onMouseUp = () => setDragging(false);

  const onWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.12 : -0.12;
    setZoom((z) => Math.max(0.6, Math.min(2.6, Number((z + delta).toFixed(2)))));
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div className="instrument-panel instrument-panel-reticle relative overflow-hidden">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-4 py-2.5 bg-[#080d1a]/80">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex h-2 w-2 rounded-full bg-teal-400 shadow-[0_0_8px_#2dd4bf]" />
          <span className="font-mono text-xs font-semibold tracking-wider text-slate-100 uppercase">
            Active SLAM Constellation · ∀ Frontier → ∃ Root Cause
          </span>
          <span className="hidden sm:inline font-mono text-[10.5px] text-slate-500">
            ({layout.nodes.length} nodes · {layout.findings.length} findings)
          </span>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-md border border-slate-800 bg-[#050811] p-0.5 font-mono text-[10px]">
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
                className={`rounded px-2 py-1 transition ${
                  filter === k
                    ? 'bg-teal-500/20 text-teal-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 rounded-md border border-slate-800 bg-[#050811] p-0.5">
            <button
              onClick={() => setZoom((z) => Math.min(2.6, Number((z + 0.2).toFixed(2))))}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-teal-300"
              title="Zoom in"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.2).toFixed(2))))}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-teal-300"
              title="Zoom out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={resetView}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-teal-300"
              title="Reset view"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Interactive Constellation SVG */}
      <div className="relative h-[470px] w-full bg-[#04070e] select-none">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className={`h-full w-full ${dragging ? 'cursor-grabbing' : 'cursor-grab'}`}
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={() => {
            setDragging(false);
            setHover(null);
          }}
          onWheel={onWheel}
        >
          <defs>
            <radialGradient id="slamCenterGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.28" />
              <stop offset="50%" stopColor="#14b8a6" stopOpacity="0.07" />
              <stop offset="100%" stopColor="#04070e" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="sweepWedge" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.11" />
              <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0" />
            </linearGradient>
            <linearGradient id="survivedEdge" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#38bdf8" />
              <stop offset="100%" stopColor="#34d399" />
            </linearGradient>
            <filter id="cGlow" x="-60%" y="-60%" width="220%" height="220%">
              <feGaussianBlur stdDeviation="3.5" result="b" />
              <feMerge>
                <feMergeNode in="b" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <g transform={`translate(${pan.x + W / 2}, ${pan.y + H / 2}) scale(${zoom}) translate(${-W / 2}, ${-H / 2})`}>
            {/* Active SLAM Radar Range Rings */}
            <circle cx={CX} cy={CY} r="265" fill="url(#slamCenterGlow)" />
            <g fill="none" stroke="#1e293b" strokeWidth="0.9" opacity="0.65">
              <circle cx={CX} cy={CY} r="92" strokeDasharray="3 5" />
              <circle cx={CX} cy={CY} r="172" strokeDasharray="3 7" />
              <circle cx={CX} cy={CY} r="252" strokeDasharray="2 9" />
              <line x1={CX - 280} y1={CY} x2={CX + 280} y2={CY} opacity="0.32" />
              <line x1={CX} y1={CY - 260} x2={CX} y2={CY + 260} opacity="0.32" />
            </g>

            {/* Delicate Rotating Radar Sweep */}
            <g className="radar-sweep" style={{ transformOrigin: `${CX}px ${CY}px` }}>
              <path
                d={`M ${CX} ${CY} L ${CX + 250} ${CY} A 250 250 0 0 1 ${CX + 216} ${CY + 125} Z`}
                fill="url(#sweepWedge)"
              />
            </g>

            {/* Center -> Cluster Orbital Spokes */}
            {layout.clusters.map((c) => (
              <g key={c.id}>
                <line
                  x1={CX}
                  y1={CY}
                  x2={c.x}
                  y2={c.y}
                  stroke={c.survived > 0 ? '#14b8a6' : '#1e293b'}
                  strokeWidth={c.survived > 0 ? 1.15 : 0.85}
                  strokeDasharray={c.survived > 0 ? undefined : '3 4'}
                  opacity={c.survived > 0 ? 0.55 : 0.6}
                />
                <circle
                  cx={c.x}
                  cy={c.y}
                  r="14"
                  fill="#07101f"
                  stroke={c.survived > 0 ? '#2dd4bf' : '#334155'}
                  strokeWidth="1"
                  opacity="0.7"
                />
                <text
                  x={c.x}
                  y={c.y + 24}
                  textAnchor="middle"
                  className="font-mono"
                  fontSize="9"
                  fill={c.survived > 0 ? '#5eead4' : '#64748b'}
                >
                  {c.label.slice(0, 18)}
                </text>
              </g>
            ))}

            {/* Cluster -> Surface Node Hairline Links */}
            {layout.nodes.map((pn) => (
              <line
                key={`e-${pn.node.node_id}`}
                x1={pn.cx}
                y1={pn.cy}
                x2={pn.x}
                y2={pn.y}
                stroke={pn.node.best_verdict === 'SURVIVED' ? '#38bdf8' : '#1e293b'}
                strokeWidth={pn.node.best_verdict === 'SURVIVED' ? 1.1 : 0.7}
                opacity={pn.node.status === 'UNVISITED' ? 0.35 : 0.72}
              />
            ))}

            {/* Node -> Finding Verification Trajectories */}
            {layout.findings.map((pf) => {
              const survived = pf.finding.falsify_verdict === 'SURVIVED';
              const killed = pf.finding.falsify_verdict === 'KILLED_FP';
              const mx = (pf.px + pf.x) / 2 + (pf.y - pf.py) * 0.14;
              const my = (pf.py + pf.y) / 2 - (pf.x - pf.px) * 0.14;
              return (
                <g key={`fedge-${pf.finding.finding_id}`}>
                  <path
                    d={`M ${pf.px} ${pf.py} Q ${mx} ${my} ${pf.x} ${pf.y}`}
                    fill="none"
                    stroke={survived ? 'url(#survivedEdge)' : killed ? '#f43f5e' : '#f59e0b'}
                    strokeWidth={survived ? 2.1 : 1.1}
                    strokeDasharray={killed ? '4 4' : undefined}
                    opacity={survived ? 0.92 : 0.65}
                    filter={survived ? 'url(#cGlow)' : undefined}
                  />
                  {pf.bisectX !== undefined && pf.bisectY !== undefined && (
                    <line
                      x1={pf.x}
                      y1={pf.y}
                      x2={pf.bisectX}
                      y2={pf.bisectY}
                      stroke="#fbbf24"
                      strokeWidth="1.2"
                      strokeDasharray="3 3"
                      opacity="0.85"
                    />
                  )}
                </g>
              );
            })}

            {/* Surface Nodes (∀) */}
            {layout.nodes.map((pn) => {
              const { node } = pn;
              const isSurvived = node.best_verdict === 'SURVIVED';
              const isClean = node.status === 'AUDITED_CLEAN';
              const isPreAuth = node.pre_auth_reads > 0 || node.privilege_delta;
              const fill = isSurvived
                ? '#0d2e2b'
                : isClean
                ? '#0d2233'
                : node.status === 'UNVISITED'
                ? '#0f172a'
                : '#1b1d3a';
              const stroke = isSurvived
                ? '#34d399'
                : isPreAuth
                ? '#38bdf8'
                : isClean
                ? '#2dd4bf'
                : '#475569';

              return (
                <g
                  key={node.node_id}
                  className="cursor-pointer"
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectNode(node.node_id);
                  }}
                  onMouseEnter={() => setHover({ kind: 'node', item: node, x: pn.x, y: pn.y })}
                  onMouseLeave={() => setHover(null)}
                >
                  {isPreAuth && (
                    <circle
                      cx={pn.x}
                      cy={pn.y}
                      r={pn.r + 3.5}
                      fill="none"
                      stroke="#38bdf8"
                      strokeWidth="0.9"
                      opacity="0.5"
                    />
                  )}
                  <circle cx={pn.x} cy={pn.y} r={pn.r} fill={fill} stroke={stroke} strokeWidth="1.4" />
                </g>
              );
            })}

            {/* Finding Beacons (SURVIVED / KILLED_FP / BISECT) */}
            {layout.findings.map((pf) => {
              const survived = pf.finding.falsify_verdict === 'SURVIVED';
              const killed = pf.finding.falsify_verdict === 'KILLED_FP';
              return (
                <g
                  key={pf.finding.finding_id}
                  className="cursor-pointer"
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectFinding(pf.finding.finding_id);
                  }}
                  onMouseEnter={() => setHover({ kind: 'finding', item: pf.finding, x: pf.x, y: pf.y })}
                  onMouseLeave={() => setHover(null)}
                >
                  {survived ? (
                    <g filter="url(#cGlow)">
                      <circle
                        cx={pf.x}
                        cy={pf.y}
                        r="11"
                        fill="none"
                        stroke="#34d399"
                        strokeWidth="1"
                        className="beacon-ring"
                      />
                      <circle cx={pf.x} cy={pf.y} r="5.5" fill="#064e3b" stroke="#34d399" strokeWidth="1.8" />
                      <circle cx={pf.x} cy={pf.y} r="2.2" fill="#d1fae5" />
                    </g>
                  ) : killed ? (
                    <g stroke="#fb7185" strokeWidth="1.8" strokeLinecap="round">
                      <circle cx={pf.x} cy={pf.y} r="7" fill="#1f0a12" stroke="#f43f5e" strokeWidth="0.9" opacity="0.8" />
                      <path d={`M ${pf.x - 3} ${pf.y - 3} L ${pf.x + 3} ${pf.y + 3} M ${pf.x + 3} ${pf.y - 3} L ${pf.x - 3} ${pf.y + 3}`} />
                    </g>
                  ) : (
                    <circle cx={pf.x} cy={pf.y} r="4.8" fill="#291d0e" stroke="#fbbf24" strokeWidth="1.5" />
                  )}

                  {pf.bisectX !== undefined && pf.bisectY !== undefined && (
                    <polygon
                      points={`${pf.bisectX},${pf.bisectY - 4.5} ${pf.bisectX + 4.5},${pf.bisectY} ${pf.bisectX},${pf.bisectY + 4.5} ${pf.bisectX - 4.5},${pf.bisectY}`}
                      fill="#fbbf24"
                      stroke="#fef08a"
                      strokeWidth="0.8"
                    />
                  )}
                </g>
              );
            })}

            {/* Central SURFACE (∀) Origin Core */}
            <g>
              <circle cx={CX} cy={CY} r="24" fill="none" stroke="#38bdf8" strokeWidth="1" opacity="0.35" className="beacon-ring" />
              <circle cx={CX} cy={CY} r="13" fill="#08243b" stroke="#2dd4bf" strokeWidth="2" filter="url(#cGlow)" />
              <circle cx={CX} cy={CY} r="4.5" fill="#ccfbf1" />
              <text
                x={CX}
                y={CY + 33}
                textAnchor="middle"
                className="font-mono"
                fontSize="9.5"
                fontWeight="700"
                letterSpacing="1.4"
                fill="#5eead4"
              >
                SURFACE (∀)
              </text>
            </g>
          </g>
        </svg>

        {/* Floating Hover HUD Tooltip */}
        {hover && (
          <div className="pointer-events-none absolute top-3 right-3 z-20 w-72 rounded-lg border border-teal-400/35 bg-[#070d1b]/95 p-3 shadow-2xl backdrop-blur">
            {hover.kind === 'node' ? (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-bold tracking-wider text-teal-300 uppercase">
                    SURFACE NODE · P={hover.item.priority_score.toFixed(1)}
                  </span>
                  <span className="font-mono text-[10px] text-slate-400">{hover.item.status}</span>
                </div>
                <div className="truncate font-mono text-xs font-semibold text-slate-100">{hover.item.symbol}</div>
                <div className="truncate font-mono text-[10.5px] text-slate-400">
                  {hover.item.file_path}:{hover.item.start_line}-{hover.item.end_line}
                </div>
                <div className="flex items-center gap-2 pt-1 font-mono text-[10px] text-slate-300">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5">{hover.item.archetype}</span>
                  {hover.item.pre_auth_reads > 0 && (
                    <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-sky-300">
                      PRE-AUTH ×{hover.item.pre_auth_reads}
                    </span>
                  )}
                  {hover.item.privilege_delta && (
                    <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-300">PRIV-DELTA</span>
                  )}
                </div>
                <div className="pt-1 font-mono text-[9.5px] text-teal-400/80">Click to inspect raw ledger &amp; code →</div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`font-mono text-[10px] font-bold tracking-wider uppercase ${
                      hover.item.falsify_verdict === 'SURVIVED' ? 'text-emerald-300' : 'text-rose-300'
                    }`}
                  >
                    {hover.item.falsify_verdict} · SCORE {hover.item.onsite_score.toFixed(2)}
                  </span>
                  <span className="font-mono text-[10px] text-amber-300">{hover.item.cwe_id || 'CWE-?'}</span>
                </div>
                <div className="line-clamp-2 text-xs font-semibold text-slate-100">{hover.item.title}</div>
                <div className="truncate font-mono text-[10.5px] text-slate-400">
                  {hover.item.file_path}:{hover.item.trigger_line}
                </div>
                {hover.item.intro_commit && (
                  <div className="font-mono text-[10px] text-amber-300/90">
                    BISECT: {hover.item.intro_commit.slice(0, 12)}
                  </div>
                )}
                <div className="pt-1 font-mono text-[9.5px] text-emerald-400/85">Click to open Forensic Workbench →</div>
              </div>
            )}
          </div>
        )}

        {/* Bottom Legend Overlay */}
        <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-md border border-slate-800/80 bg-[#060a14]/90 px-3 py-1.5 font-mono text-[10px] text-slate-400 backdrop-blur">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_6px_#34d399]" />
            SURVIVED (∃)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="font-bold text-rose-400">×</span>
            KILLED_FP
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rotate-45 bg-amber-400" />
            SEMBISECT L2
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full border border-sky-400 bg-sky-950" />
            PRE-AUTH SURFACE
          </span>
          <span className="inline-flex items-center gap-1 text-slate-500">
            <Crosshair className="h-3 w-3" /> Drag pan · Scroll zoom
          </span>
        </div>
      </div>
    </div>
  );
}
