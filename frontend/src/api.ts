import type {
  CompareData,
  FindingDetail,
  FindingItem,
  GraphData,
  HealthInfo,
  JobSummary,
  NodeDetail,
  NodesResponse,
  OverviewData,
  PlatformStatus,
  SettingsData,
  TelemetryPoint,
  TraceDetail,
  TraceSummary,
  WorkspaceSummary,
} from './types';

async function fetchJson<T>(path: string, params?: Record<string, string | number | boolean | undefined | null>): Promise<T> {
  const url = new URL(path, window.location.origin);
  if (params) {
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') {
        url.searchParams.set(k, String(v));
      }
    });
  }
  const resp = await fetch(url.toString());
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`HTTP ${resp.status}: ${text}`);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  health: () => fetchJson<HealthInfo>('/api/health'),
  workspaces: () => fetchJson<{ workspaces: WorkspaceSummary[] }>('/api/workspaces'),
  overview: (ws: string) => fetchJson<OverviewData>('/api/overview', { ws }),
  graph: (ws: string, repo?: string, limit = 120) => fetchJson<GraphData>('/api/graph', { ws, repo, limit }),
  nodes: (
    ws: string,
    opts?: {
      repo?: string;
      archetype?: string;
      status?: string;
      pre_auth?: boolean;
      q?: string;
      limit?: number;
      offset?: number;
    }
  ) => fetchJson<NodesResponse>('/api/nodes', { ws, ...opts }),
  nodeDetail: (ws: string, nodeId: string) =>
    fetchJson<NodeDetail>(`/api/nodes/${encodeURIComponent(nodeId)}`, { ws }),
  findings: (
    ws: string,
    opts?: { repo?: string; verdict?: string; sort?: string; q?: string }
  ) => fetchJson<{ ws_id: string; total: number; findings: FindingItem[] }>('/api/findings', { ws, ...opts }),
  findingDetail: (ws: string, findingId: string) =>
    fetchJson<FindingDetail>(`/api/findings/${encodeURIComponent(findingId)}`, { ws }),
  traces: (ws: string, opts?: { pattern?: string; repo?: string; q?: string }) =>
    fetchJson<{ ws_id: string; total: number; traces: TraceSummary[] }>('/api/traces', { ws, ...opts }),
  traceDetail: (ws: string, sessionId: string) =>
    fetchJson<TraceDetail>(`/api/traces/${encodeURIComponent(sessionId)}`, { ws }),
  telemetryTimeline: (ws: string) =>
    fetchJson<{ ws_id: string; total_calls: number; points: TelemetryPoint[] }>('/api/telemetry/timeline', { ws }),
  compare: (wsA: string, wsB: string) => fetchJson<CompareData>('/api/compare', { ws_a: wsA, ws_b: wsB }),
  jobs: () => fetchJson<{ jobs: JobSummary[] }>('/api/jobs'),
  runJob: async (payload: Record<string, unknown>) => {
    const resp = await fetch('/api/jobs/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(await resp.text());
    }
    return resp.json() as Promise<{ job_id: string; action: string; status: string }>;
  },
  stopJob: async (jobId: string) => {
    const resp = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/stop`, { method: 'POST' });
    if (!resp.ok) {
      throw new Error(await resp.text());
    }
    return resp.json() as Promise<{ job_id: string; status: string }>;
  },
  getSettings: () => fetchJson<SettingsData>('/api/settings'),
  saveSettings: async (payload: Record<string, unknown>) => {
    const resp = await fetch('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(await resp.text());
    }
    return resp.json() as Promise<{ saved: boolean; settings: SettingsData }>;
  },
  platformStatus: () => fetchJson<PlatformStatus>('/api/platform/status'),
  findingMarkdownUrl: (ws: string, findingId: string) =>
    `/api/findings/${encodeURIComponent(findingId)}/markdown?ws=${encodeURIComponent(ws)}`,
};

export function fmtUsd(v: number | undefined | null): string {
  const n = Number(v ?? 0);
  if (n === 0) return '$0.000';
  if (n < 0.01) return `$${n.toFixed(5)}`;
  return `$${n.toFixed(4)}`;
}

export function fmtTokens(v: number | undefined | null): string {
  const n = Number(v ?? 0);
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

export function fmtDuration(sec: number | undefined | null): string {
  const s = Math.max(0, Number(sec ?? 0));
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}m ${rem}s`;
}
