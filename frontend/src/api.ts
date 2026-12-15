import type {
  ActivityEvent,
  AdvisoryCheckResult,
  ApprovalRecord,
  CombatTask,
  ContestChallenge,
  ContestChallengeState,
  ContestGame,
  DashboardData,
  ExploredLevelCandidate,
  FindingDetail,
  FindingItem,
  GlobalChatMessage,
  GlobalChatSession,
  GraphData,
  HealthInfo,
  LiveContestOverview,
  MainSessionData,
  MainSessionMessage,
  MainSessionBrief,
  ModelPingResult,
  NodeDetail,
  NodesResponse,
  OverviewData,
  PlatformStatus,
  RepoAsset,
  SettingsData,
  SourceProfile,
  SubmissionsResponse,
  TaskMissionData,
  TraceDetail,
  TraceSummary,
  WorkspaceSummary,
  ZhFindingTranslation,
} from './types';

async function fetchJson<T>(
  path: string,
  params?: Record<string, string | number | boolean | undefined | null>
): Promise<T> {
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

async function postJson<T>(path: string, body?: unknown, params?: Record<string, string | undefined>): Promise<T> {
  const url = new URL(path, window.location.origin);
  if (params) {
    Object.entries(params).forEach(([k, v]) => {
      if (v) url.searchParams.set(k, v);
    });
  }
  const resp = await fetch(url.toString(), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!resp.ok) {
    throw new Error(await resp.text());
  }
  return resp.json() as Promise<T>;
}

export const api = {
  health: () => fetchJson<HealthInfo>('/api/health'),
  dashboard: () => fetchJson<DashboardData>('/api/dashboard'),
  activity: (limit = 40) => fetchJson<{ events: ActivityEvent[] }>('/api/activity', { limit }),
  workspaces: () => fetchJson<{ workspaces: WorkspaceSummary[] }>('/api/workspaces'),

  // Global Agent Commander Chat
  chats: () => fetchJson<{ chats: GlobalChatSession[] }>('/api/chats'),
  createChat: (title?: string) => postJson<{ chat: GlobalChatSession }>('/api/chats', { title }),
  getChat: (chatId: string) =>
    fetchJson<{ chat: GlobalChatSession; messages: GlobalChatMessage[] }>(`/api/chats/${encodeURIComponent(chatId)}`),
  updateChat: async (chatId: string, payload: { title?: string; pinned?: boolean }) => {
    const resp = await fetch(`/api/chats/${encodeURIComponent(chatId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ chat: GlobalChatSession }>;
  },
  deleteChat: async (chatId: string) => {
    const resp = await fetch(`/api/chats/${encodeURIComponent(chatId)}`, { method: 'DELETE' });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ deleted: boolean; chat_id: string }>;
  },
  clearChat: (chatId: string) =>
    postJson<{ cleared: boolean; chat_id: string }>(`/api/chats/${encodeURIComponent(chatId)}/clear`),

  // Tasks
  tasks: () => fetchJson<{ tasks: CombatTask[] }>('/api/tasks'),
  taskMission: (ws: string, taskId?: string) =>
    fetchJson<TaskMissionData>('/api/tasks/mission', { ws, task_id: taskId }),
  submitCandidateDirect: (payload: {
    ws_id: string;
    finding_id: string;
    game_id: number;
    challenge_id: number;
    level: number;
    answer?: string;
    track_id?: string | null;
  }) =>
    postJson<{
      ok: boolean;
      submission_id: string;
      level: number;
      answer: string;
      status_label: string;
      track_id?: string | null;
      track_levels?: Record<string, string>;
      already_solved?: boolean;
      ban_detected?: boolean;
      response?: Record<string, unknown>;
      error?: string;
    }>('/api/tasks/submit-candidate', payload),
  exploreLevelCandidates: (payload: {
    ws_id: string;
    finding_id: string;
    level: 2 | 3;
    count?: number;
  }) =>
    postJson<{
      ok: boolean;
      finding_id: string;
      level: 2 | 3;
      round: number;
      added: ExploredLevelCandidate[];
      all_candidates: ExploredLevelCandidate[];
      exhausted: boolean;
      cost_usd: number;
      note?: string;
    }>('/api/tasks/explore-level', payload),
  taskMainSession: (ws: string, taskId?: string) =>
    fetchJson<MainSessionData>('/api/tasks/main-session', { ws, task_id: taskId }),
  sendMainSessionMessage: (payload: { ws_id: string; task_id?: string; message: string; tier?: number }) =>
    postJson<{
      brief: MainSessionBrief;
      user_message: MainSessionMessage;
      assistant_message: MainSessionMessage;
      source_tools_enabled: boolean;
    }>('/api/tasks/main-session/message', payload),
  clearMainSession: async (ws: string) => {
    const url = new URL('/api/tasks/main-session', window.location.origin);
    url.searchParams.set('ws', ws);
    const resp = await fetch(url.toString(), { method: 'DELETE' });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ ws_id: string; cleared: boolean }>;
  },
  createTask: (payload: Record<string, unknown>) => postJson<CombatTask>('/api/tasks', payload),
  createTaskFromPrompt: (prompt: string) =>
    postJson<CombatTask & { plan_summary?: string }>('/api/tasks/from-prompt', { prompt }),
  stopTask: (taskId: string) => postJson<{ task_id: string; status: string }>(`/api/tasks/${encodeURIComponent(taskId)}/stop`),
  archiveTask: (taskId: string, archived = true) =>
    postJson<{ ok: boolean; task_id: string; archived: boolean }>(
      `/api/tasks/${encodeURIComponent(taskId)}/archive`,
      { archived }
    ),
  deleteTask: async (taskId: string, deleteWorkspace = true) => {
    const url = new URL(`/api/tasks/${encodeURIComponent(taskId)}`, window.location.origin);
    url.searchParams.set('delete_workspace', String(deleteWorkspace));
    const resp = await fetch(url.toString(), { method: 'DELETE' });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ ok: boolean; task_id: string; ws_id?: string; removed_workspace: boolean }>;
  },
  continueTask: (
    taskId: string,
    payload: {
      target_new_findings?: number;
      max_nodes?: number;
      reexplore_covered?: boolean;
      live?: boolean | null;
    } = {}
  ) =>
    postJson<{
      ok: boolean;
      task_id: string;
      ws_id: string;
      status: string;
      target_new_findings: number;
      max_nodes: number;
    }>(`/api/tasks/${encodeURIComponent(taskId)}/continue`, payload),

  // Workspace inspection (used inside Task Room, Repos & Findings)
  overview: (ws: string) => fetchJson<OverviewData>('/api/overview', { ws }),
  graph: (ws: string, repo?: string, limit = 120) => fetchJson<GraphData>('/api/graph', { ws, repo, limit }),
  nodes: (
    ws: string,
    opts?: {
      repo?: string;
      archetype?: string;
      status?: string;
      focus?: 'all' | 'audited' | 'hits' | 'unvisited';
      pre_auth?: boolean;
      q?: string;
      limit?: number;
    }
  ) => fetchJson<NodesResponse>('/api/nodes', { ws, ...opts }),
  nodeDetail: (ws: string, nodeId: string) =>
    fetchJson<NodeDetail>(`/api/nodes/${encodeURIComponent(nodeId)}`, { ws }),
  findings: (ws: string, opts?: { repo?: string; verdict?: string; sort?: string; q?: string }) =>
    fetchJson<{ ws_id: string; total: number; findings: FindingItem[] }>('/api/findings', { ws, ...opts }),
  findingDetail: (ws: string, findingId: string) =>
    fetchJson<FindingDetail>(`/api/findings/${encodeURIComponent(findingId)}`, { ws }),
  traces: (ws: string, opts?: { pattern?: string; repo?: string; q?: string }) =>
    fetchJson<{ ws_id: string; total: number; traces: TraceSummary[] }>('/api/traces', { ws, ...opts }),
  traceDetail: (ws: string, sessionId: string) =>
    fetchJson<TraceDetail>(`/api/traces/${encodeURIComponent(sessionId)}`, { ws }),

  // Actionable Findings Disposal
  advisoryCheck: (ws: string, findingId: string) =>
    postJson<AdvisoryCheckResult>(`/api/findings/${encodeURIComponent(findingId)}/advisory-check`, undefined, { ws }),
  refalsifyFinding: (ws: string, findingId: string) =>
    postJson<{
      finding_id: string;
      verdict: string;
      reason: string;
      trigger_line: number;
      cwe_id: string | null;
      confidence: number;
      session_id: string;
      cost_usd: number;
    }>(`/api/findings/${encodeURIComponent(findingId)}/refalsify`, undefined, { ws }),
  findingMarkdownUrl: (ws: string, findingId: string, lang: 'zh' | 'en' = 'zh') =>
    `/api/findings/${encodeURIComponent(findingId)}/markdown?ws=${encodeURIComponent(ws)}&lang=${lang}`,
  findingBundleUrl: (ws: string, findingId: string) =>
    `/api/findings/${encodeURIComponent(findingId)}/bundle?ws=${encodeURIComponent(ws)}`,
  translateFindingsZh: (payload: {
    ws_id: string;
    finding_ids?: string[];
    force?: boolean;
    max_items?: number;
  }) =>
    postJson<{
      ok: boolean;
      ws_id: string;
      translated_count: number;
      cached_count: number;
      skipped_chinese_count: number;
      translations: Record<string, ZhFindingTranslation>;
    }>('/api/findings/translate-zh', payload),

  // Contest Arena & Approval Gate
  contestLiveOverview: (opts?: {
    game_id?: number | null;
    include_tracks?: boolean;
    refresh?: boolean;
    top?: number;
  }) => fetchJson<LiveContestOverview>('/api/contest/live-overview', opts),
  contestGames: () =>
    fetchJson<{
      authenticated: boolean;
      user?: string;
      default_game_id: number | null;
      games: ContestGame[];
      error?: string;
    }>('/api/contest/games'),
  contestChallenges: (gameId: number) =>
    fetchJson<{
      game_id: number;
      can_submit_zeroday: boolean;
      total: number;
      challenges: ContestChallenge[];
    }>(`/api/contest/${gameId}/challenges`),
  contestChallengeDetail: (gameId: number, challengeId: number) =>
    fetchJson<{ game_id: number; challenge_id: number; state: ContestChallengeState }>(
      `/api/contest/${gameId}/challenges/${challengeId}`
    ),
  approvals: (status = 'ALL') => fetchJson<{ approvals: ApprovalRecord[] }>('/api/approvals', { status }),
  submissions: (ws?: string, limit = 100) => fetchJson<SubmissionsResponse>('/api/submissions', { ws, limit }),
  createApproval: (payload: {
    ws_id: string;
    finding_id: string;
    game_id: number;
    challenge_id: number;
    level: number;
    answer: string;
    track_id?: string | null;
  }) => postJson<ApprovalRecord>('/api/approvals', payload),
  approveSubmission: (approvalId: string, dryRun = false) =>
    postJson<ApprovalRecord>(`/api/approvals/${encodeURIComponent(approvalId)}/approve`, { dry_run: dryRun }),
  rejectSubmission: (approvalId: string) =>
    postJson<ApprovalRecord>(`/api/approvals/${encodeURIComponent(approvalId)}/reject`),

  // Repositories / Assets
  repos: (ws?: string) =>
    fetchJson<{
      ohos_source_root: string;
      ohos_source_exists: boolean;
      sepolicy_root?: string;
      sepolicy_exists: boolean;
      release_tag?: string;
      profiles?: SourceProfile[];
      repos: RepoAsset[];
    }>('/api/repos', { ws }),
  updateSourceRoot: (
    payload: { ohos_source_root: string; sepolicy_root?: string; label?: string; release_tag?: string },
    ws?: string
  ) =>
    postJson<{
      ok: boolean;
      discovered_count: number;
      ohos_source_root: string;
      ohos_source_exists: boolean;
      sepolicy_root?: string;
      sepolicy_exists: boolean;
      release_tag?: string;
      profiles?: SourceProfile[];
      repos: RepoAsset[];
    }>('/api/repos/source-root', payload, ws ? { ws } : undefined),
  deleteSourceProfile: async (profileId: string, ws?: string) => {
    const url = new URL(`/api/repos/profiles/${encodeURIComponent(profileId)}`, window.location.origin);
    if (ws) url.searchParams.set('ws', ws);
    const resp = await fetch(url.toString(), { method: 'DELETE' });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{
      ohos_source_root: string;
      sepolicy_exists: boolean;
      profiles?: SourceProfile[];
      repos: RepoAsset[];
    }>;
  },
  manageRepo: (
    payload: {
      action: 'add' | 'remove';
      name: string;
      rel_path?: string;
      archetype?: string;
      subdir?: string;
      baseline_ref?: string;
    },
    ws?: string
  ) =>
    postJson<{
      ok: boolean;
      message?: string;
      ohos_source_root: string;
      sepolicy_exists: boolean;
      profiles?: SourceProfile[];
      repos: RepoAsset[];
    }>('/api/repos/manage', payload, ws ? { ws } : undefined),
  repoSubdirs: (repo: string) =>
    fetchJson<{ repo: string; exists: boolean; subdirs: string[] }>(
      `/api/repos/${encodeURIComponent(repo)}/subdirs`
    ),
  hydrateRepoGit: (
    payload: { repo: string; remote_url?: string; force?: boolean },
    ws?: string
  ) =>
    postJson<{
      ok: boolean;
      error?: string | null;
      hydrate: {
        ok: boolean;
        repo: string;
        git_repo_path: string | null;
        git_head: string | null;
        remote_url: string | null;
        already_present: boolean;
        source_kind: string;
        elapsed_s: number;
        error?: string | null;
      };
      ohos_source_root: string;
      sepolicy_exists: boolean;
      profiles?: SourceProfile[];
      repos: RepoAsset[];
    }>('/api/repos/hydrate-git', payload, ws ? { ws } : undefined),

  // Settings & Diagnostics
  getSettings: () => fetchJson<SettingsData>('/api/settings'),
  saveSettings: async (payload: Record<string, unknown>) => {
    const resp = await fetch('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ saved: boolean; settings: SettingsData }>;
  },
  platformStatus: () => fetchJson<PlatformStatus>('/api/platform/status'),
  testModel: (tier: number) => postJson<ModelPingResult>('/api/settings/test-model', { tier }),
  discoverModels: (payload: {
    provider: string;
    base_url: string;
    api_key?: string;
    api_key_env?: string;
  }) =>
    postJson<{ ok: boolean; models: string[]; endpoint?: string; error?: string }>(
      '/api/settings/discover-models',
      payload
    ),
  updateCookie: (token: string, cookieName = 'HarmonyCTF_Token') =>
    postJson<{ saved: boolean; host: string; cookie_jar_exists: boolean }>('/api/settings/cookie', {
      token,
      cookie_name: cookieName,
    }),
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

export function fmtAgo(ts: number | undefined | null): string {
  if (!ts) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
  return `${Math.floor(diff / 86400)}d`;
}
