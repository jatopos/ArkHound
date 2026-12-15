export type ViewTab = 'dashboard' | 'chat' | 'tasks' | 'contest' | 'repos' | 'findings' | 'settings';

export interface HealthInfo {
  status: string;
  version: string;
  has_config: boolean;
  release_tag: string;
  source_root_ready: boolean;
  configured_repos: string[];
  models: Record<
    string,
    {
      provider: string;
      model: string;
      thinking: string;
      temperature: number;
    }
  >;
  frontend_built: boolean;
}

export interface WorkspaceSummary {
  ws_id: string;
  label: string;
  updated_at: number;
  trace_count: number;
  nodes: number;
  covered: number;
  repos: string[];
  findings: number;
  survived: number;
  killed_fp: number;
  telemetry_calls: number;
  total_cost_usd: number;
  wall_time_s: number;
}

export interface TaskMetrics {
  nodes: number;
  covered: number;
  repos: string[];
  findings: number;
  survived: number;
  killed_fp: number;
  telemetry_calls: number;
  total_cost_usd: number;
  wall_time_s: number;
  trace_count: number;
}

export interface MainSessionToolTrace {
  tool: string;
  args: Record<string, unknown>;
  preview: string;
}

export interface MainSessionMessage {
  msg_id: string;
  ts: number;
  role: 'user' | 'assistant';
  content: string;
  tool_calls?: MainSessionToolTrace[];
  thinking_steps?: Array<{ turn?: number; text: string; cost_usd?: number }>;
  finding_refs?: string[];
  model?: string;
  cost_usd?: number;
  latency_ms?: number;
  tokens?: { input: number; cached: number; output: number };
}

export interface GlobalChatUiAction {
  type: 'open_task' | 'open_finding' | 'refresh' | string;
  label?: string;
  task_id?: string;
  ws_id?: string;
  seq_no?: number | null;
  finding_id?: string;
}

export interface GlobalChatSession {
  chat_id: string;
  title: string;
  auto_titled?: boolean;
  pinned?: boolean;
  created_at: number;
  updated_at: number;
  message_count: number;
  preview?: string;
}

export interface GlobalChatMessage extends MainSessionMessage {
  ui_actions?: GlobalChatUiAction[];
  task_refs?: string[];
}

export interface MainSessionBrief {
  ws_id: string;
  task_id: string | null;
  title: string;
  status: string;
  primary_repo: string | null;
  repos: string[];
  total_nodes: number;
  covered_nodes: number;
  pre_auth_nodes: number;
  survived_count: number;
  killed_count: number;
  pending_count: number;
  total_findings: number;
  worker_count: number;
  total_calls: number;
  total_cost_usd: number;
  top_findings: {
    finding_id: string;
    node_id: string;
    repo: string;
    file_path: string;
    trigger_line: number;
    title: string;
    cwe_id: string | null;
    intro_commit: string | null;
    severity_est: string;
    confidence: number;
    falsify_verdict: string;
    falsify_reason?: string;
  }[];
  top_unvisited: {
    node_id: string;
    repo: string;
    file_path: string;
    start_line: number;
    end_line: number;
    symbol: string;
    priority_score: number;
    pre_auth_reads: number;
  }[];
}

export interface MainSessionData {
  ws_id: string;
  task_id: string | null;
  brief: MainSessionBrief;
  source_tools_enabled: boolean;
  messages: MainSessionMessage[];
}

export interface SubmissionLevelResult {
  level: number;
  answer: string;
  status: string;
  message: string;
  track_id: string | null;
  ban_detected: boolean;
  dry_run: boolean;
}

export interface SubmissionRecord {
  submission_id: string;
  source: 'auto_compete' | 'approval_gate' | string;
  ws_id: string;
  task_id: string | null;
  task_title: string;
  game_id: number | null;
  challenge_id: number | null;
  repo: string | null;
  finding_id: string | null;
  onsite_score: number | null;
  dry_run: boolean;
  status: 'ACCEPTED' | 'PARTIAL' | 'BLOCKED' | 'WRONG' | 'DRY_RUN' | 'SUBMITTED' | 'PENDING' | 'REJECTED' | string;
  l1: string | null;
  l2: string | null;
  l3: string | null;
  track_id: string | null;
  blocked_reason: string | null;
  level_results: SubmissionLevelResult[];
  ts: number;
}

export interface SubmissionsResponse {
  summary: {
    total: number;
    accepted: number;
    blocked: number;
    wrong: number;
    dry_run: number;
  };
  submissions: SubmissionRecord[];
}

export interface ExploredLevelCandidate {
  value: string;
  short_sha?: string | null;
  round: number;
  source: string;
  subject?: string | null;
  author_date?: string | null;
  name?: string | null;
  rationale: string;
  confidence: number;
  status: 'pending' | 'accepted' | 'wrong' | 'blocked' | string;
  last_message?: string;
}

export interface SubmittableCandidate {
  rank: number;
  finding_id: string;
  node_id: string;
  repo: string;
  title: string;
  severity_est: string;
  confidence: number;
  onsite_score: number;
  l1: string;
  l2: string | null;
  l3: string | null;
  platform_track: string | null;
  submit_attempts: number;
  falsify_reason: string;
  l1_solved?: boolean;
  l2_solved?: boolean;
  l3_solved?: boolean;
  l2_rounds?: number;
  l2_exhausted?: boolean;
  l2_candidates?: ExploredLevelCandidate[];
  l3_rounds?: number;
  l3_exhausted?: boolean;
  l3_candidates?: ExploredLevelCandidate[];
}

export interface TaskMissionWorker {
  session_id: string;
  pattern: string;
  tier: number;
  repo: string;
  active: boolean;
  turns: number;
  tool_calls: number;
  last_tool: string;
  last_file: string;
  files_touched: string[];
  cost_usd: number;
  started_at: number;
  updated_at: number;
}

export interface TaskMissionEvent {
  id: string;
  kind: 'mapping' | 'finding_survived' | 'finding_killed' | 'finding_candidate' | 'submission' | 'worker' | 'error' | string;
  severity: 'ok' | 'warn' | 'error' | 'info' | 'neutral';
  ts: number;
  title: string;
  subtitle: string;
  detail: string;
  finding_id?: string;
  node_id?: string;
  session_id?: string;
}

export interface TaskMissionData {
  ws_id: string;
  task_id: string | null;
  status: string;
  is_running: boolean;
  task_meta?: {
    kind: string;
    repo: string;
    game_id: number | null;
    challenge_id: number | null;
    auto_submit: boolean;
  };
  stages: {
    mapping: {
      status: string;
      total_nodes: number;
      pre_auth_nodes: number;
      repos: string[];
    };
    auditing: {
      status: string;
      covered_nodes: number;
      target_nodes: number;
      total_calls: number;
      total_cost_usd: number;
      wall_time_s: number;
      active_workers: number;
    };
    falsifying: {
      status: string;
      survived: number;
      killed_fp: number;
      pending: number;
    };
    delivery: {
      status: string;
      bisected: number;
      submitted: number;
      hit_tracks: number;
      blocked_reason: string | null;
      dry_run: boolean | null;
    };
  };
  workers: TaskMissionWorker[];
  submittable_candidates?: SubmittableCandidate[];
  submissions?: SubmissionRecord[];
  events: TaskMissionEvent[];
  raw_log_stats: {
    total_lines: number;
    noisy_httpx_filtered: number;
    clean_lines: string[];
  };
}

export interface CombatTask {
  seq_no?: number;
  task_id: string;
  title: string;
  kind: string;
  repo: string;
  ws_id: string;
  config: Record<string, unknown>;
  status: 'running' | 'completed' | 'failed' | 'stopped';
  archived?: boolean;
  exit_code: number | null;
  created_at: number;
  finished_at: number | null;
  origin: 'console' | 'archive';
  log_lines?: number;
  metrics: TaskMetrics;
}

export interface ActivityEvent {
  event_id: number;
  category: string;
  severity: 'info' | 'ok' | 'warn' | 'error';
  title: string;
  detail: string;
  ref_id: string;
  created_at: number;
}

export interface ApprovalRecord {
  approval_id: string;
  ws_id: string;
  finding_id: string;
  repo: string;
  game_id: number;
  challenge_id: number;
  level: number;
  track_id: string | null;
  answer: string;
  title: string;
  cwe_id: string | null;
  confidence: number;
  status: 'PENDING' | 'APPROVED' | 'SUBMITTED' | 'REJECTED' | 'FAILED';
  response: Record<string, unknown>;
  created_at: number;
  decided_at: number | null;
}

export interface DashboardData {
  stats: {
    running_tasks: number;
    total_campaigns: number;
    pending_approvals: number;
    total_nodes: number;
    total_covered: number;
    total_survived: number;
    total_killed_fp: number;
    total_cost_usd: number;
  };
  readiness: {
    model: string;
    provider: string;
    thinking: string;
    api_key_ready: boolean;
    source_root_ready: boolean;
    sepolicy_ready: boolean;
    cookie_ready: boolean;
    configured_repos: number;
  };
  running_tasks: CombatTask[];
  recent_workspaces: WorkspaceSummary[];
  pending_approvals: ApprovalRecord[];
  activity: ActivityEvent[];
}

export interface ContestGame {
  id: number;
  title: string;
  summary?: string;
  state?: string;
}

export interface ContestChallenge {
  id: number;
  title: string;
  category?: string;
  score?: number;
  solved?: boolean;
  solvedCount?: number;
  trackCount?: number;
  solvedTrackCount?: number;
  local_repo: string | null;
  local_subdir: string | null;
  local_archetype: string | null;
  local_source_ready: boolean;
}

export interface ContestChallengeState {
  id?: number;
  title?: string;
  score?: number;
  cooldown?: { cooldownUntil?: string | number | null; wrongCount?: number; threshold?: number };
  challengeLocked?: boolean;
  unlocksAt?: string | null;
  challengeLock?: { isLocked?: boolean; reason?: string; unlocksAt?: string; bannedTrackId?: string; bannedLevel?: number };
  tracks?: {
    trackId: string;
    levels: { level: number; status: string; score?: number }[];
  }[];
  dailySubmitted?: number;
  dailyLimit?: number;
  teamSubmitted?: number;
  teamLimit?: number;
}

export interface LiveTeamStanding {
  id: number | null;
  name: string | null;
  rank: number | null;
  total_teams: number;
  score: number;
  nday_score: number;
  zero_day_score: number;
  max_nday_score: number;
  can_submit_zeroday: boolean;
  zeroday_req: number;
  solved_challenges: number;
  total_challenges: number;
  gap_to_prev: number | null;
  prev_team_name: string | null;
  gap_to_first: number | null;
  first_team_name: string | null;
  last_submission_time: number | null;
  bloods: { first: number; second: number; third: number };
}

export interface LeaderboardRow {
  rank: number;
  id: number | null;
  name: string;
  score: number;
  zero_day_score: number;
  solved_count: number;
  first_bloods: number;
  second_bloods: number;
  third_bloods: number;
  last_submission_time: number | null;
  is_me: boolean;
}

export interface ScoreTimelineSeries {
  id: number | null;
  name: string;
  is_me: boolean;
  points: { time: number; score: number }[];
}

export interface LiveChallengeStatusRow {
  id: number;
  title: string;
  category: string;
  repository: string | null;
  score: number;
  global_solved: number;
  first_blood_team: string | null;
  my_solved: boolean;
  my_blood_type: string | null;
  my_solved_by: string | null;
  my_solved_at: number | null;
  local_repo: string | null;
  local_subdir: string | null;
  local_archetype: string | null;
  local_source_ready: boolean;
  tracks_loaded: boolean;
  tracks_total: number;
  tracks_solved: number;
  tracks_partial: number;
  levels_total: number;
  levels_solved: number;
  earned_score: number | null;
  cooldown_active: boolean;
  locked: boolean;
}

export interface ContestFeedEvent {
  id: number;
  type: 'FirstBlood' | 'SecondBlood' | 'ThirdBlood' | 'ScoreAdjustment' | string;
  time: number;
  team: string;
  target: string;
  detail: string;
}

export interface LiveContestOverview {
  authenticated: boolean;
  game_id: number | null;
  game_title?: string;
  game_state?: string;
  games: ContestGame[];
  updated_at?: number;
  scoreboard_updated_at?: number | null;
  my_team?: LiveTeamStanding;
  leaderboard: LeaderboardRow[];
  timelines: ScoreTimelineSeries[];
  challenges: LiveChallengeStatusRow[];
  events: ContestFeedEvent[];
  tracks_hydrated?: boolean;
  tracks_updated_at?: number | null;
  track_summary?: {
    tracks_total: number;
    tracks_solved: number;
    tracks_partial: number;
    levels_total: number;
    levels_solved: number;
  } | null;
  error?: string;
}

export interface SourceProfile {
  id: string;
  label: string;
  ohos_source_root: string;
  sepolicy_root: string;
  release_tag: string;
  exists: boolean;
  active: boolean;
  repo_count: number;
}

export interface RepoAsset {
  name: string;
  rel_path: string;
  subdir: string | null;
  archetype: string;
  baseline_ref: string;
  registered?: boolean;
  source_exists: boolean;
  has_git?: boolean;
  git_source?: 'inline' | 'hydrated_cache' | 'missing' | string;
  git_head: string | null;
  nodes_total: number;
  nodes_covered: number;
  pre_auth_nodes: number;
  survived: number;
  falsified: number;
}

export interface CoverageRow {
  repo: string;
  total: number;
  covered: number;
  pre_auth_nodes: number;
  confirmed: number;
  falsified: number;
}

export interface TierTelemetry {
  model_tier: number;
  model_name: string;
  calls: number;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  cost_usd: number;
}

export interface PatternTelemetry {
  pattern: string;
  calls: number;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  cost_usd: number;
  avg_latency_ms: number;
}

export interface TrustChainItem {
  chain_id: string;
  repos: string[];
  transitions: string[];
  combined_severity: string;
  combined_score: number;
  summary: string;
  finding_ids: string[];
}

export interface PortfolioItem {
  repo: string;
  selected_count: number;
  excluded_upstream_patched: number;
  excluded_quota_overflow: number;
  selected_findings: FindingItem[];
}

export interface OverviewData {
  ws_id: string;
  kpis: {
    total_nodes: number;
    covered_nodes: number;
    coverage_pct: number;
    pre_auth_nodes: number;
    evidence_count: number;
    survived: number;
    killed_fp: number;
    needs_context: number;
    pending: number;
    falsifier_kill_rate: number;
    wall_time_s: number;
  };
  coverage: CoverageRow[];
  telemetry: {
    total_calls: number;
    input_tokens: number;
    cached_tokens: number;
    output_tokens: number;
    total_cost_usd: number;
    avg_latency_ms: number;
    cache_hit_rate: number;
    by_tier: TierTelemetry[];
    by_pattern: PatternTelemetry[];
  };
  verdicts: Record<string, number>;
  archetypes: { archetype: string; total: number; covered: number }[];
  chains: TrustChainItem[];
  portfolios: PortfolioItem[];
}

export interface GraphCluster {
  cluster_id: string;
  repo: string;
  module_group: string;
  node_count: number;
  covered_count: number;
  survived_count: number;
  max_priority: number;
}

export interface GraphNode {
  node_id: string;
  cluster_id: string;
  repo: string;
  module_group: string;
  archetype: string;
  file_path: string;
  start_line: number;
  end_line: number;
  symbol: string;
  ipc_code: string | null;
  pre_auth_reads: number;
  privilege_delta: boolean;
  priority_score: number;
  status: string;
  assigned_tier: number;
  finding_count: number;
  best_verdict: string | null;
}

export interface GraphFinding {
  finding_id: string;
  node_id: string;
  repo: string;
  file_path: string;
  trigger_line: number;
  title: string;
  cwe_id: string | null;
  intro_commit: string | null;
  severity_est: string;
  confidence: number;
  falsify_verdict: string;
  onsite_score: number;
}

export interface GraphData {
  ws_id: string;
  clusters: GraphCluster[];
  nodes: GraphNode[];
  findings: GraphFinding[];
}

export interface SurfaceNodeRow {
  node_id: string;
  repo: string;
  module_group: string;
  archetype: string;
  file_path: string;
  start_line: number;
  end_line: number;
  symbol: string;
  ipc_code: string | null;
  selinux_callers: string[];
  auth_summary: Record<string, unknown>;
  pre_auth_reads: number;
  privilege_delta: boolean;
  priority_score: number;
  status: string;
  assigned_tier: number;
  updated_at: number;
  finding_count?: number;
  survived_count?: number;
}

export interface FileDiversityItem {
  file_path: string;
  total: number;
  covered: number;
  max_priority: number;
}

export interface NodesResponse {
  ws_id: string;
  total: number;
  status_counts?: {
    all: number;
    hits: number;
    audited: number;
    unvisited: number;
  };
  nodes: SurfaceNodeRow[];
  file_diversity: FileDiversityItem[];
}

export interface ScoreBreakdown {
  base_confidence: number;
  cwe_delta: number;
  boundary_delta: number;
  severity_delta: number;
  total: number;
}

export interface ZhFindingTranslation {
  title: string;
  root_cause: string;
  falsify_reason: string;
  capability_edge?: {
    requires?: string;
    grants?: string;
  };
  remediation: string;
}

export interface FindingItem {
  ws_id?: string;
  finding_id: string;
  node_id: string;
  repo: string;
  file_path: string;
  trigger_line: number;
  title: string;
  root_cause: string;
  root_predicate: string;
  intro_commit: string | null;
  cwe_id: string | null;
  upstream_status: string;
  falsify_verdict: string;
  falsify_reason: string;
  capability_edge: Record<string, unknown>;
  remediation: string;
  severity_est: string;
  confidence: number;
  platform_track: string | null;
  submit_attempts: number;
  created_at: number;
  updated_at: number;
  node_archetype?: string;
  node_priority?: number;
  node_symbol?: string;
  evidence_count?: number;
  score_breakdown?: ScoreBreakdown;
  onsite_score?: number;
  onsite_decayed_score?: number;
  onsite_rank?: number | null;
  zh_translation?: ZhFindingTranslation | null;
  needs_zh_translation?: boolean;
}

export interface EvidenceItem {
  evidence_id: string;
  node_id: string;
  worker_session: string;
  evidence_type: string;
  caller_context: string;
  raw_ref: string;
  structured_fact: Record<string, unknown>;
  created_at: number;
}

export interface SourceSnippet {
  rel_path: string;
  start_line: number;
  end_line: number;
  total_lines: number;
  trigger_line: number;
  lines: { num: number; text: string; is_trigger: boolean }[];
}

export interface FindingDetail {
  ws_id: string;
  finding: FindingItem;
  node: SurfaceNodeRow | null;
  evidence: EvidenceItem[];
  sessions: string[];
  source_snippet: SourceSnippet | null;
}

export interface NodeDetail {
  ws_id: string;
  node: SurfaceNodeRow;
  evidence: EvidenceItem[];
  findings: FindingItem[];
  sessions: string[];
  source_snippet: SourceSnippet | null;
}

export interface TraceSummary {
  session_id: string;
  file_name: string;
  pattern: string;
  repo: string;
  tier: number;
  model: string;
  native_tools: boolean;
  turns: number;
  tool_calls: number;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  cache_hit_rate: number;
  cost_usd: number;
  started_at: number;
  duration_s: number;
  tools_used: string[];
  files_touched: string[];
}

export interface TraceEvent {
  _idx: number;
  ts?: number;
  event: string;
  turn?: number;
  model?: string;
  input_tokens?: number;
  cached_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  native_tool_calls?: number;
  content?: string;
  tool?: string;
  args?: Record<string, unknown>;
  result_preview?: string;
  turns_used?: number;
  tool_calls_count?: number;
  total_cost_usd?: number;
  pattern?: string;
  repo?: string;
  tier?: number;
  native_tools?: boolean;
}

export interface TraceDetail {
  ws_id: string;
  summary: TraceSummary;
  events: TraceEvent[];
}

export interface AdvisoryCheckResult {
  mirror_configured: boolean;
  advisories_indexed?: number;
  likely_duplicate_0day: boolean;
  message?: string;
  matches: {
    cve_id: string;
    title: string;
    repos: string[];
    cwe_ids: string[];
    score: number;
    reasons: string[];
  }[];
}

export interface TierSetting {
  provider: 'anthropic' | 'openai_compat' | 'gemini';
  model: string;
  base_url: string;
  api_key_envs: string[];
  api_key_configured?: boolean;
  configured_env_names?: string[];
  input_cost_per_1m: number;
  cached_input_cost_per_1m: number;
  output_cost_per_1m: number;
  max_tokens: number;
  temperature: number;
  timeout_s: number;
  thinking: 'auto' | 'enabled' | 'disabled' | 'hybrid';
}

export interface RepoConfigItem {
  name: string;
  rel_path: string;
  archetype: string;
}

export interface SettingsData {
  config_file: string;
  workspace_root: string;
  ohos_source_root: string;
  ohos_source_exists: boolean;
  sepolicy_root: string;
  sepolicy_exists: boolean;
  release_tag: string;
  upstream_ref: string;
  models: {
    tier1: TierSetting;
    tier2: TierSetting;
    tier3: TierSetting;
  };
  budget: {
    max_total_usd: number;
    max_concurrency: number;
    max_worker_turns: number;
    max_context_chars: number;
    escalate_confidence_min: number;
    escalate_confidence_max: number;
  };
  platform: {
    base_url: string;
    cookie_jar: string;
    cookie_jar_exists: boolean;
    game_id: number | null;
    max_attempts_per_vuln: number;
    safe_attempt_cap: number;
    auto_submit: boolean;
  };
  sanitizer: {
    forbidden_terms: string[];
    strip_absolute_paths: boolean;
    strip_emails_and_phones: boolean;
  };
  repos: RepoConfigItem[];
}

export interface PlatformStatus {
  logged_in: boolean;
  base_url?: string;
  profile?: { userName?: string; id?: string | number };
  error?: string;
}

export interface ModelPingResult {
  ok: boolean;
  tier: number;
  provider: string;
  model: string;
  latency_ms: number;
  preview?: string;
  error?: string;
}
