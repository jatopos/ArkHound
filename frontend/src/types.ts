export type ViewTab = 'deck' | 'frontier' | 'findings' | 'replay' | 'telemetry' | 'settings';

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

export interface FindingItem {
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

export interface TelemetryPoint {
  call_id: number;
  worker_session: string;
  pattern: string;
  repo: string;
  model_tier: number;
  model_name: string;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  cost_usd: number;
  latency_ms: number;
  created_at: number;
  elapsed_s: number;
  cache_ratio: number;
  cum_cost_usd: number;
  cum_tokens: number;
}

export interface CompareSnapshot {
  ws_id: string;
  models: string[];
  repos: string[];
  nodes: number;
  covered: number;
  coverage_pct: number;
  findings: number;
  survived: number;
  killed_fp: number;
  kill_rate_pct: number;
  calls: number;
  input_tokens: number;
  cached_tokens: number;
  cache_hit_pct: number;
  output_tokens: number;
  cost_usd: number;
  avg_latency_ms: number;
  wall_time_s: number;
}

export interface CompareData {
  a: CompareSnapshot;
  b: CompareSnapshot;
  deltas: Record<string, { a: number; b: number; diff: number; pct: number | null }>;
}

export interface JobSummary {
  job_id: string;
  action: string;
  status: string;
  created_at: number;
  finished_at: number | null;
  exit_code: number | null;
  line_count: number;
  tail: string[];
}
