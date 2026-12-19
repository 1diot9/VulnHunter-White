import { t } from './i18n/t'

export type WeightExt = {
  ext: string
  agent_added: boolean
  files: number
}

export type Project = {
  id: number
  name: string
  source_type: string
  source_url: string | null
  identity: string | null
  status: string
  phase: string
  recon_done: boolean
  code_intel_enabled?: boolean
  code_intel_status?: 'pending' | 'building' | 'ready' | 'degraded' | 'stale' | 'skipped'
  code_intel_done?: boolean
  code_intel_error?: string
  code_intel_stale?: boolean
  code_intel_backends?: string[]
  audit_mode: 'bounty' | 'full' | 'custom'
  bounty_focus: string[] | null
  target_kind: 'web' | 'library' | 'mixed'
  /** 要挖的漏洞类别；缺省（旧项目）表示两类都挖 */
  vuln_categories?: ('frontend' | 'backend')[]
  custom_audit_mode_id: number | null
  custom_audit_mode_name: string
  custom_audit_prompt?: string
  manual_lab: boolean
  manual_lab_prompt?: string
  verifier_enabled: boolean
  attack_chain_enabled: boolean
  attack_chain_done: boolean
  attack_chain_stopped?: boolean
  dynamic_verify_enabled: boolean
  dynamic_verify_mode: 'off' | 'lab' | 'harness'
  heuristic_enabled: boolean
  heuristic_lite: boolean
  fast_enabled: boolean
  fast_queue_frozen: boolean
  bypass_enabled: boolean
  bypass_queue_frozen: boolean
  unconstrained_enabled: boolean
  unconstrained_done: boolean
  unconstrained_running: boolean
  heuristic_stopped?: boolean
  fast_stopped?: boolean
  bypass_stopped?: boolean
  recon_source_ext_enabled?: boolean
  recon_old_vuln_enabled?: boolean
  recon_mark_enabled?: boolean
  llm_model: string
  worker_hint?: string
  recon_hint?: string
  max_llm_spend_usd: number
  continue_review_on_budget_exhausted?: boolean
  llm_spend_usd: number
  source_sync_error?: string | null
  source_sync_notice?: string | null
  error: string | null
  worker_concurrency: number | null
  created_at: string
  updated_at: string
  vuln_confirmed: number
  vuln_false_positive: number
  vuln_pending: number
  files_total: number
  files_weighted: number
  files_skipped: number
  files_audited: number
  files_weight100: number
  files_weight100_audited: number
  sinks_queued: number
  sinks_done: number
  bypass_queued: number
  bypass_done: number
  weight_exts?: WeightExt[]
  worker_rounds: number
  unconstrained_rounds: number
  tokens_input: number
  tokens_output: number
  tokens_cached: number
  tokens_total: number
  phase_states?: Record<string, PhaseState>
  project_paused?: boolean
  recon_subphases?: ReconSubphase[]
  lab_setup_done?: boolean
  lab_setup_retryable?: boolean
  verifier_pending?: number
  etag?: string
  unchanged?: boolean
  notModified?: boolean
}

export type CodeIntelSymbol = {
  name: string
  file?: string
  line?: number
  kind?: string
}

export type CodeIntelQueryOut = {
  ok: boolean
  error?: string
  query?: string
  symbol?: string
  items?: CodeIntelSymbol[]
  callers?: CodeIntelSymbol[]
  callees?: CodeIntelSymbol[]
  count?: number
}

export type ProjectLab = {
  ok: boolean
  has_env: boolean
  can_start: boolean
  can_stop: boolean
  status: string
  target_url: string | null
  host_port: number | null
  jdwp_host_port: number | null
  inspect_host_port: number | null
  debugpy_host_port: number | null
  container_name: string | null
  container_id: string | null
  image: string | null
  runtime: string | null
  ports_remapped: boolean
  port_changes: string[]
  port_conflicts: number[]
  error: string | null
}

export type ProjectLabPatch = {
  host_port?: number | null
  jdwp_host_port?: number | null
  inspect_host_port?: number | null
  debugpy_host_port?: number | null
}

export type ProjectRunStatusCounts = {
  all: number
  running: number
  paused: number
  completed: number
}

export type ProjectList = {
  items: Project[]
  total: number
  limit: number
  offset: number
  status_counts: ProjectRunStatusCounts
  etag?: string
  unchanged?: boolean
  notModified?: boolean
}

export type ProjectListQuery = {
  limit?: number
  offset?: number
  q?: string
  run_status?: 'all' | 'running' | 'paused' | 'completed'
}

export type ProjectName = {
  id: number
  name: string
  target_kind?: 'web' | 'library' | 'mixed'
  dynamic_verify_mode?: 'off' | 'lab' | 'harness'
  dynamic_verify_enabled?: boolean
}

export type CustomAuditMode = {
  id: number
  name: string
  body: string
  created_at: string
  updated_at: string
}

export type BuiltinAuditMode = {
  id: 'bounty' | 'full'
  label: string
  body: string
}

export type ReconSubphase = {
  id: string
  label: string
  done: boolean
  enabled?: boolean
}

export type PhaseState = {
  paused: boolean
  running: boolean
  resumable: boolean
  force_new?: boolean
}

export type ConversationActivity = 'planning' | 'mining' | 'idle' | 'normal'

export type ConversationState = {
  log_phase: string
  running: boolean
  can_continue: boolean
  can_new: boolean
  can_steer: boolean
  has_archived: boolean
  latest_session: number
  can_stop?: boolean
  can_start?: boolean
  unconstrained_done?: boolean
  path_stopped?: boolean
  activity?: ConversationActivity | null
  round_id?: number | null
  thread_id?: string | null
}

export type ConversationAction = 'steer' | 'continue' | 'new' | 'stop' | 'start'

export type ConversationRequest = {
  log_phase: string
  action: ConversationAction
  message?: string
  thread_id?: string | null
  round_id?: number | null
  activity?: ConversationActivity | null
}

export type VulnTrackingStatus = 'none' | 'submitted' | 'ignored'

export type VulnCalendarDay = {
  date: string
  confirmed: number
  false_positive: number
}

export type VulnCalendar = {
  year: number
  month: number
  days: VulnCalendarDay[]
}

export type Vuln = {
  id: number
  project_id: number
  project_name?: string
  project_target_kind?: 'web' | 'library' | 'mixed'
  title: string
  vuln_type: string
  severity: string
  severity_score: number | null
  cvss_vector?: string | null
  cwe: string | null
  file_path: string | null
  line_no: number | null
  status: string
  tracking_status?: VulnTrackingStatus
  evidence_level: string | null
  harness_depth?: string | null
  integration_runtime?: string | null
  attack_surface: string | null
  required_account: string | null
  /** 后台普通权限账号是否开放自助注册；null = 未判定 */
  account_self_registerable?: boolean | null
  /** 由攻击面 / 所需账号 / 是否开放注册推出 */
  vuln_category?: 'frontend' | 'backend' | null
  exposure_mode?: string | null
  upstream_chain_proven?: boolean
  submission_tier: string | null
  submission_reason: string | null
  /** heuristic | fast | bypass | unconstrained — which mining path submitted this vuln */
  mining_path?: string | null
  /** Reviewer-judged RCE effect; required for unconstrained vulns */
  rce_effect?: boolean | null
  /** default | specific — default config vs specific app config */
  config_premise?: string | null
  root_cause_key: string | null
  merged_into_id: number | null
  review_rounds: number
  return_reason: string | null
  /** timeout — closed after review timeouts; empty/null — reviewer-judged FP */
  fp_kind?: string | null
  intended_behavior: boolean
  report_path: string | null
  verifier_status?: string | null
  verifier_verified_url?: string | null
  verifier_ask_reason?: string | null
  verifier_user_instruction?: string | null
  verifier_consent?: boolean
  created_at: string
  updated_at: string
}

export type VulnListQuery = {
  projectId?: number
  status?: string
  attackSurface?: string
  submissionTier?: string
  rootCauseKey?: string
  trackingStatus?: string
  createdDate?: string
  vulnType?: string
  q?: string
  limit?: number
  offset?: number
}

export type VulnList = {
  items: Vuln[]
  total: number
  limit: number
  offset: number
}

export type VerifierConsentItem = {
  id: number
  project_id: number
  project_name: string
  title: string
  vuln_type: string | null
  severity: string | null
  severity_score: number | null
  cvss_vector?: string | null
  verifier_ask_reason: string | null
  verifier_status: string
  updated_at: string
}

export type VerifierConsentResult = {
  ok: boolean
  action?: string | null
  vuln_id?: number | null
  verifier_status?: string | null
  instruction?: string | null
  message?: string | null
  error?: string | null
}

export type HarnessConsentItem = {
  id: number
  project_id: number
  project_name: string
  title: string
  vuln_type: string | null
  severity: string | null
  severity_score: number | null
  cvss_vector?: string | null
  harness_ask_reason: string | null
  harness_ask_status: string
  updated_at: string
}

export type UserAskCount = {
  count: number
  verifier?: number
  harness?: number
}

export type VulnDetail = Vuln & {
  source_sink: string | null
  auth_premise: string | null
  http_request: string | null
  poc_code: string | null
  expected_evidence: string | null
  report_md: string | null
  advisory_md: string | null
  cve_json: string | null
  merged_from_ids?: number[]
  verifier_poc?: string | null
  verifier_response?: string | null
  verifier_targets?: VerifierTarget[]
  verifier_fofa_query?: string | null
  can_dynamic_verify?: boolean
  dynamic_verify_queued?: boolean
  can_internet_verify?: boolean
  internet_verify_queued?: boolean
}

export type VerifierTarget = {
  host: string
  ip?: string
  port?: string
  title?: string
  protocol?: string
  status: 'success' | 'fail' | 'untested' | string
  note?: string
}

export type VulnFollowUpMessage = {
  id: string
  role: 'user' | 'assistant'
  content: string
  created_at: string
  reviewer_phase_run_id: number | null
}

export type VulnFollowUpThread = {
  vuln_id: number
  project_id: number
  reviewer_phase_run_id: number | null
  reviewer_context_available: boolean
  messages: VulnFollowUpMessage[]
}

export type VulnReportKind = 'report' | 'advisory' | 'cve'

export type VulnReportRevision = {
  vuln_id: number
  project_id: number
  kind: VulnReportKind
  reviewer_phase_run_id: number | null
  reviewer_context_available: boolean
  original_text: string
  revised_text: string
  summary: string
}

export type VulnReportApplyResult = {
  ok: boolean
  vuln_id: number
  project_id: number
  kind: VulnReportKind
  content: string
  message: string
}

export type LogRoundKind = 'plan' | 'audit'
export type LogActivity = 'normal' | 'compression' | 'round_summary'

export type LogEvent = {
  kind: string
  text?: string
  ts?: string
  source?: string
  command?: string
  output?: string
  exit_code?: number | null
  input?: number
  output_tokens?: number
  cached?: number
  total?: number
  cost_usd?: number
  phase?: string
  phase_label?: string
  tool?: string
  role?: string
  seq?: number
  traceback?: string
  duration_ms?: number
  phase_run_id?: number
  round_id?: number | null
  round_kind?: LogRoundKind | null
  activity?: LogActivity | null
  thread_id?: string | null
  session?: number
  session_start?: boolean
}

export type EventsChunk = {
  events: LogEvent[]
  offset: number
  done: boolean
  oldest: number
  has_older: boolean
  total: number
  file_end: number
  session: number
  session_count: number
}

export type EventsQuery = {
  offset?: number
  limit?: number
  tail?: boolean
  before?: number
  phase?: string
  session?: number
  all_sessions?: boolean
  round_id?: number
  round_kind?: LogRoundKind
  activity?: LogActivity
  thread_id?: string
}

export type PhaseReport = {
  id: string
  phase: string
  phase_label: string
  subphase: string
  subphase_label: string
  kind: string
  kind_label: string
  round: number | null
  title: string
  preview: string
  mtime: string
  size: number
}

export type PhaseReportGroup = {
  phase: string
  label: string
  count: number
  subphase_counts: Record<string, number>
  reports: PhaseReport[]
}

export type PhaseReportList = {
  phases: PhaseReportGroup[]
  count: number
  selected_count: number
  limit: number | null
  offset: number
  phase: string
  subphase: string
}

export type PhaseReportDetail = PhaseReport & {
  content: string
}

export type LlmPoolEndpoint = {
  id: string
  base_url: string
  api_key_set: boolean
  model: string
  wire_api?: string
  context_window?: number | null
  max_inflight: number
  weight?: number
  disabled: boolean
}

export type Settings = {
  llm_providers: Array<{
    id: string
    name: string
    base_url: string
    wire_api: string
    env_key: string
    api_key_set: boolean
    endpoints?: LlmPoolEndpoint[]
  }>
  llm_roles: Record<string, { provider_id: string; model: string; reasoning_effort: string }>
  llm_endpoints: LlmPoolEndpoint[]
  llm_thread_limit: number
  llm_min_request_interval_sec: number
  github_pat_set: boolean
  fofa_key_set: boolean
  fofa_base_url: string
  default_model: string
  default_base_url: string
  default_api_key_set: boolean
  context_window: number
  context_compress_ratio: number
  http_proxy: string
  chat_proxy: string
  cli_tools_dir: string
  codegraph_path: string
  access_token_set: boolean
  llm_model_prices: LlmModelPrice[]
  subagent_model: string
  subagent_max_turns: number
  subagent_endpoints: LlmPoolEndpoint[]
}

export type LlmModelPrice = {
  model: string
  input_per_million: number
  output_per_million: number
  cache_per_million: number
}

export type LlmEndpointUsage = {
  id: string
  base_url: string
  used: number
  limit: number
  cooldown_sec: number
  last_error: string
  error_kind?: string
  disabled: boolean
}

export type LlmThreadUsage = {
  used: number
  limit: number
  waiting: number
  endpoints?: LlmEndpointUsage[]
}

export type LlmProbeBody = {
  pool?: 'default' | 'subagent'
  endpoint_id?: string | null
  base_url?: string | null
  api_key?: string | null
  model?: string | null
  wire_api?: string | null
}

export type LlmModelList = {
  ok: boolean
  models: string[]
  count: number
  latency_ms: number | null
  error: string | null
}

export type LlmTest = {
  ok: boolean
  model: string
  latency_ms: number | null
  error: string | null
  reply: string | null
}

export type LiveLogPurge = {
  ok: boolean
  older_than_days: number
  projects: number
  files: number
  bytes: number
}

export type AppUpdateStatus = {
  git_available: boolean
  docker_runtime: boolean
  current_version: string
  current_sha: string
  current_sha_short: string
  remote_name: string
  remote_url: string
  remote_ref: string
  remote_sha: string
  remote_sha_short: string
  remote_version: string
  update_available: boolean
  can_apply: boolean
  apply_blocked_reason: string
  dirty: boolean
  applying: boolean
  restarting: boolean
  last_checked_at: string | null
  last_error: string
  check_interval_sec: number
  update_mode?: string
}

export type AppUpdateApply = {
  ok: boolean
  restarting: boolean
  reason: string
  error: string
  old_sha: string
  new_sha: string
  pulled: boolean
  overwrite_files: string[]
  confirmation_token: string
}

export type DockerContainer = {
  id: string
  short_id: string
  name: string
  status: string
  image: string
  ports: string[]
  labels: Record<string, string>
  kind: 'lab' | 'sidecar' | 'sandbox' | 'other' | string
  project_id: number | null
  project_name: string | null
  created: string | null
}

export type DockerImage = {
  id: string
  short_id: string
  tags: string[]
  label: string
  status: string
  size_bytes: number
  size_mb: number
  kind: 'lab' | 'sandbox' | 'dependency' | 'other' | string
  project_id: number | null
  project_name: string | null
  deletable: boolean
  in_use: boolean
  dangling: boolean
  created: string | null
}

export type DockerImageUsage = {
  image_count: number
  dangling_count: number
  total_bytes: number
  total_mb: number
  total_gb: number
}

export type DockerActionItem = {
  id: string
  status: string
  error: string | null
}

export type DockerActionBatch = {
  results: DockerActionItem[]
}

export type DockerImagePruneResult = {
  skipped: boolean
  reason: string | null
  containers_removed: number
  images_deleted: number
  freed_bytes: number
  freed_mb: number
  errors: string[]
}

export type FofaProbeBody = {
  key?: string | null
  base_url?: string | null
}

export type FofaTest = {
  ok: boolean
  latency_ms: number | null
  username: string
  fcoin: number | null
  isvip: boolean | null
  error: string | null
  account_error: boolean
}

export type GithubProbeBody = {
  github_pat?: string | null
  http_proxy?: string | null
}

export type GithubTest = {
  ok: boolean
  latency_ms: number | null
  authenticated: boolean
  login: string
  rate_limit: number | null
  rate_remaining: number | null
  error: string | null
}

export type CodegraphProbeBody = {
  codegraph_path?: string | null
}

export type CodegraphTest = {
  ok: boolean
  path: string
  version: string
  latency_ms: number | null
  error: string | null
}

export type GithubCandidate = {
  id: number
  full_name: string
  html_url: string
  description: string | null
  language: string | null
  stars: number
  pushed_at: string | null
  target_kind: 'web' | 'library' | 'mixed'
  target_kind_reason: string | null
  advisory_count: number
  latest_ghsa_id: string | null
  latest_ghsa_url: string | null
  status: 'eligible' | 'skipped' | 'imported' | 'dismissed' | string
  project_id: number | null
  skip_reason: string | null
  discovered_at: string
  updated_at: string | null
}

export type GithubCandidateList = {
  items: GithubCandidate[]
  total: number
  limit: number
  offset: number
}

export type GithubDiscoverSearch = {
  ok: boolean
  error: string | null
  added: number
  items: GithubCandidate[]
  scanned_advisories: number
  scanned_repos: number
  skipped_seen: number
  pages: number
  authenticated: boolean
  warning: string | null
  limit: number
  prompt?: string | null
  timed_out?: boolean
}

export type GithubDiscoverDismissAll = {
  dismissed: number
}

const ACCESS_TOKEN_KEY = 'vulnhunter_access_token'

type AuthListener = () => void
const authListeners = new Set<AuthListener>()

export function getAccessToken(): string {
  try {
    return sessionStorage.getItem(ACCESS_TOKEN_KEY) || ''
  } catch {
    return ''
  }
}

export function setAccessToken(token: string) {
  const next = token.trim()
  const prev = getAccessToken()
  try {
    if (next) sessionStorage.setItem(ACCESS_TOKEN_KEY, next)
    else sessionStorage.removeItem(ACCESS_TOKEN_KEY)
  } catch {
    /* ignore quota / private mode */
  }
  if (prev !== next) notifyAuthChanged()
}

export function subscribeAuth(listener: AuthListener): () => void {
  authListeners.add(listener)
  return () => {
    authListeners.delete(listener)
  }
}

export function isTimeoutError(e: unknown): boolean {
  if (e instanceof DOMException && (e.name === 'TimeoutError' || e.name === 'AbortError')) return true
  if (e instanceof Error) {
    if (e.name === 'TimeoutError' || e.name === 'AbortError') return true
    const msg = (e.message || '').toLowerCase()
    if (msg === 'signal timed out' || msg.includes('the operation was aborted')) return true
  }
  return false
}

export function formatApiError(e: unknown, timeoutMessage?: string): string {
  if (isTimeoutError(e)) return timeoutMessage || t('api.timeout')
  const text = e instanceof Error ? e.message : String(e || '')
  if (!text) return t('api.failed')
  try {
    const parsed = JSON.parse(text) as { detail?: unknown }
    if (typeof parsed?.detail === 'string' && parsed.detail.trim()) return parsed.detail
  } catch {
    /* keep raw */
  }
  return text
}

export function formatProjectsListError(e: unknown, hasCached: boolean): string {
  if (isTimeoutError(e)) {
    return hasCached ? t('api.projectsRefreshTimeout') : t('api.projectsLoadTimeout')
  }
  return formatApiError(e)
}

export function notifyAuthChanged() {
  authListeners.forEach((fn) => fn())
}

export function withAccessTokenParam(params: URLSearchParams): URLSearchParams {
  const token = getAccessToken()
  if (token) params.set('access_token', token)
  return params
}

const DEFAULT_API_TIMEOUT_MS = 30_000
const PROJECT_READ_TIMEOUT_MS = 60_000
/** Settings probes (LLM / FOFA / GitHub / CodeGraph). Backend probes are 15–30s. */
const PROBE_TIMEOUT_MS = 60_000
/** Disk-heavy: purge live logs, delete project, reset progress, large reports. */
const IO_TIMEOUT_MS = 180_000
/** Docker start/stop/prune/remove. */
const DOCKER_TIMEOUT_MS = 180_000
/** Lab start/stop waits on `docker compose up` (backend up to 600s). */
const LAB_TIMEOUT_MS = 660_000
/** Discover search: 600s base, +60s per repo over 5, plus client buffer. */
export const DISCOVER_TIMEOUT_BASE_SEC = 600
export const DISCOVER_TIMEOUT_EXTRA_SEC = 60
export const DISCOVER_TIMEOUT_BASE_LIMIT = 5
const DISCOVER_TIMEOUT_CLIENT_BUFFER_MS = 30_000
/** Ask/revise a vuln report: backend LLM read is 3–10 min plus pool wait. */
const FOLLOWUP_LLM_TIMEOUT_MS = 900_000
const UPLOAD_TIMEOUT_MIN_MS = 120_000
const UPLOAD_TIMEOUT_MAX_MS = 3_600_000
const UPLOAD_TIMEOUT_BASE_MS = 60_000

/** Zip upload timeout: min 2 min, ~1s/MB, max 60 min. */
export function uploadTimeoutMs(sizeBytes: number): number {
  const size = Math.max(0, Number(sizeBytes) || 0)
  const bySize = UPLOAD_TIMEOUT_BASE_MS + Math.floor(size / 1024)
  return Math.min(UPLOAD_TIMEOUT_MAX_MS, Math.max(UPLOAD_TIMEOUT_MIN_MS, bySize))
}

export function clampDiscoverLimit(limit = 5): number {
  const n = Math.trunc(Number(limit) || 5)
  if (!Number.isFinite(n)) return 5
  return Math.max(1, Math.min(20, n))
}

/** Backend wall-clock budget for one discovery search. */
export function discoverSearchTimeoutSec(limit = 5): number {
  const n = clampDiscoverLimit(limit)
  return (
    DISCOVER_TIMEOUT_BASE_SEC +
    Math.max(0, n - DISCOVER_TIMEOUT_BASE_LIMIT) * DISCOVER_TIMEOUT_EXTRA_SEC
  )
}

/** Fetch timeout: backend budget plus a short buffer so the API can return a timeout body. */
export function discoverSearchTimeoutMs(limit = 5): number {
  return discoverSearchTimeoutSec(limit) * 1000 + DISCOVER_TIMEOUT_CLIENT_BUFFER_MS
}

type ApiFetchInit = RequestInit & {
  /** Omit to use DEFAULT_API_TIMEOUT_MS; null disables the client timeout. */
  timeoutMs?: number | null
}

function apiFetch(url: string, init?: ApiFetchInit): Promise<Response> {
  const headers = new Headers(init?.headers)
  const token = getAccessToken()
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  const { timeoutMs, signal, ...rest } = init ?? {}
  let nextSignal = signal
  if (!nextSignal) {
    const ms = timeoutMs === null ? null : (timeoutMs ?? DEFAULT_API_TIMEOUT_MS)
    if (ms != null) nextSignal = AbortSignal.timeout(ms)
  }
  return fetch(url, { ...rest, signal: nextSignal, headers }).catch((e) => {
    if (isTimeoutError(e)) {
      const err = new Error(t('api.timeout'))
      err.name = 'TimeoutError'
      throw err
    }
    throw e
  })
}

function errorFromResponse(status: number, text: string, statusText: string): Error {
  const raw = text || statusText
  try {
    const parsed = JSON.parse(raw) as { detail?: unknown }
    if (typeof parsed?.detail === 'string') return new Error(parsed.detail)
  } catch {
    /* keep raw body */
  }
  return new Error(raw)
}

async function request<T>(url: string, init?: ApiFetchInit): Promise<T> {
  const res = await apiFetch(url, init)
  if (res.status === 401) {
    setAccessToken('')
  }
  if (!res.ok) {
    const text = await res.text()
    throw errorFromResponse(res.status, text, res.statusText)
  }
  if (res.status === 204) return undefined as T
  return res.json()
}

function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback
  const star = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(header)
  if (star?.[1]) {
    const raw = star[1].trim().replace(/^"(.*)"$/, '$1')
    try {
      return decodeURIComponent(raw)
    } catch {
      return raw
    }
  }
  const plain = /filename="([^"]+)"|filename=([^;]+)/i.exec(header)
  return (plain?.[1] || plain?.[2] || fallback).trim()
}

export type CatalogAgent = {
  key: string
  name: string
  group: string
  summary: string
  prompt_file: string
  customized: boolean
  shared_with: string[]
  title: string
  excerpt: string
  llm_role: string
  tools: string[]
}

export type CatalogAgentDetail = CatalogAgent & {
  prompt: string
  appendices: string[]
}

export type CatalogToolParamSchema = {
  type?: string
  properties?: Record<string, { type?: string; description?: string }>
  required?: string[]
}

export type CatalogTool = {
  name: string
  description: string
  group: string
  parallel_safe: boolean
  roles: string[]
  parameters: CatalogToolParamSchema
}

export const api = {
  listProjects: (query?: ProjectListQuery, opts?: { etag?: string }) => {
    const params = new URLSearchParams()
    if (query?.limit != null) params.set('limit', String(query.limit))
    if (query?.offset != null) params.set('offset', String(query.offset))
    if (query?.q) params.set('q', query.q)
    if (query?.run_status) params.set('run_status', query.run_status)
    const stamp = (opts?.etag || '').replace(/"/g, '')
    if (stamp) params.set('since', stamp)
    const s = params.toString()
    return request<ProjectList>(`/api/projects${s ? `?${s}` : ''}`, {
      timeoutMs: PROJECT_READ_TIMEOUT_MS,
    }).then((data) => ({
      ...data,
      notModified: Boolean(data.unchanged),
    }))
  },
  listProjectNames: () => request<ProjectName[]>('/api/projects/names'),
  getProject: (id: number, since?: string) => {
    const stamp = (since || '').replace(/"/g, '')
    const params = new URLSearchParams()
    if (stamp) params.set('since', stamp)
    const s = params.toString()
    return request<Project>(`/api/projects/${id}${s ? `?${s}` : ''}`, {
      timeoutMs: PROJECT_READ_TIMEOUT_MS,
    }).then((data) => ({
      ...data,
      notModified: Boolean(data.unchanged),
    }))
  },
  listDiscoveries: (query?: { limit?: number; offset?: number }) => {
    const params = new URLSearchParams()
    if (query?.limit != null) params.set('limit', String(query.limit))
    if (query?.offset != null) params.set('offset', String(query.offset))
    const s = params.toString()
    return request<GithubCandidateList>(`/api/discoveries${s ? `?${s}` : ''}`)
  },
  searchDiscoveries: (limit = 5, prompt = '', minStars = 1000) =>
    request<GithubDiscoverSearch>('/api/discoveries/search', {
      method: 'POST',
      timeoutMs: discoverSearchTimeoutMs(limit),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ limit, prompt: prompt.trim() || undefined, min_stars: minStars }),
    }),
  dismissDiscovery: (id: number) =>
    request<GithubCandidate>(`/api/discoveries/${id}`, { method: 'DELETE' }),
  dismissAllDiscoveries: () =>
    request<GithubDiscoverDismissAll>('/api/discoveries/dismiss-all', { method: 'POST' }),
  createGithub: (
    source_url: string,
    name = '',
    audit_mode: 'bounty' | 'full' | 'custom' = 'bounty',
    opts: {
      target_kind?: 'web' | 'library' | 'mixed'
      vuln_categories?: ('frontend' | 'backend')[]
      custom_audit_mode_id?: number | null
      bounty_focus?: string[]
      manual_lab?: boolean
      manual_lab_prompt?: string
      verifier_enabled?: boolean
      attack_chain_enabled?: boolean
      code_intel_enabled?: boolean
      dynamic_verify_enabled?: boolean
      dynamic_verify_mode?: 'off' | 'lab' | 'harness'
      heuristic_enabled?: boolean
      heuristic_lite?: boolean
      fast_enabled?: boolean
      bypass_enabled?: boolean
      unconstrained_enabled?: boolean
      recon_source_ext_enabled?: boolean
      recon_old_vuln_enabled?: boolean
      recon_mark_enabled?: boolean
      llm_model?: string
      worker_hint?: string
      recon_hint?: string
      max_llm_spend_usd?: number
      continue_review_on_budget_exhausted?: boolean
    } = {},
  ) =>
    request<Project>('/api/projects', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_type: 'github',
        source_url,
        name,
        audit_mode,
        bounty_focus: opts.bounty_focus ?? null,
        target_kind: opts.target_kind || 'web',
        vuln_categories: opts.vuln_categories ?? null,
        custom_audit_mode_id: opts.custom_audit_mode_id ?? null,
        manual_lab: Boolean(opts.manual_lab),
        manual_lab_prompt: opts.manual_lab_prompt || '',
        verifier_enabled: Boolean(opts.verifier_enabled),
        attack_chain_enabled: Boolean(opts.attack_chain_enabled),
        code_intel_enabled: Boolean(opts.code_intel_enabled),
        dynamic_verify_enabled: Boolean(opts.dynamic_verify_enabled),
        dynamic_verify_mode: opts.dynamic_verify_mode || (opts.dynamic_verify_enabled ? 'lab' : 'off'),
        heuristic_enabled: opts.heuristic_enabled === true,
        heuristic_lite: Boolean(opts.heuristic_lite),
        fast_enabled: Boolean(opts.fast_enabled),
        bypass_enabled: Boolean(opts.bypass_enabled),
        unconstrained_enabled: opts.unconstrained_enabled !== false,
        recon_source_ext_enabled: opts.recon_source_ext_enabled === true,
        recon_old_vuln_enabled: opts.recon_old_vuln_enabled === true,
        recon_mark_enabled: opts.recon_mark_enabled === true,
        llm_model: (opts.llm_model || '').trim(),
        worker_hint: opts.worker_hint || '',
        recon_hint: opts.recon_hint || '',
        max_llm_spend_usd: opts.max_llm_spend_usd || 0,
        continue_review_on_budget_exhausted: Boolean(
          opts.continue_review_on_budget_exhausted,
        ),
      }),
    }),
  uploadZip: async (
    file: File,
    name = '',
    audit_mode: 'bounty' | 'full' | 'custom' = 'bounty',
    opts: {
      target_kind?: 'web' | 'library' | 'mixed'
      vuln_categories?: ('frontend' | 'backend')[]
      custom_audit_mode_id?: number | null
      bounty_focus?: string[]
      manual_lab?: boolean
      manual_lab_prompt?: string
      verifier_enabled?: boolean
      attack_chain_enabled?: boolean
      code_intel_enabled?: boolean
      dynamic_verify_enabled?: boolean
      dynamic_verify_mode?: 'off' | 'lab' | 'harness'
      heuristic_enabled?: boolean
      heuristic_lite?: boolean
      fast_enabled?: boolean
      bypass_enabled?: boolean
      unconstrained_enabled?: boolean
      recon_source_ext_enabled?: boolean
      recon_old_vuln_enabled?: boolean
      recon_mark_enabled?: boolean
      llm_model?: string
      worker_hint?: string
      recon_hint?: string
      max_llm_spend_usd?: number
      continue_review_on_budget_exhausted?: boolean
    } = {},
  ) => {
    const fd = new FormData()
    fd.append('file', file)
    if (name) fd.append('name', name)
    fd.append('audit_mode', audit_mode)
    if (opts.bounty_focus) fd.append('bounty_focus', JSON.stringify(opts.bounty_focus))
    fd.append('target_kind', opts.target_kind || 'web')
    if (opts.vuln_categories) fd.append('vuln_categories', JSON.stringify(opts.vuln_categories))
    if (opts.custom_audit_mode_id != null) {
      fd.append('custom_audit_mode_id', String(opts.custom_audit_mode_id))
    }
    fd.append('manual_lab', opts.manual_lab ? 'true' : 'false')
    fd.append('manual_lab_prompt', opts.manual_lab_prompt || '')
    fd.append('verifier_enabled', opts.verifier_enabled ? 'true' : 'false')
    fd.append('attack_chain_enabled', opts.attack_chain_enabled ? 'true' : 'false')
    fd.append('code_intel_enabled', opts.code_intel_enabled ? 'true' : 'false')
    fd.append('dynamic_verify_enabled', opts.dynamic_verify_enabled ? 'true' : 'false')
    fd.append(
      'dynamic_verify_mode',
      opts.dynamic_verify_mode || (opts.dynamic_verify_enabled ? 'lab' : 'off'),
    )
    fd.append('heuristic_enabled', opts.heuristic_enabled === true ? 'true' : 'false')
    fd.append('heuristic_lite', opts.heuristic_lite ? 'true' : 'false')
    fd.append('fast_enabled', opts.fast_enabled ? 'true' : 'false')
    fd.append('bypass_enabled', opts.bypass_enabled ? 'true' : 'false')
    fd.append('unconstrained_enabled', opts.unconstrained_enabled === false ? 'false' : 'true')
    fd.append('recon_source_ext_enabled', opts.recon_source_ext_enabled === true ? 'true' : 'false')
    fd.append('recon_old_vuln_enabled', opts.recon_old_vuln_enabled === true ? 'true' : 'false')
    fd.append('recon_mark_enabled', opts.recon_mark_enabled === true ? 'true' : 'false')
    fd.append('llm_model', (opts.llm_model || '').trim())
    fd.append('worker_hint', opts.worker_hint || '')
    fd.append('recon_hint', opts.recon_hint || '')
    fd.append('max_llm_spend_usd', String(opts.max_llm_spend_usd || 0))
    fd.append(
      'continue_review_on_budget_exhausted',
      opts.continue_review_on_budget_exhausted ? 'true' : 'false',
    )
    return request<Project>('/api/projects/upload', {
      method: 'POST',
      body: fd,
      timeoutMs: uploadTimeoutMs(file.size),
    })
  },
  updateProject: (
    id: number,
    body: {
      audit_mode?: 'bounty' | 'full' | 'custom'
      bounty_focus?: string[]
      target_kind?: 'web' | 'library' | 'mixed'
      vuln_categories?: ('frontend' | 'backend')[]
      custom_audit_mode_id?: number | null
      manual_lab?: boolean
      manual_lab_prompt?: string | null
      verifier_enabled?: boolean
      attack_chain_enabled?: boolean
      code_intel_enabled?: boolean
      dynamic_verify_enabled?: boolean
      dynamic_verify_mode?: 'off' | 'lab' | 'harness'
      heuristic_enabled?: boolean
      heuristic_lite?: boolean
      fast_enabled?: boolean
      bypass_enabled?: boolean
      unconstrained_enabled?: boolean
      recon_source_ext_enabled?: boolean
      recon_old_vuln_enabled?: boolean
      recon_mark_enabled?: boolean
      llm_model?: string
      worker_hint?: string
      recon_hint?: string
      max_llm_spend_usd?: number
      continue_review_on_budget_exhausted?: boolean
    },
  ) =>
    request<Project>(`/api/projects/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  listBuiltinAuditModes: () => request<BuiltinAuditMode[]>('/api/settings/builtin-audit-modes'),
  listCustomAuditModes: () => request<CustomAuditMode[]>('/api/settings/custom-audit-modes'),
  createCustomAuditMode: (body: { name: string; body: string }) =>
    request<CustomAuditMode>('/api/settings/custom-audit-modes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  updateCustomAuditMode: (id: number, body: { name?: string; body?: string }) =>
    request<CustomAuditMode>(`/api/settings/custom-audit-modes/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  deleteCustomAuditMode: (id: number) =>
    request<{ ok: boolean }>(`/api/settings/custom-audit-modes/${id}`, { method: 'DELETE' }),
  pause: (id: number) => request(`/api/projects/${id}/pause`, { method: 'POST' }),
  resume: (id: number) => request(`/api/projects/${id}/resume`, { method: 'POST' }),
  rebuildCodeIntel: (id: number) =>
    request<{ ok: boolean; status?: string; error?: string }>(`/api/projects/${id}/code-intelligence/rebuild`, {
      method: 'POST',
      timeoutMs: PROJECT_READ_TIMEOUT_MS,
    }),
  requestVulnDedup: (id: number, vulnIds: number[]) =>
    request<{ ok: boolean; vuln_ids: number[]; count: number }>(`/api/projects/${id}/vuln-dedup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vuln_ids: vulnIds }),
    }),
  openFactIntentSession: (id: number) =>
    request<void>(`/api/projects/${id}/fact-intent/session`, { method: 'POST' }),
  openCodeIntelUi: (id: number) =>
    request<{ ok: boolean; url?: string; reused?: boolean; builtin?: boolean }>(
      `/api/projects/${id}/code-intelligence/ui`,
      { method: 'POST', timeoutMs: IO_TIMEOUT_MS },
    ),
  queryCodeIntelSymbols: (id: number, q: string) =>
    request<CodeIntelQueryOut>(
      `/api/projects/${id}/code-intelligence/symbols?q=${encodeURIComponent(q)}`,
      { timeoutMs: PROJECT_READ_TIMEOUT_MS },
    ),
  queryCodeIntelCallers: (id: number, symbol: string) =>
    request<CodeIntelQueryOut>(
      `/api/projects/${id}/code-intelligence/callers?symbol=${encodeURIComponent(symbol)}`,
      { timeoutMs: PROJECT_READ_TIMEOUT_MS },
    ),
  queryCodeIntelCallees: (id: number, symbol: string) =>
    request<CodeIntelQueryOut>(
      `/api/projects/${id}/code-intelligence/callees?symbol=${encodeURIComponent(symbol)}`,
      { timeoutMs: PROJECT_READ_TIMEOUT_MS },
    ),
  getConversationState: (id: number, logPhase: string) =>
    request<ConversationState>(
      `/api/projects/${id}/conversation?log_phase=${encodeURIComponent(logPhase)}`,
    ),
  postConversation: (id: number, body: ConversationRequest) =>
    request(`/api/projects/${id}/conversation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        log_phase: body.log_phase,
        action: body.action,
        message: body.message ?? '',
        ...(body.thread_id != null ? { thread_id: body.thread_id } : {}),
        ...(body.round_id != null ? { round_id: body.round_id } : {}),
        ...(body.activity != null ? { activity: body.activity } : {}),
      }),
    }),
  rerunReconSubphase: (id: number, subphase: 'map' | 'attack_surface' | 'old_vulns') =>
    request(`/api/projects/${id}/recon-subphases/${subphase}/rerun`, { method: 'POST' }),
  retryLabSetup: (id: number, userMessage = '') =>
    request(`/api/projects/${id}/lab-setup/retry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_message: userMessage }),
    }),
  getLab: (id: number) => request<ProjectLab>(`/api/projects/${id}/lab`, { timeoutMs: PROJECT_READ_TIMEOUT_MS }),
  patchLab: (id: number, body: ProjectLabPatch) =>
    request<ProjectLab>(`/api/projects/${id}/lab`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  startLab: (id: number) =>
    request<ProjectLab>(`/api/projects/${id}/lab/start`, { method: 'POST', timeoutMs: LAB_TIMEOUT_MS }),
  stopLab: (id: number) =>
    request<ProjectLab>(`/api/projects/${id}/lab/stop`, { method: 'POST', timeoutMs: LAB_TIMEOUT_MS }),
  resetProgress: (id: number) =>
    request<Project>(`/api/projects/${id}/reset-progress`, { method: 'POST', timeoutMs: IO_TIMEOUT_MS }),
  cancel: (id: number) => request(`/api/projects/${id}/cancel`, { method: 'POST' }),
  deleteProject: (id: number) =>
    request(`/api/projects/${id}`, { method: 'DELETE', timeoutMs: IO_TIMEOUT_MS }),
  events: (id: number, query: EventsQuery = {}) => {
    const q = new URLSearchParams()
    if (query.offset != null) q.set('offset', String(query.offset))
    if (query.limit != null) q.set('limit', String(query.limit))
    if (query.tail) q.set('tail', 'true')
    if (query.before != null) q.set('before', String(query.before))
    if (query.phase) q.set('phase', query.phase)
    if (query.session != null) q.set('session', String(query.session))
    if (query.all_sessions) q.set('all_sessions', 'true')
    if (query.round_id != null) q.set('round_id', String(query.round_id))
    if (query.round_kind) q.set('round_kind', query.round_kind)
    if (query.activity) q.set('activity', query.activity)
    if (query.thread_id) q.set('thread_id', query.thread_id)
    const s = q.toString()
    return request<EventsChunk>(`/api/projects/${id}/events${s ? `?${s}` : ''}`, {
      timeoutMs: PROJECT_READ_TIMEOUT_MS,
    })
  },
  listPhaseReports: (
    id: number,
    query: { phase?: string; subphase?: string; limit?: number; offset?: number } = {},
  ) => {
    const q = new URLSearchParams()
    if (query.phase) q.set('phase', query.phase)
    if (query.subphase) q.set('subphase', query.subphase)
    if (query.limit != null) q.set('limit', String(query.limit))
    if (query.offset != null) q.set('offset', String(query.offset))
    const s = q.toString()
    return request<PhaseReportList>(`/api/projects/${id}/reports${s ? `?${s}` : ''}`, {
      timeoutMs: PROJECT_READ_TIMEOUT_MS,
    })
  },
  getPhaseReport: (id: number, path: string) =>
    request<PhaseReportDetail>(`/api/projects/${id}/reports/file?path=${encodeURIComponent(path)}`, {
      timeoutMs: IO_TIMEOUT_MS,
    }),
  listVulns: (query: VulnListQuery = {}) => {
    const q = new URLSearchParams()
    if (query.projectId != null) q.set('project_id', String(query.projectId))
    if (query.status) q.set('status', query.status)
    if (query.attackSurface) q.set('attack_surface', query.attackSurface)
    if (query.submissionTier) q.set('submission_tier', query.submissionTier)
    if (query.rootCauseKey) q.set('root_cause_key', query.rootCauseKey)
    if (query.trackingStatus) q.set('tracking_status', query.trackingStatus)
    if (query.createdDate) q.set('created_date', query.createdDate)
    if (query.vulnType) q.set('vuln_type', query.vulnType)
    if (query.q) q.set('q', query.q)
    if (query.limit != null) q.set('limit', String(query.limit))
    if (query.offset != null) q.set('offset', String(query.offset))
    const s = q.toString()
    return request<VulnList>(`/api/vulns${s ? `?${s}` : ''}`, { timeoutMs: PROJECT_READ_TIMEOUT_MS })
  },
  listAllVulns: async (query: Omit<VulnListQuery, 'limit' | 'offset'> = {}) => {
    const pageSize = 200
    const items: Vuln[] = []
    let offset = 0
    let total = Number.POSITIVE_INFINITY
    while (offset < total) {
      const page = await api.listVulns({ ...query, limit: pageSize, offset })
      items.push(...page.items)
      total = page.total
      if (!page.items.length) break
      offset += page.items.length
    }
    return items
  },
  getVulnCalendar: (year: number, month: number, projectId?: number) => {
    const q = new URLSearchParams()
    q.set('year', String(year))
    q.set('month', String(month))
    if (projectId != null) q.set('project_id', String(projectId))
    return request<VulnCalendar>(`/api/vulns/calendar?${q.toString()}`)
  },
  getVuln: (id: number) => request<VulnDetail>(`/api/vulns/${id}`),
  listVerifierConsent: (projectId?: number) => {
    const q = new URLSearchParams()
    if (projectId != null) q.set('project_id', String(projectId))
    const s = q.toString()
    return request<VerifierConsentItem[]>(`/api/vulns/verifier-consent${s ? `?${s}` : ''}`)
  },
  verifierConsentCount: (projectId?: number) => {
    const q = new URLSearchParams()
    if (projectId != null) q.set('project_id', String(projectId))
    const s = q.toString()
    return request<UserAskCount>(`/api/vulns/verifier-consent/count${s ? `?${s}` : ''}`)
  },
  resolveVerifierConsent: (id: number, action: 'skip' | 'continue', instruction?: string) =>
    request<VerifierConsentResult>(`/api/vulns/${id}/verifier-consent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, instruction: instruction || null }),
    }),
  listHarnessConsent: (projectId?: number) => {
    const q = new URLSearchParams()
    if (projectId != null) q.set('project_id', String(projectId))
    const s = q.toString()
    return request<HarnessConsentItem[]>(`/api/vulns/harness-consent${s ? `?${s}` : ''}`)
  },
  resolveHarnessConsent: (id: number, action: 'skip' | 'continue', instruction?: string) =>
    request<VerifierConsentResult>(`/api/vulns/${id}/harness-consent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, instruction: instruction || null }),
    }),
  updateVulnTracking: (id: number, tracking_status: VulnTrackingStatus) =>
    request<Vuln>(`/api/vulns/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tracking_status }),
    }),
  markVulns: (ids: number[], tracking_status: VulnTrackingStatus) =>
    request<Vuln[]>('/api/vulns/mark', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids, tracking_status }),
    }),
  listVulnFollowUps: (id: number) => request<VulnFollowUpThread>(`/api/vulns/${id}/follow-ups`),
  askVulnFollowUp: (id: number, question: string) =>
    request<VulnFollowUpThread>(`/api/vulns/${id}/follow-ups`, {
      method: 'POST',
      timeoutMs: FOLLOWUP_LLM_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question }),
    }),
  generateVulnReportRevision: (id: number, kind: VulnReportKind, instruction: string) =>
    request<VulnReportRevision>(`/api/vulns/${id}/report-revisions`, {
      method: 'POST',
      timeoutMs: FOLLOWUP_LLM_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, instruction }),
    }),
  applyVulnReportRevision: (id: number, kind: VulnReportKind, content: string, note?: string) =>
    request<VulnReportApplyResult>(`/api/vulns/${id}/report-revisions/apply`, {
      method: 'POST',
      timeoutMs: IO_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, content, note: note || null }),
    }),
  requestDynamicVerify: (id: number) =>
    request<{ ok: boolean; vuln_id: number; project_id: number; phase_run_id: number }>(
      `/api/vulns/${id}/dynamic-verify`,
      { method: 'POST' },
    ),
  requestInternetVerify: (id: number) =>
    request<{
      ok: boolean
      vuln_id: number
      project_id: number
      verifier_status: string
      verifier_enabled: boolean
    }>(`/api/vulns/${id}/internet-verify`, { method: 'POST' }),
  downloadVulns: async (ids: number[]) => {
    const res = await apiFetch('/api/vulns/download', {
      timeoutMs: IO_TIMEOUT_MS,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    })
    if (res.status === 401) setAccessToken('')
    if (!res.ok) throw errorFromResponse(res.status, await res.text(), res.statusText)
    return res.blob()
  },
  downloadVulnReport: async (id: number, kind?: 'report' | 'advisory' | 'cve') => {
    const qs = kind ? `?kind=${kind}` : ''
    const res = await apiFetch(`/api/vulns/${id}/download${qs}`, { timeoutMs: IO_TIMEOUT_MS })
    if (res.status === 401) setAccessToken('')
    if (!res.ok) throw errorFromResponse(res.status, await res.text(), res.statusText)
    const blob = await res.blob()
    const fallback =
      kind === 'advisory'
        ? `vuln-${id}-advisory.md`
        : kind === 'cve'
          ? `vuln-${id}-cve.json`
          : kind === 'report'
            ? `vuln-${id}.md`
            : `vuln-${id}.zip`
    const filename = filenameFromDisposition(res.headers.get('Content-Disposition'), fallback)
    return { blob, filename }
  },
  authStatus: () => request<{ ok: boolean; required: boolean }>('/api/auth/status', { timeoutMs: 15_000 }),
  health: () =>
    request<{
      ok: boolean
      service?: string
      runtime?: string
      docker_lab_build_enabled?: boolean
      manual_lab_allowed?: boolean
    }>('/api/health', { timeoutMs: 15_000 }),
  authLogin: (token: string) =>
    request<{ ok: boolean; required: boolean }>('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    }),
  getSettings: () => request<Settings>('/api/settings'),
  updateAccessToken: (current_token: string, new_token: string) =>
    request<Settings>('/api/settings/access-token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_token, new_token }),
    }),
  llmThreadUsage: () => request<LlmThreadUsage>('/api/settings/llm-threads'),
  putSettings: (body: Record<string, unknown>) =>
    request<Settings>('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  listLlmModels: (body: LlmProbeBody) =>
    request<LlmModelList>('/api/settings/llm/models', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  testLlm: (body: LlmProbeBody) =>
    request<LlmTest>('/api/settings/llm/test', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  testFofa: (body: FofaProbeBody) =>
    request<FofaTest>('/api/settings/fofa/test', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  testGithub: (body: GithubProbeBody) =>
    request<GithubTest>('/api/settings/github/test', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  testCodegraph: (body: CodegraphProbeBody) =>
    request<CodegraphTest>('/api/settings/codegraph/test', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  purgeLiveLogs: (olderThanDays: number) =>
    request<LiveLogPurge>('/api/settings/logs/purge', {
      method: 'POST',
      timeoutMs: IO_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ older_than_days: olderThanDays }),
    }),
  getAppUpdate: (refresh = false) =>
    request<AppUpdateStatus>(`/api/settings/app-update${refresh ? '?refresh=true' : ''}`),
  checkAppUpdate: () =>
    request<AppUpdateStatus>('/api/settings/app-update/check', {
      method: 'POST',
      timeoutMs: PROBE_TIMEOUT_MS,
    }),
    applyAppUpdate: (confirmationToken = '') =>
    request<AppUpdateApply>('/api/settings/app-update/apply', {
      method: 'POST',
      timeoutMs: 360_000,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmation_token: confirmationToken }),
    }),
  listContainers: (runningOnly = false) =>
    request<DockerContainer[]>(`/api/docker/containers${runningOnly ? '?running_only=true' : ''}`, {
      timeoutMs: DOCKER_TIMEOUT_MS,
    }),
  stopContainer: (containerId: string) =>
    request<DockerActionItem>(`/api/docker/containers/${encodeURIComponent(containerId)}/stop`, {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
    }),
  startContainer: (containerId: string) =>
    request<DockerActionItem>(`/api/docker/containers/${encodeURIComponent(containerId)}/start`, {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
    }),
  stopContainers: (ids: string[]) =>
    request<DockerActionBatch>('/api/docker/containers/stop', {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    }),
  startContainers: (ids: string[]) =>
    request<DockerActionBatch>('/api/docker/containers/start', {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    }),
  listDockerImages: () =>
    request<DockerImage[]>('/api/docker/images', { timeoutMs: DOCKER_TIMEOUT_MS }),
  getDockerImageUsage: () =>
    request<DockerImageUsage>('/api/docker/images/usage', { timeoutMs: DOCKER_TIMEOUT_MS }),
  removeDockerImages: (ids: string[]) =>
    request<DockerActionBatch>('/api/docker/images/remove', {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    }),
  pruneDockerImages: (removeStopped = false) =>
    request<DockerImagePruneResult>('/api/docker/images/prune', {
      method: 'POST',
      timeoutMs: DOCKER_TIMEOUT_MS,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ remove_stopped: removeStopped }),
    }),
  listAgents: () => request<CatalogAgent[]>('/api/agents'),
  getAgent: (key: string) => request<CatalogAgentDetail>(`/api/agents/${encodeURIComponent(key)}`),
  saveAgentPrompt: (key: string, text: string) =>
    request<CatalogAgentDetail>(`/api/agents/${encodeURIComponent(key)}/prompt`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    }),
  resetAgentPrompt: (key: string) =>
    request<CatalogAgentDetail>(`/api/agents/${encodeURIComponent(key)}/prompt/reset`, {
      method: 'POST',
    }),
  listTools: () => request<CatalogTool[]>('/api/tools'),
}
