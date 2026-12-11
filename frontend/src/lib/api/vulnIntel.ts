import { apiRequest } from "./client";

export type PriorityLevel = "critical" | "high" | "medium" | "low" | "unrated";
export type TriageStatus =
  | "new"
  | "acknowledged"
  | "in_progress"
  | "resolved"
  | "accepted_risk"
  | "false_positive";
export type EnrichmentStatus =
  | "pending"
  | "enriched"
  | "partial"
  | "not_applicable"
  | "unavailable";
export type IntelProvider = "all" | "nvd" | "kev" | "epss" | "attack";
export type VulnSortField =
  | "priority_score"
  | "cvss_score"
  | "epss_probability"
  | "last_seen_at"
  | "created_at";

export interface PriorityFactor {
  signal: string;
  weight_max: number;
  points: number;
  raw_value: unknown;
  percentile?: number | null;
  reason: string;
}

export interface PriorityExplanation {
  formula_version?: string;
  notice?: string;
  thresholds?: Record<string, number>;
  total_score?: number;
  priority_level?: string;
  raw_scores?: {
    cvss_score: number | null;
    epss_probability: number | null;
    epss_percentile: number | null;
    is_kev: boolean;
    scanner_severity: string;
  };
  missing_signals?: string[];
  factors?: PriorityFactor[];
}

export interface VulnerabilityFinding {
  id: string;
  workspace_id: string;
  asset_id: string | null;
  asset_name: string | null;
  asset_criticality: string | null;
  fingerprint: string;
  title: string;
  description: string | null;
  primary_scanner: string;
  rule_id: string | null;
  scanner_severity: string;
  file_path: string | null;
  line_start: number | null;
  package_name: string | null;
  package_version: string | null;
  fixed_version: string | null;
  cve_ids: string[];
  primary_cve_id: string | null;
  cwe_ids: string[];
  remediation: string | null;
  enrichment_status: EnrichmentStatus;
  cvss_score: number | null;
  cvss_severity: string | null;
  cvss_vector: string | null;
  epss_probability: number | null;
  epss_percentile: number | null;
  epss_score_date: string | null;
  is_kev: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  mitre_technique_ids: string[];
  enrichment_sources: Record<string, { status?: string; error?: string; fetched_at?: string; checked_at?: string; score_date?: string | null }>;
  last_enriched_at: string | null;
  priority_score: number;
  priority_level: PriorityLevel;
  priority_explanation: PriorityExplanation;
  triage_status: TriageStatus;
  assigned_to_user_id: string | null;
  assigned_to_email: string | null;
  remediation_notes: string | null;
  accepted_risk_justification: string | null;
  accepted_risk_expires_at: string | null;
  triaged_at: string | null;
  observation_count: number;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface IntelSyncRun {
  id: string;
  workspace_id: string | null;
  triggered_by: string | null;
  provider: string;
  status: string;
  requested_cve_ids: string[];
  records_updated: number;
  provider_statuses: Record<string, { status?: string; error?: string; fetched?: number; cached?: boolean | number; entries?: number; checked_at?: string }>;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface VulnerabilitySummary {
  total_vulnerabilities: number;
  kev_count: number;
  outstanding_triage_count: number;
  by_priority: Record<string, number>;
  by_severity: Record<string, number>;
  by_triage_status: Record<string, number>;
  by_enrichment_status: Record<string, number>;
  epss_distribution: Record<string, number>;
  latest_sync_run: IntelSyncRun | null;
}

export interface VulnerabilityListResponse {
  items: VulnerabilityFinding[];
  total: number;
  page: number;
  page_size: number;
}

export interface CveCatalogEntry {
  cve_id: string;
  description: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  cvss_v3_score: number | null;
  cvss_v3_severity: string | null;
  cvss_v3_vector: string | null;
  cvss_source: string | null;
  weakness_cwe_ids: string[];
  affected_cpes: string[];
  reference_urls: string[];
  source_status: string;
  fetched_at: string;
}

export interface KevEntry {
  cve_id: string;
  vendor_project: string | null;
  product: string | null;
  vulnerability_name: string;
  date_added: string | null;
  short_description: string | null;
  required_action: string | null;
  due_date: string | null;
  known_ransomware_campaign_use: string | null;
  reference_urls: string[];
  catalog_version: string | null;
  fetched_at: string;
}

export interface EpssScoreEntry {
  cve_id: string;
  epss_probability: number;
  epss_percentile: number;
  score_date: string | null;
  model_version: string | null;
  fetched_at: string;
}

export interface EpssObservation {
  id: string;
  cve_id: string;
  epss_probability: number;
  epss_percentile: number;
  score_date: string | null;
  recorded_at: string;
}

export interface LinkedAttackTechnique {
  technique_id: string;
  name: string;
  tactic_names: string[];
  description: string | null;
  reference_urls: string[];
  mapping_source: string;
  confidence_basis: string;
  rationale: string;
}

export interface VulnerabilityObservation {
  id: string;
  security_finding_id: string;
  scan_job_id: string;
  scanner_execution_id: string;
  source_scanner: string;
  rule_id: string | null;
  raw_severity: string;
  evidence_json: Record<string, unknown>;
  raw_source_ref: Record<string, unknown>;
  observed_at: string;
}

export interface VulnerabilityTriageEvent {
  id: string;
  vulnerability_id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  event_type: string;
  from_status: string | null;
  to_status: string | null;
  assigned_to_user_id: string | null;
  assigned_to_email: string | null;
  comment: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface VulnerabilityDetailResponse {
  vulnerability: VulnerabilityFinding;
  asset: {
    id: string;
    name: string;
    asset_type: string;
    environment: string;
    criticality: string;
  } | null;
  cve_catalog: CveCatalogEntry | null;
  kev_entry: KevEntry | null;
  epss_score: EpssScoreEntry | null;
  epss_history: EpssObservation[];
  attack_techniques: LinkedAttackTechnique[];
  observations: VulnerabilityObservation[];
  triage_history: VulnerabilityTriageEvent[];
}

export async function fetchVulnerabilitySummary(workspaceId: string): Promise<VulnerabilitySummary> {
  const { data } = await apiRequest<VulnerabilitySummary>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/summary`,
  );
  return data;
}

export async function fetchVulnerabilities(
  workspaceId: string,
  params: {
    search?: string;
    severity?: string;
    priority_level?: PriorityLevel;
    triage_status?: TriageStatus;
    enrichment_status?: EnrichmentStatus;
    source_scanner?: string;
    asset_id?: string;
    is_kev?: boolean;
    min_epss?: number;
    min_cvss?: number;
    sort_by?: VulnSortField;
    sort_dir?: "asc" | "desc";
    page?: number;
    page_size?: number;
  } = {},
): Promise<VulnerabilityListResponse> {
  const qs = new URLSearchParams();
  if (params.search) qs.set("search", params.search);
  if (params.severity) qs.set("severity", params.severity);
  if (params.priority_level) qs.set("priority_level", params.priority_level);
  if (params.triage_status) qs.set("triage_status", params.triage_status);
  if (params.enrichment_status) qs.set("enrichment_status", params.enrichment_status);
  if (params.source_scanner) qs.set("source_scanner", params.source_scanner);
  if (params.asset_id) qs.set("asset_id", params.asset_id);
  if (params.is_kev !== undefined) qs.set("is_kev", String(params.is_kev));
  if (params.min_epss !== undefined) qs.set("min_epss", String(params.min_epss));
  if (params.min_cvss !== undefined) qs.set("min_cvss", String(params.min_cvss));
  if (params.sort_by) qs.set("sort_by", params.sort_by);
  if (params.sort_dir) qs.set("sort_dir", params.sort_dir);
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  const query = qs.toString() ? `?${qs.toString()}` : "";
  const { data } = await apiRequest<VulnerabilityListResponse>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities${query}`,
  );
  return data;
}

export async function syncDedupFindings(
  workspaceId: string,
): Promise<{ canonical_total: number; newly_created: number; recalculated: number }> {
  const { data } = await apiRequest<{
    canonical_total: number;
    newly_created: number;
    recalculated: number;
  }>(`/api/v1/workspaces/${workspaceId}/vulnerabilities/sync`, { method: "POST" });
  return data;
}

export async function fetchVulnerabilityDetail(
  workspaceId: string,
  vulnId: string,
): Promise<VulnerabilityDetailResponse> {
  const { data } = await apiRequest<VulnerabilityDetailResponse>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/${vulnId}`,
  );
  return data;
}

export async function updateVulnerabilityTriage(
  workspaceId: string,
  vulnId: string,
  payload: {
    triage_status: TriageStatus;
    comment?: string;
    remediation_notes?: string;
    accepted_risk_justification?: string;
    accepted_risk_expires_at?: string | null;
  },
): Promise<VulnerabilityFinding> {
  const { data } = await apiRequest<VulnerabilityFinding>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/${vulnId}/triage`,
    { method: "PATCH", json: payload },
  );
  return data;
}

export async function assignVulnerability(
  workspaceId: string,
  vulnId: string,
  payload: { assigned_to_user_id: string | null; comment?: string },
): Promise<VulnerabilityFinding> {
  const { data } = await apiRequest<VulnerabilityFinding>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/${vulnId}/assign`,
    { method: "PATCH", json: payload },
  );
  return data;
}

export async function addVulnerabilityNote(
  workspaceId: string,
  vulnId: string,
  payload: { comment: string; remediation_notes?: string },
): Promise<VulnerabilityTriageEvent> {
  const { data } = await apiRequest<VulnerabilityTriageEvent>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/${vulnId}/notes`,
    { method: "POST", json: payload },
  );
  return data;
}

export async function enrichSingleVulnerability(
  workspaceId: string,
  vulnId: string,
  forceRefresh = true,
): Promise<VulnerabilityDetailResponse> {
  const { data } = await apiRequest<VulnerabilityDetailResponse>(
    `/api/v1/workspaces/${workspaceId}/vulnerabilities/${vulnId}/enrich?force_refresh=${forceRefresh}`,
    { method: "POST" },
  );
  return data;
}

export async function triggerIntelSync(
  workspaceId: string,
  payload: {
    provider?: IntelProvider;
    cve_ids?: string[];
    force_refresh?: boolean;
    execute_async?: boolean;
  } = {},
): Promise<IntelSyncRun> {
  const { data } = await apiRequest<IntelSyncRun>(
    `/api/v1/workspaces/${workspaceId}/intel/sync`,
    { method: "POST", json: payload },
  );
  return data;
}

export async function fetchIntelSyncRuns(workspaceId: string): Promise<IntelSyncRun[]> {
  const { data } = await apiRequest<IntelSyncRun[]>(
    `/api/v1/workspaces/${workspaceId}/intel/sync-runs`,
  );
  return data;
}
