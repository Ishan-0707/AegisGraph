import { apiRequest } from "./client";

export type ExposureType =
  | "internet_facing"
  | "exposed_service"
  | "vulnerable_app"
  | "kev_vulnerability"
  | "high_priority_vuln"
  | "network_edge"
  | "manual";

export type SensitivityTier = "tier_1" | "tier_2" | "tier_3";
export type PathRiskLevel = "critical" | "high" | "medium" | "low";
export type PathClassification =
  | "evidence_supported"
  | "inferred_assisted"
  | "incomplete_evidence";
export type RemediationCategory = "evidence_supported" | "best_practice";

export interface EntryPointItem {
  id: string;
  workspace_id: string;
  graph_node_id: string | null;
  asset_id: string | null;
  node_key: string;
  display_name: string;
  classification_source: string;
  is_entry_point: boolean;
  exposure_type: ExposureType | string;
  reason: string;
  evidence_json: Record<string, unknown>;
  confidence: number;
  classified_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface CrownJewelItem {
  id: string;
  workspace_id: string;
  graph_node_id: string | null;
  asset_id: string | null;
  node_key: string;
  display_name: string;
  designation_source: string;
  is_crown_jewel: boolean;
  sensitivity_tier: SensitivityTier | string;
  business_impact_note: string;
  evidence_json: Record<string, unknown>;
  designated_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface AttackPathAnalysisRun {
  id: string;
  workspace_id: string;
  triggered_by: string | null;
  celery_task_id: string | null;
  status: string;
  methodology_version: string;
  max_hops: number;
  max_paths_per_pair: number;
  include_inferred: boolean;
  entry_point_count: number;
  crown_jewel_count: number;
  candidate_path_count: number;
  critical_path_count: number;
  high_path_count: number;
  chokepoint_count: number;
  summary_json: Record<string, unknown>;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
}

export interface AttackPathStep {
  id: string;
  step_order: number;
  source_node_id: string;
  target_node_id: string;
  source_display_name: string;
  source_entity_type: string;
  target_display_name: string;
  target_entity_type: string;
  graph_edge_id: string | null;
  relationship_type: string;
  transition_type: string;
  observed_status: "observed" | "inferred" | string;
  confidence: number;
  step_weight: number;
  vulnerability_id: string | null;
  cve_id: string | null;
  mitre_technique_ids: string[];
  evidence_refs_json: Array<Record<string, unknown>>;
  preconditions_json: string[];
  limitations_json: string[];
  explanation: string;
}

export interface AttackPathSummary {
  id: string;
  workspace_id: string;
  analysis_run_id: string;
  path_signature: string;
  title: string;
  entry_node_id: string;
  target_node_id: string;
  entry_display_name: string;
  target_display_name: string;
  hop_count: number;
  overall_risk_score: number;
  risk_level: PathRiskLevel;
  confidence_score: number;
  evidence_coverage_pct: number;
  path_classification: PathClassification;
  contains_inferred_edges: boolean;
  has_missing_evidence: boolean;
  methodology_version: string;
  score_breakdown_json: Record<string, unknown>;
  created_at: string;
}

export interface AttackPathListResponse {
  analysis_run: AttackPathAnalysisRun | null;
  items: AttackPathSummary[];
  total: number;
  page: number;
  page_size: number;
}

export interface ChokepointItem {
  id: string;
  workspace_id: string;
  analysis_run_id: string;
  graph_node_id: string;
  node_display_name: string;
  entity_type: string;
  paths_through_count: number;
  critical_paths_count: number;
  high_risk_paths_count: number;
  total_path_share_pct: number;
  downstream_crown_jewels_count: number;
  associated_vuln_count: number;
  chokepoint_score: number;
  reason: string;
  remediation_impact_note: string;
  mitigated_path_ids_json: string[];
  created_at: string;
}

export interface RemediationItem {
  id: string;
  workspace_id: string;
  analysis_run_id: string;
  attack_path_id: string | null;
  chokepoint_id: string | null;
  recommendation_category: RemediationCategory | string;
  action_type: string;
  title: string;
  description: string;
  target_node_id: string | null;
  target_display_name: string | null;
  vulnerability_id: string | null;
  impacted_paths_count: number;
  priority_rank: number;
  evidence_refs_json: Array<Record<string, unknown>>;
  non_destructive_note: string;
  created_at: string;
}

export interface AttackPathDetail extends AttackPathSummary {
  explanation_json: Record<string, unknown>;
  missing_information_json: string[];
  evidence_summary_json: Array<Record<string, unknown>>;
  remediation_summary_json: Array<Record<string, unknown>>;
  steps: AttackPathStep[];
  chokepoints: ChokepointItem[];
  remediations: RemediationItem[];
}

export interface AttackPathDashboardResponse {
  latest_run: AttackPathAnalysisRun | null;
  candidate_paths_count: number;
  critical_paths_count: number;
  high_paths_count: number;
  medium_paths_count: number;
  low_paths_count: number;
  exposed_entry_points_count: number;
  crown_jewels_count: number;
  crown_jewels_at_risk_count: number;
  chokepoints_count: number;
  risk_distribution: Record<string, number>;
  classification_distribution: Record<string, number>;
  highest_risk_paths: AttackPathSummary[];
  top_chokepoints: ChokepointItem[];
  top_remediations: RemediationItem[];
  methodology_version: string;
  score_disclaimer: string;
}

export async function fetchAttackPathDashboard(
  workspaceId: string,
): Promise<AttackPathDashboardResponse> {
  const { data } = await apiRequest<AttackPathDashboardResponse>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/dashboard`,
  );
  return data;
}

export async function fetchEntryPoints(workspaceId: string): Promise<EntryPointItem[]> {
  const { data } = await apiRequest<EntryPointItem[]>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/entry-points`,
  );
  return data;
}

export async function detectEntryPoints(workspaceId: string): Promise<EntryPointItem[]> {
  const { data } = await apiRequest<EntryPointItem[]>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/entry-points/detect`,
    { method: "POST" },
  );
  return data;
}

export async function upsertEntryPoint(
  workspaceId: string,
  nodeKey: string,
  payload: {
    is_entry_point: boolean;
    exposure_type: ExposureType;
    reason: string;
    confidence?: number;
  },
): Promise<EntryPointItem> {
  const { data } = await apiRequest<EntryPointItem>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/entry-points/${encodeURIComponent(nodeKey)}`,
    { method: "PUT", json: payload },
  );
  return data;
}

export async function fetchCrownJewels(workspaceId: string): Promise<CrownJewelItem[]> {
  const { data } = await apiRequest<CrownJewelItem[]>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/crown-jewels`,
  );
  return data;
}

export async function upsertCrownJewel(
  workspaceId: string,
  nodeKey: string,
  payload: {
    is_crown_jewel: boolean;
    sensitivity_tier: SensitivityTier;
    business_impact_note: string;
  },
): Promise<CrownJewelItem> {
  const { data } = await apiRequest<CrownJewelItem>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/crown-jewels/${encodeURIComponent(nodeKey)}`,
    { method: "PUT", json: payload },
  );
  return data;
}

export async function analyzeAttackPaths(
  workspaceId: string,
  payload: {
    max_hops?: number;
    max_paths_per_pair?: number;
    include_inferred?: boolean;
    auto_detect_entry_points?: boolean;
    run_async?: boolean;
  } = {},
): Promise<AttackPathAnalysisRun> {
  const { data } = await apiRequest<AttackPathAnalysisRun>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/analyze`,
    { method: "POST", json: payload },
  );
  return data;
}

export async function fetchCandidatePaths(
  workspaceId: string,
  params: {
    risk_level?: PathRiskLevel | "";
    classification?: PathClassification | "";
    chokepoint_node_id?: string;
    search?: string;
    page?: number;
    page_size?: number;
  } = {},
): Promise<AttackPathListResponse> {
  const qs = new URLSearchParams();
  if (params.risk_level) qs.set("risk_level", params.risk_level);
  if (params.classification) qs.set("classification", params.classification);
  if (params.chokepoint_node_id) qs.set("chokepoint_node_id", params.chokepoint_node_id);
  if (params.search?.trim()) qs.set("search", params.search.trim());
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const { data } = await apiRequest<AttackPathListResponse>(
    `/api/v1/workspaces/${workspaceId}/attack-paths${suffix}`,
  );
  return data;
}

export async function fetchAttackPathDetail(
  workspaceId: string,
  pathId: string,
): Promise<AttackPathDetail> {
  const { data } = await apiRequest<AttackPathDetail>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/${pathId}`,
  );
  return data;
}

export async function fetchChokepoints(workspaceId: string): Promise<ChokepointItem[]> {
  const { data } = await apiRequest<ChokepointItem[]>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/chokepoints`,
  );
  return data;
}

export async function fetchRemediations(
  workspaceId: string,
  category?: RemediationCategory,
): Promise<RemediationItem[]> {
  const suffix = category ? `?category=${category}` : "";
  const { data } = await apiRequest<RemediationItem[]>(
    `/api/v1/workspaces/${workspaceId}/attack-paths/remediations${suffix}`,
  );
  return data;
}
