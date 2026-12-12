import { apiRequest } from "./client";

export type SimulationScenarioType =
  | "remediate_vulnerabilities"
  | "isolate_asset"
  | "restrict_network_connection"
  | "remove_permission_edge"
  | "apply_security_control"
  | "reduce_asset_exposure"
  | "composite";

export interface SimulationRunItem {
  id: string;
  workspace_id: string;
  created_by: string | null;
  investigation_id: string | null;
  celery_task_id: string | null;
  name: string;
  description: string | null;
  scenario_type: SimulationScenarioType;
  proposed_changes_json: Record<string, unknown>;
  status: string;
  baseline_snapshot_json: {
    total_paths?: number;
    max_risk_score?: number;
    avg_risk_score?: number;
    cumulative_risk_index?: number;
    severity_distribution?: Record<string, number>;
    exposed_crown_jewels?: string[];
    chokepoints?: Array<Record<string, unknown>>;
    paths?: Array<Record<string, unknown>>;
  };
  simulated_result_json: {
    total_paths?: number;
    max_risk_score?: number;
    avg_risk_score?: number;
    cumulative_risk_index?: number;
    severity_distribution?: Record<string, number>;
    exposed_crown_jewels?: string[];
    chokepoints?: Array<Record<string, unknown>>;
    paths?: Array<Record<string, unknown>>;
  };
  delta_summary_json: {
    is_simulated?: boolean;
    disclaimer?: string;
    baseline_path_count?: number;
    simulated_path_count?: number;
    paths_eliminated_count?: number;
    paths_reduced_risk_count?: number;
    newly_exposed_paths_count?: number;
    residual_unchanged_count?: number;
    max_risk_before?: number;
    max_risk_after?: number;
    avg_risk_before?: number;
    avg_risk_after?: number;
    cumulative_risk_before?: number;
    cumulative_risk_after?: number;
    cumulative_risk_delta?: number;
    risk_reduction_pct?: number;
    paths_eliminated?: Array<{
      path_signature: string;
      title: string;
      risk_score_before: number;
      risk_level: string;
    }>;
    paths_reduced_risk?: Array<{
      path_signature: string;
      title: string;
      risk_score_before: number;
      risk_score_after: number;
      delta: number;
    }>;
    newly_exposed_paths?: Array<{
      path_signature: string;
      title: string;
      risk_score_after: number;
      risk_level: string;
    }>;
    chokepoints_resolved?: Array<{ display_name: string; paths_through_count: number }>;
    affected_entities?: string[];
  };
  assumptions_json: string[];
  limitations_json: string[];
  error_message: string | null;
  duration_ms: number | null;
  completed_at: string | null;
  created_at: string;
}

export interface SimulationOptionsResponse {
  assets: Array<{
    id: string;
    name: string;
    asset_type: string;
    criticality: string;
    environment: string;
  }>;
  vulnerabilities: Array<{
    id: string;
    title: string;
    primary_cve_id: string | null;
    priority_level: string;
    is_kev: boolean;
    priority_score: number;
  }>;
  restrictable_edges: Array<{
    id: string;
    relationship_type: string;
    source_name: string;
    target_name: string;
    classification: string;
  }>;
  permission_edges: Array<{
    id: string;
    relationship_type: string;
    source_name: string;
    target_name: string;
    classification: string;
  }>;
  entry_points: Array<{ id: string; display_name: string; exposure_type: string }>;
  crown_jewels: Array<{ id: string; display_name: string; sensitivity_tier: string }>;
}

export async function fetchSimulationOptions(
  workspaceId: string,
): Promise<SimulationOptionsResponse> {
  const res = await apiRequest<SimulationOptionsResponse>(
    `/api/v1/workspaces/${workspaceId}/simulations/options`,
  );
  return res.data;
}

export async function fetchSimulations(
  workspaceId: string,
  params?: { scenario_type?: string; limit?: number; offset?: number },
): Promise<{ items: SimulationRunItem[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.scenario_type) qs.set("scenario_type", params.scenario_type);
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.offset) qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await apiRequest<{ items: SimulationRunItem[]; total: number }>(
    `/api/v1/workspaces/${workspaceId}/simulations${suffix}`,
  );
  return res.data;
}

export async function createSimulation(
  workspaceId: string,
  payload: {
    name: string;
    description?: string;
    scenario_type: SimulationScenarioType;
    proposed_changes: Record<string, unknown>;
    investigation_id?: string;
    run_async?: boolean;
  },
): Promise<SimulationRunItem> {
  const res = await apiRequest<SimulationRunItem>(
    `/api/v1/workspaces/${workspaceId}/simulations`,
    { method: "POST", json: payload, timeoutMs: 25000 },
  );
  return res.data;
}

export async function rerunSimulation(
  workspaceId: string,
  simulationId: string,
): Promise<SimulationRunItem> {
  const res = await apiRequest<SimulationRunItem>(
    `/api/v1/workspaces/${workspaceId}/simulations/${simulationId}/rerun`,
    { method: "POST", timeoutMs: 25000 },
  );
  return res.data;
}
