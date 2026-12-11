import { apiRequest } from "./client";

export type GraphNodeType =
  | "workspace"
  | "asset"
  | "user"
  | "identity"
  | "network_address"
  | "software_package"
  | "vulnerability"
  | "detection"
  | "finding"
  | "repository"
  | "sensitive_resource";

export type GraphEdgeType =
  | "HAS_ASSET"
  | "RUNS_PACKAGE"
  | "HAS_VULNERABILITY"
  | "AFFECTED_BY"
  | "CONNECTS_TO"
  | "ASSOCIATED_WITH"
  | "AUTHENTICATES_TO"
  | "HAS_PERMISSION"
  | "ACCESSES"
  | "TRIGGERED"
  | "OBSERVED_ON"
  | "CONTAINS"
  | "DEPENDS_ON";

export type EdgeClassification = "observed" | "inferred";

export interface GraphNode {
  id: string;
  workspace_id: string;
  node_key: string;
  entity_type: GraphNodeType;
  display_name: string;
  source_table: string;
  source_id: string;
  attributes_json: Record<string, unknown>;
  provenance_json: Record<string, unknown>;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface GraphEdge {
  id: string;
  workspace_id: string;
  source_node_id: string;
  target_node_id: string;
  relationship_type: GraphEdgeType;
  classification: EdgeClassification;
  confidence: number | null;
  provenance_source: string;
  evidence_ref: string;
  metadata_json: Record<string, unknown>;
  is_active: boolean;
  first_observed_at: string;
  last_observed_at: string;
  created_at: string;
  updated_at: string;
}

export interface GraphSyncRun {
  id: string;
  workspace_id: string;
  triggered_by: string | null;
  status: string;
  nodes_upserted: number;
  edges_upserted: number;
  nodes_deactivated: number;
  edges_deactivated: number;
  duration_ms: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface GraphOverview {
  total_nodes: number;
  total_edges: number;
  by_entity_type: Record<string, number>;
  by_relationship_type: Record<string, number>;
  by_classification: { observed?: number; inferred?: number };
  connected_components: number;
  isolated_nodes: number;
  density: number;
  asset_relationship_count: number;
  vulnerability_exposure_edges: number;
  methodology_notes: string[];
  latest_sync_run: GraphSyncRun | null;
}

export interface GraphVisualizationData {
  total_matching_nodes: number;
  truncated: boolean;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface GraphEdgeWithPeers {
  edge: GraphEdge;
  source_node: GraphNode;
  target_node: GraphNode;
}

export interface GraphNodeDetail {
  node: GraphNode;
  in_degree: number;
  out_degree: number;
  total_degree: number;
  outgoing_edges: GraphEdgeWithPeers[];
  incoming_edges: GraphEdgeWithPeers[];
  associated_assets: GraphNode[];
  related_vulnerabilities: GraphNode[];
}

export interface GraphNeighborhoodResponse {
  root_node: GraphNode;
  depth: number;
  truncated: boolean;
  nodes: { node: GraphNode; hop_distance: number }[];
  edges: GraphEdge[];
}

export interface CentralityNodeItem {
  node_id: string;
  display_name: string;
  entity_type: string;
  source_table: string;
  source_id: string;
  in_degree: number;
  out_degree: number;
  total_degree: number;
  degree_centrality: number;
  betweenness_centrality: number;
}

export interface CentralityAnalyticsResponse {
  total_nodes_evaluated: number;
  sampled_betweenness_k: number | null;
  items: CentralityNodeItem[];
  methodology_notes: string[];
}

export interface ConnectedComponentItem {
  component_index: number;
  node_count: number;
  edge_count: number;
  density: number;
  by_entity_type: Record<string, number>;
  sample_nodes: { id: string; display_name: string; entity_type: string }[];
}

export interface ConnectedComponentsResponse {
  total_components: number;
  items: ConnectedComponentItem[];
}

export interface BlastRadiusResponse {
  root_node_id: string;
  root_display_name: string;
  root_entity_type: string;
  max_hops: number;
  in_degree: number;
  out_degree: number;
  direct_neighbors_count: number;
  multi_hop_reachable_count: number;
  total_reachable_nodes: number;
  reachable_by_entity_type: Record<string, number>;
  sample_reachable_nodes: {
    id: string;
    display_name: string;
    entity_type: string;
    hop_distance: number;
  }[];
  limitation_notice: string;
}

export async function fetchGraphOverview(workspaceId: string): Promise<GraphOverview> {
  const { data } = await apiRequest<GraphOverview>(
    `/api/v1/workspaces/${workspaceId}/graph/overview`,
  );
  return data;
}

export async function fetchGraphVisualization(
  workspaceId: string,
  params: {
    entity_types?: GraphNodeType[];
    relationship_types?: GraphEdgeType[];
    classification?: EdgeClassification;
    search?: string;
    limit?: number;
  } = {},
): Promise<GraphVisualizationData> {
  const qs = new URLSearchParams();
  for (const et of params.entity_types ?? []) qs.append("entity_types", et);
  for (const rt of params.relationship_types ?? []) qs.append("relationship_types", rt);
  if (params.classification) qs.set("classification", params.classification);
  if (params.search) qs.set("search", params.search);
  if (params.limit) qs.set("limit", String(params.limit));
  const query = qs.toString() ? `?${qs.toString()}` : "";
  const { data } = await apiRequest<GraphVisualizationData>(
    `/api/v1/workspaces/${workspaceId}/graph/visualization${query}`,
  );
  return data;
}

export async function fetchGraphNodeDetail(
  workspaceId: string,
  nodeId: string,
): Promise<GraphNodeDetail> {
  const { data } = await apiRequest<GraphNodeDetail>(
    `/api/v1/workspaces/${workspaceId}/graph/nodes/${nodeId}`,
  );
  return data;
}

export async function fetchGraphEdgeDetail(
  workspaceId: string,
  edgeId: string,
): Promise<GraphEdgeWithPeers> {
  const { data } = await apiRequest<GraphEdgeWithPeers>(
    `/api/v1/workspaces/${workspaceId}/graph/edges/${edgeId}`,
  );
  return data;
}

export async function fetchNodeNeighborhood(
  workspaceId: string,
  nodeId: string,
  depth = 1,
  limit = 150,
): Promise<GraphNeighborhoodResponse> {
  const { data } = await apiRequest<GraphNeighborhoodResponse>(
    `/api/v1/workspaces/${workspaceId}/graph/nodes/${nodeId}/neighborhood?depth=${depth}&limit=${limit}`,
  );
  return data;
}

export async function fetchNodeBlastRadius(
  workspaceId: string,
  nodeId: string,
  maxHops = 3,
): Promise<BlastRadiusResponse> {
  const { data } = await apiRequest<BlastRadiusResponse>(
    `/api/v1/workspaces/${workspaceId}/graph/nodes/${nodeId}/blast-radius?max_hops=${maxHops}`,
  );
  return data;
}

export async function fetchCentralityAnalytics(
  workspaceId: string,
  topK = 25,
): Promise<CentralityAnalyticsResponse> {
  const { data } = await apiRequest<CentralityAnalyticsResponse>(
    `/api/v1/workspaces/${workspaceId}/graph/analytics/centrality?top_k=${topK}`,
  );
  return data;
}

export async function fetchConnectedComponents(
  workspaceId: string,
): Promise<ConnectedComponentsResponse> {
  const { data } = await apiRequest<ConnectedComponentsResponse>(
    `/api/v1/workspaces/${workspaceId}/graph/analytics/components`,
  );
  return data;
}

export async function triggerGraphSync(
  workspaceId: string,
  executeAsync = false,
): Promise<GraphSyncRun> {
  const { data } = await apiRequest<GraphSyncRun>(
    `/api/v1/workspaces/${workspaceId}/graph/sync`,
    { method: "POST", json: { execute_async: executeAsync } },
  );
  return data;
}
