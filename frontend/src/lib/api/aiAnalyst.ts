import { apiRequest, getApiBaseUrl, streamApiRequest } from "./client";

export type CorrelationStatus = "active" | "acknowledged" | "mitigated" | "dismissed";
export type EvidenceClassification =
  | "verified_intelligence"
  | "inferred_association"
  | "contextual_intelligence";

export interface CorrelationSyncRunItem {
  id: string;
  workspace_id: string;
  triggered_by: string | null;
  celery_task_id: string | null;
  status: string;
  include_external_refresh: boolean;
  correlations_created: number;
  correlations_updated: number;
  provider_statuses: Record<string, unknown>;
  stale_warnings: string[];
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
}

export interface ThreatCorrelationItem {
  id: string;
  workspace_id: string;
  correlation_fingerprint: string;
  correlation_type: string;
  title: string;
  summary: string;
  severity: string;
  confidence: number;
  evidence_classification: EvidenceClassification | string;
  status: CorrelationStatus | string;
  asset_id: string | null;
  vulnerability_id: string | null;
  detection_id: string | null;
  attack_path_id: string | null;
  cve_ids_json: string[];
  mitre_technique_ids_json: string[];
  threat_actors_json: Array<Record<string, unknown>>;
  evidence_refs_json: Array<Record<string, unknown>>;
  provenance_json: Record<string, unknown>;
  analyst_notes: string | null;
  first_seen_at: string;
  last_seen_at: string;
  source_freshness_at: string;
  created_at: string;
  updated_at: string;
}

export interface ThreatIntelOverviewResponse {
  workspace_id: string;
  total_correlations: number;
  active_correlations: number;
  verified_count: number;
  inferred_count: number;
  contextual_count: number;
  critical_or_high_count: number;
  kev_correlated_count: number;
  unique_cves_count: number;
  unique_mitre_techniques_count: number;
  threat_context_catalog_count: number;
  latest_sync_run: CorrelationSyncRunItem | null;
  provider_freshness: Record<string, { status: string; records: number; fetched_at: string | null }>;
  top_correlations: ThreatCorrelationItem[];
}

export interface ThreatCorrelationListResponse {
  items: ThreatCorrelationItem[];
  total: number;
  page: number;
  page_size: number;
}

export interface KnowledgeStatusResponse {
  workspace_id: string;
  embedding_model: string;
  total_indexed_chunks: number;
  counts_by_type: Record<string, number>;
  last_indexed_at: string | null;
  llm_provider: string;
  llm_model: string;
  llm_configured: boolean;
}

export interface ReindexKnowledgeResponse {
  workspace_id: string;
  embedding_model: string;
  documents_indexed: number;
  chunks_removed: number;
  sanitized_injection_count: number;
  indexed_by_type: Record<string, number>;
  status: string;
  celery_task_id: string | null;
}

export interface AnalystCitation {
  citation_id: string;
  source_type: string;
  source_id: string;
  title: string;
  relevance_score: number;
  is_verified_fact: boolean;
  snippet: string;
  route_path: string | null;
  injection_sanitized: boolean;
}

export interface AnalystSessionItem {
  id: string;
  workspace_id: string;
  created_by: string | null;
  title: string;
  focus_entity_type: string | null;
  focus_entity_id: string | null;
  summary_text: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface AnalystMessageItem {
  id: string;
  workspace_id: string;
  session_id: string;
  role: "user" | "assistant" | string;
  content: string;
  response_mode: string;
  provider_name: string | null;
  model_name: string | null;
  citations_json: AnalystCitation[];
  grounding_summary_json: Record<string, unknown>;
  recommendations_json: Array<Record<string, unknown>>;
  confidence: number | null;
  latency_ms: number | null;
  token_usage_json: Record<string, unknown>;
  created_at: string;
}

export interface AnalystSessionDetail extends AnalystSessionItem {
  messages: AnalystMessageItem[];
}

export interface AnalystAskResponse {
  session: AnalystSessionItem;
  user_message: AnalystMessageItem;
  assistant_message: AnalystMessageItem;
  retrieved_citations: AnalystCitation[];
}

export async function fetchIntelOverview(
  workspaceId: string,
): Promise<ThreatIntelOverviewResponse> {
  const { data } = await apiRequest<ThreatIntelOverviewResponse>(
    `/api/v1/workspaces/${workspaceId}/intel/overview`,
  );
  return data;
}

export async function runIntelCorrelation(
  workspaceId: string,
  payload: { include_external_refresh?: boolean; run_async?: boolean } = {},
): Promise<CorrelationSyncRunItem> {
  const { data } = await apiRequest<CorrelationSyncRunItem>(
    `/api/v1/workspaces/${workspaceId}/intel/correlate`,
    { method: "POST", json: payload, timeoutMs: 30000 },
  );
  return data;
}

export async function fetchCorrelations(
  workspaceId: string,
  params: {
    severity?: string;
    status?: string;
    classification?: string;
    correlation_type?: string;
    search?: string;
    page?: number;
    page_size?: number;
  } = {},
): Promise<ThreatCorrelationListResponse> {
  const qs = new URLSearchParams();
  if (params.severity) qs.set("severity", params.severity);
  if (params.status) qs.set("status", params.status);
  if (params.classification) qs.set("classification", params.classification);
  if (params.correlation_type) qs.set("correlation_type", params.correlation_type);
  if (params.search) qs.set("search", params.search);
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  const query = qs.toString();
  const { data } = await apiRequest<ThreatCorrelationListResponse>(
    `/api/v1/workspaces/${workspaceId}/intel/correlations${query ? `?${query}` : ""}`,
  );
  return data;
}

export async function updateCorrelationStatus(
  workspaceId: string,
  correlationId: string,
  payload: { status: CorrelationStatus; analyst_notes?: string | null },
): Promise<ThreatCorrelationItem> {
  const { data } = await apiRequest<ThreatCorrelationItem>(
    `/api/v1/workspaces/${workspaceId}/intel/correlations/${correlationId}`,
    { method: "PATCH", json: payload },
  );
  return data;
}

export async function fetchKnowledgeStatus(
  workspaceId: string,
): Promise<KnowledgeStatusResponse> {
  const { data } = await apiRequest<KnowledgeStatusResponse>(
    `/api/v1/workspaces/${workspaceId}/analyst/status`,
  );
  return data;
}

export async function reindexKnowledgeBase(
  workspaceId: string,
): Promise<ReindexKnowledgeResponse> {
  const { data } = await apiRequest<ReindexKnowledgeResponse>(
    `/api/v1/workspaces/${workspaceId}/analyst/reindex`,
    { method: "POST", json: { run_async: false }, timeoutMs: 45000 },
  );
  return data;
}

export async function fetchAnalystSessions(
  workspaceId: string,
): Promise<AnalystSessionItem[]> {
  const { data } = await apiRequest<AnalystSessionItem[]>(
    `/api/v1/workspaces/${workspaceId}/analyst/sessions`,
  );
  return data;
}

export async function createAnalystSession(
  workspaceId: string,
  payload: { title: string; focus_entity_type?: string | null; focus_entity_id?: string | null },
): Promise<AnalystSessionItem> {
  const { data } = await apiRequest<AnalystSessionItem>(
    `/api/v1/workspaces/${workspaceId}/analyst/sessions`,
    { method: "POST", json: payload },
  );
  return data;
}

export async function fetchAnalystSessionDetail(
  workspaceId: string,
  sessionId: string,
): Promise<AnalystSessionDetail> {
  const { data } = await apiRequest<AnalystSessionDetail>(
    `/api/v1/workspaces/${workspaceId}/analyst/sessions/${sessionId}`,
  );
  return data;
}

export async function askAnalystQuestionApi(
  workspaceId: string,
  sessionId: string,
  payload: { question: string; top_k?: number; min_relevance?: number },
): Promise<AnalystAskResponse> {
  const { data } = await apiRequest<AnalystAskResponse>(
    `/api/v1/workspaces/${workspaceId}/analyst/sessions/${sessionId}/ask`,
    { method: "POST", json: payload, timeoutMs: 45000 },
  );
  return data;
}

export function getExportSessionUrl(workspaceId: string, sessionId: string): string {
  return `${getApiBaseUrl()}/api/v1/workspaces/${workspaceId}/analyst/sessions/${sessionId}/export`;
}

export async function streamAnalystQuestionApi(
  workspaceId: string,
  sessionId: string,
  payload: { question: string; top_k?: number; min_relevance?: number },
  handlers: {
    signal?: AbortSignal;
    onEvent: (event: string, data: unknown) => void;
  },
): Promise<void> {
  await streamApiRequest(
    `/api/v1/workspaces/${workspaceId}/analyst/sessions/${sessionId}/ask/stream`,
    {
      json: payload,
      signal: handlers.signal,
      onEvent: handlers.onEvent,
      timeoutMs: 45000,
    },
  );
}
