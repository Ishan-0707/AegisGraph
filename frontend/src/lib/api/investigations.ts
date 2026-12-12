import { apiRequest } from "./client";

export type InvestigationStatus = "open" | "in_progress" | "contained" | "resolved" | "closed";
export type InvestigationSeverity = "critical" | "high" | "medium" | "low" | "info";
export type InvestigationPriority = "p1" | "p2" | "p3" | "p4";
export type LinkEntityType =
  | "asset"
  | "detection"
  | "vulnerability"
  | "attack_path"
  | "correlation"
  | "analyst_session"
  | "simulation"
  | "evidence";

export interface InvestigationLinkItem {
  id: string;
  investigation_id: string;
  entity_type: LinkEntityType;
  entity_id: string;
  display_label: string;
  provenance_summary: string;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface InvestigationActivityItem {
  id: string;
  investigation_id: string;
  actor_email: string | null;
  activity_type: string;
  summary: string;
  details_json: Record<string, unknown>;
  created_at: string;
}

export interface InvestigationItem {
  id: string;
  workspace_id: string;
  owner_user_id: string | null;
  assigned_to_user_id: string | null;
  analyst_session_id: string | null;
  title: string;
  description: string;
  severity: InvestigationSeverity;
  priority: InvestigationPriority;
  status: InvestigationStatus;
  conclusion: string | null;
  remediation_decision: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface InvestigationDetailItem extends InvestigationItem {
  links: InvestigationLinkItem[];
  activities: InvestigationActivityItem[];
  evidence_count: number;
}

export interface InvestigationOverviewResponse {
  total: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  linkable_entities: Record<string, Array<{ id: string; label: string }>>;
}

export async function fetchInvestigationOverview(
  workspaceId: string,
): Promise<InvestigationOverviewResponse> {
  const res = await apiRequest<InvestigationOverviewResponse>(
    `/api/v1/workspaces/${workspaceId}/investigations/overview`,
  );
  return res.data;
}

export async function fetchInvestigations(
  workspaceId: string,
  params?: { status?: string; severity?: string; search?: string; limit?: number },
): Promise<{ items: InvestigationItem[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set("status", params.status);
  if (params?.severity) qs.set("severity", params.severity);
  if (params?.search) qs.set("search", params.search);
  if (params?.limit) qs.set("limit", String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await apiRequest<{ items: InvestigationItem[]; total: number }>(
    `/api/v1/workspaces/${workspaceId}/investigations${suffix}`,
  );
  return res.data;
}

export async function createInvestigation(
  workspaceId: string,
  payload: {
    title: string;
    description: string;
    severity: InvestigationSeverity;
    priority: InvestigationPriority;
  },
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations`,
    { method: "POST", json: payload },
  );
  return res.data;
}

export async function fetchInvestigationDetail(
  workspaceId: string,
  investigationId: string,
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations/${investigationId}`,
  );
  return res.data;
}

export async function updateInvestigation(
  workspaceId: string,
  investigationId: string,
  payload: Partial<{
    title: string;
    description: string;
    severity: InvestigationSeverity;
    priority: InvestigationPriority;
    status: InvestigationStatus;
    conclusion: string;
    remediation_decision: string;
  }>,
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations/${investigationId}`,
    { method: "PATCH", json: payload },
  );
  return res.data;
}

export async function linkInvestigationEntity(
  workspaceId: string,
  investigationId: string,
  entity_type: LinkEntityType,
  entity_id: string,
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations/${investigationId}/links`,
    { method: "POST", json: { entity_type, entity_id } },
  );
  return res.data;
}

export async function unlinkInvestigationEntity(
  workspaceId: string,
  investigationId: string,
  linkId: string,
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations/${investigationId}/links/${linkId}`,
    { method: "DELETE" },
  );
  return res.data;
}

export async function addInvestigationNote(
  workspaceId: string,
  investigationId: string,
  note: string,
): Promise<InvestigationDetailItem> {
  const res = await apiRequest<InvestigationDetailItem>(
    `/api/v1/workspaces/${workspaceId}/investigations/${investigationId}/notes`,
    { method: "POST", json: { note } },
  );
  return res.data;
}

export async function generateInvestigationAiSummary(
  workspaceId: string,
  investigationId: string,
): Promise<{
  investigation_id: string;
  response_mode: string;
  provider: string;
  summary: string;
  generated_at: string;
}> {
  const res = await apiRequest<{
    investigation_id: string;
    response_mode: string;
    provider: string;
    summary: string;
    generated_at: string;
  }>(`/api/v1/workspaces/${workspaceId}/investigations/${investigationId}/ai-summary`, {
    method: "POST",
    timeoutMs: 30000,
  });
  return res.data;
}
