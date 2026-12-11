import { apiRequest } from "./client";

export interface AuditLog {
  id: string;
  workspace_id: string | null;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  metadata_json: Record<string, unknown>;
  request_id: string | null;
  ip_address: string | null;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLog[];
  total: number;
  page: number;
  page_size: number;
}

export async function fetchAuditLogs(
  workspaceId: string,
  params: {
    action?: string;
    resource_type?: string;
    outcome?: string;
    actor_email?: string;
    page?: number;
    page_size?: number;
  } = {},
): Promise<AuditLogListResponse> {
  const qs = new URLSearchParams();
  if (params.action) qs.set("action", params.action);
  if (params.resource_type) qs.set("resource_type", params.resource_type);
  if (params.outcome) qs.set("outcome", params.outcome);
  if (params.actor_email) qs.set("actor_email", params.actor_email);
  qs.set("page", String(params.page ?? 1));
  qs.set("page_size", String(params.page_size ?? 25));

  const { data } = await apiRequest<AuditLogListResponse>(
    `/api/v1/workspaces/${workspaceId}/audit-logs?${qs.toString()}`,
  );
  return data;
}
