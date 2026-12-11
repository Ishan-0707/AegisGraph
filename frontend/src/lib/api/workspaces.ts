import { apiRequest } from "./client";

export type WorkspaceRole = "owner" | "admin" | "analyst" | "viewer";

export interface Workspace {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  is_archived: boolean;
  archived_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  my_role: WorkspaceRole;
  is_default: boolean;
  member_count: number;
  asset_count: number;
}

export interface WorkspaceMember {
  id: string;
  workspace_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: WorkspaceRole;
  created_at: string;
  updated_at: string;
}

export async function fetchWorkspaces(includeArchived = false): Promise<Workspace[]> {
  const { data } = await apiRequest<Workspace[]>(
    `/api/v1/workspaces?include_archived=${includeArchived ? "true" : "false"}`,
  );
  return data;
}

export async function createWorkspace(payload: {
  name: string;
  description?: string;
  set_as_default?: boolean;
}): Promise<Workspace> {
  const { data } = await apiRequest<Workspace>("/api/v1/workspaces", {
    method: "POST",
    json: payload,
  });
  return data;
}

export async function updateWorkspace(
  workspaceId: string,
  payload: { name?: string; description?: string; is_archived?: boolean },
): Promise<Workspace> {
  const { data } = await apiRequest<Workspace>(`/api/v1/workspaces/${workspaceId}`, {
    method: "PATCH",
    json: payload,
  });
  return data;
}

export async function deleteOrArchiveWorkspace(
  workspaceId: string,
  permanent = false,
): Promise<void> {
  await apiRequest<null>(
    `/api/v1/workspaces/${workspaceId}?permanent=${permanent ? "true" : "false"}`,
    { method: "DELETE" },
  );
}

export async function fetchWorkspaceMembers(workspaceId: string): Promise<WorkspaceMember[]> {
  const { data } = await apiRequest<WorkspaceMember[]>(
    `/api/v1/workspaces/${workspaceId}/members`,
  );
  return data;
}

export async function addWorkspaceMember(
  workspaceId: string,
  payload: { email: string; role: WorkspaceRole },
): Promise<WorkspaceMember> {
  const { data } = await apiRequest<WorkspaceMember>(
    `/api/v1/workspaces/${workspaceId}/members`,
    { method: "POST", json: payload },
  );
  return data;
}

export async function updateWorkspaceMemberRole(
  workspaceId: string,
  memberId: string,
  role: WorkspaceRole,
): Promise<WorkspaceMember> {
  const { data } = await apiRequest<WorkspaceMember>(
    `/api/v1/workspaces/${workspaceId}/members/${memberId}`,
    { method: "PATCH", json: { role } },
  );
  return data;
}

export async function removeWorkspaceMember(
  workspaceId: string,
  memberId: string,
): Promise<void> {
  await apiRequest<null>(`/api/v1/workspaces/${workspaceId}/members/${memberId}`, {
    method: "DELETE",
  });
}
