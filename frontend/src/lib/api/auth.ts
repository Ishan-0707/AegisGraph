import { apiRequest } from "./client";

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  default_workspace_id: string | null;
  created_at: string;
}

export interface AuthSessionResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserProfile;
}

export async function registerAccount(payload: {
  email: string;
  full_name: string;
  password: string;
  workspace_name?: string;
}): Promise<AuthSessionResponse> {
  const { data } = await apiRequest<AuthSessionResponse>("/api/v1/auth/register", {
    method: "POST",
    json: payload,
    skipAuth: true,
  });
  return data;
}

export async function loginAccount(payload: {
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  const { data } = await apiRequest<AuthSessionResponse>("/api/v1/auth/login", {
    method: "POST",
    json: payload,
    skipAuth: true,
  });
  return data;
}

export async function refreshAuthSession(): Promise<AuthSessionResponse> {
  const { data } = await apiRequest<AuthSessionResponse>("/api/v1/auth/refresh", {
    method: "POST",
    skipAuth: true,
    skipRefreshRetry: true,
  });
  return data;
}

export async function devAutoLogin(): Promise<AuthSessionResponse> {
  const { data } = await apiRequest<AuthSessionResponse>("/api/v1/auth/dev-auto-login", {
    method: "POST",
    skipAuth: true,
    skipRefreshRetry: true,
  });
  return data;
}

export async function logoutAccount(): Promise<void> {
  await apiRequest<null>("/api/v1/auth/logout", {
    method: "POST",
    skipRefreshRetry: true,
  });
}

export async function fetchCurrentUser(): Promise<UserProfile> {
  const { data } = await apiRequest<UserProfile>("/api/v1/auth/me");
  return data;
}

export async function setDefaultWorkspace(workspaceId: string): Promise<UserProfile> {
  const { data } = await apiRequest<UserProfile>("/api/v1/auth/me/default-workspace", {
    method: "PATCH",
    json: { workspace_id: workspaceId },
  });
  return data;
}
