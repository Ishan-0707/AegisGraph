import { apiRequest } from "./client";

export type AssetType =
  | "server"
  | "workstation"
  | "cloud_resource"
  | "application"
  | "database"
  | "network_device"
  | "repository"
  | "other";

export type AssetEnvironment =
  | "production"
  | "staging"
  | "development"
  | "testing"
  | "sandbox"
  | "other";

export type AssetCriticality = "critical" | "high" | "medium" | "low";

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  server: "Server",
  workstation: "Workstation",
  cloud_resource: "Cloud Resource",
  application: "Application",
  database: "Database",
  network_device: "Network Device",
  repository: "Repository",
  other: "Other",
};

export const ASSET_ENVIRONMENT_LABELS: Record<AssetEnvironment, string> = {
  production: "Production",
  staging: "Staging",
  development: "Development",
  testing: "Testing",
  sandbox: "Sandbox",
  other: "Other",
};

export interface Asset {
  id: string;
  workspace_id: string;
  name: string;
  asset_type: AssetType;
  description: string | null;
  hostname: string | null;
  ip_address: string | null;
  operating_system: string | null;
  environment: AssetEnvironment;
  criticality: AssetCriticality;
  business_owner: string | null;
  tags: string[];
  is_archived: boolean;
  archived_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssetSummary {
  workspace_id: string;
  total_active: number;
  total_archived: number;
  by_category: Record<string, number>;
  by_criticality: Record<string, number>;
  by_environment: Record<string, number>;
}

export interface AssetListResponse {
  items: Asset[];
  total: number;
  page: number;
  page_size: number;
  summary: AssetSummary;
}

export interface AssetPayload {
  name: string;
  asset_type: AssetType;
  description?: string | null;
  hostname?: string | null;
  ip_address?: string | null;
  operating_system?: string | null;
  environment: AssetEnvironment;
  criticality: AssetCriticality;
  business_owner?: string | null;
  tags: string[];
}

export async function fetchAssets(
  workspaceId: string,
  params: {
    q?: string;
    asset_type?: AssetType | "";
    environment?: AssetEnvironment | "";
    criticality?: AssetCriticality | "";
    include_archived?: boolean;
    page?: number;
    page_size?: number;
  } = {},
): Promise<AssetListResponse> {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.asset_type) qs.set("asset_type", params.asset_type);
  if (params.environment) qs.set("environment", params.environment);
  if (params.criticality) qs.set("criticality", params.criticality);
  if (params.include_archived) qs.set("include_archived", "true");
  qs.set("page", String(params.page ?? 1));
  qs.set("page_size", String(params.page_size ?? 20));

  const { data } = await apiRequest<AssetListResponse>(
    `/api/v1/workspaces/${workspaceId}/assets?${qs.toString()}`,
  );
  return data;
}

export async function fetchAssetDetail(workspaceId: string, assetId: string): Promise<Asset> {
  const { data } = await apiRequest<Asset>(
    `/api/v1/workspaces/${workspaceId}/assets/${assetId}`,
  );
  return data;
}

export async function createAsset(workspaceId: string, payload: AssetPayload): Promise<Asset> {
  const { data } = await apiRequest<Asset>(`/api/v1/workspaces/${workspaceId}/assets`, {
    method: "POST",
    json: payload,
  });
  return data;
}

export async function updateAsset(
  workspaceId: string,
  assetId: string,
  payload: Partial<AssetPayload> & { is_archived?: boolean },
): Promise<Asset> {
  const { data } = await apiRequest<Asset>(
    `/api/v1/workspaces/${workspaceId}/assets/${assetId}`,
    {
      method: "PATCH",
      json: payload,
    },
  );
  return data;
}

export async function deleteOrArchiveAsset(
  workspaceId: string,
  assetId: string,
  permanent = false,
): Promise<void> {
  await apiRequest<null>(
    `/api/v1/workspaces/${workspaceId}/assets/${assetId}?permanent=${permanent ? "true" : "false"}`,
    { method: "DELETE" },
  );
}
