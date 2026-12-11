import { apiRequest } from "./client";

export type ServiceStatus = "healthy" | "degraded" | "unhealthy";

export interface DatabaseHealth {
  status: ServiceStatus;
  latency_ms: number | null;
  pgvector_enabled: boolean;
  pgvector_version: string | null;
  error: string | null;
}

export interface RedisHealth {
  status: ServiceStatus;
  latency_ms: number | null;
  error: string | null;
}

export interface ServiceHealthMap {
  database: DatabaseHealth;
  redis: RedisHealth;
}

export interface HealthResponse {
  status: ServiceStatus;
  timestamp: string;
  version: string;
  environment: string;
  services: ServiceHealthMap;
}

export interface PlatformModuleInfo {
  phase: number;
  key: string;
  name: string;
  status: "active" | "not_implemented";
}

export interface SystemInfoResponse {
  name: string;
  version: string;
  environment: string;
  api_version: string;
  current_phase: number;
  phase_name: string;
  timestamp: string;
  runtime: {
    python_version: string;
    fastapi_version: string;
    sqlalchemy_version: string;
  };
  services: ServiceHealthMap;
  modules: PlatformModuleInfo[];
}

export async function fetchLiveHealth(): Promise<HealthResponse> {
  const { data } = await apiRequest<HealthResponse>("/api/v1/health", {
    allowStatuses: [503],
  });
  return data;
}

export async function fetchSystemInfo(): Promise<SystemInfoResponse> {
  const { data } = await apiRequest<SystemInfoResponse>("/api/v1/system/info");
  return data;
}
