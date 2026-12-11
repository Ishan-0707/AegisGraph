import { RefreshCw } from "lucide-react";

import {
  Button,
  ErrorState,
  LoadingState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
} from "@/design-system/components";

import type { SystemTelemetryState } from "./useSystemHealth";

export function SystemHealthPage({ telemetry }: { telemetry: SystemTelemetryState }) {
  const { health, systemInfo, isLoading, error, refresh } = telemetry;

  return (
    <div>
      <PageHeader
        title="System & Runtime Diagnostics"
        description="Live verification of FastAPI runtime, SQLAlchemy database connectivity, pgvector extension state, and Redis availability."
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "System & Runtime" },
        ]}
        badge={{ label: "Live Probe", tone: "info" }}
        actions={
          <Button variant="primary" size="sm" onClick={() => void refresh()} disabled={isLoading}>
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
            Re-run Probes
          </Button>
        }
      />

      {error ? (
        <ErrorState
          title="Unable to Reach Backend Diagnostics"
          message={error}
          onRetry={() => void refresh()}
        />
      ) : isLoading && !health ? (
        <LoadingState label="Querying /api/v1/health and /api/v1/system/info..." />
      ) : health && systemInfo ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <SurfaceCard title="Service Connectivity" subtitle={`Last checked ${health.timestamp}`}>
            <dl className="divide-y divide-border-subtle text-xs">
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">Overall Platform Status</dt>
                <dd>
                  <StatusBadge
                    label={health.status}
                    tone={
                      health.status === "healthy"
                        ? "healthy"
                        : health.status === "degraded"
                          ? "degraded"
                          : "unhealthy"
                    }
                    withDot
                  />
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">PostgreSQL</dt>
                <dd className="font-mono text-text-primary">
                  {health.services.database.status} ({health.services.database.latency_ms ?? "—"} ms)
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">pgvector Extension</dt>
                <dd className="font-mono text-text-primary">
                  {health.services.database.pgvector_enabled
                    ? `enabled (v${health.services.database.pgvector_version})`
                    : "missing"}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">Redis</dt>
                <dd className="font-mono text-text-primary">
                  {health.services.redis.status} ({health.services.redis.latency_ms ?? "—"} ms)
                </dd>
              </div>
            </dl>
          </SurfaceCard>

          <SurfaceCard title="Backend Runtime" subtitle="Environment & library versions">
            <dl className="divide-y divide-border-subtle text-xs">
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">Environment</dt>
                <dd className="font-mono text-text-primary">{systemInfo.environment}</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">API Version</dt>
                <dd className="font-mono text-text-primary">{systemInfo.api_version}</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">Python Runtime</dt>
                <dd className="font-mono text-text-primary">{systemInfo.runtime.python_version}</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-text-secondary">FastAPI / SQLAlchemy</dt>
                <dd className="font-mono text-text-primary">
                  {systemInfo.runtime.fastapi_version} / {systemInfo.runtime.sqlalchemy_version}
                </dd>
              </div>
            </dl>
          </SurfaceCard>
        </div>
      ) : null}
    </div>
  );
}
