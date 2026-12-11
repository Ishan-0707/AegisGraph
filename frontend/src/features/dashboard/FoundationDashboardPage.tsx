import { Boxes, Database, RefreshCw, Server, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import type { PlatformModuleInfo, ServiceStatus } from "@/lib/api/system";

import { useAuth } from "../auth/AuthContext";
import type { SystemTelemetryState } from "../system/useSystemHealth";

function toBadgeTone(status: ServiceStatus | undefined): BadgeTone {
  if (status === "healthy") return "healthy";
  if (status === "degraded") return "degraded";
  if (status === "unhealthy") return "unhealthy";
  return "neutral";
}

const MODULE_COLUMNS: DataTableColumn<PlatformModuleInfo>[] = [
  {
    key: "phase",
    header: "Phase",
    className: "w-20 font-mono text-text-primary",
    render: (row) => `P${row.phase}`,
  },
  {
    key: "name",
    header: "Domain Module",
    className: "font-medium text-text-primary",
    render: (row) => row.name,
  },
  {
    key: "key",
    header: "Module Key",
    className: "font-mono text-text-muted",
    render: (row) => row.key,
  },
  {
    key: "status",
    header: "Readiness",
    render: (row) =>
      row.status === "active" ? (
        <StatusBadge label="Active" tone="healthy" withDot />
      ) : (
        <StatusBadge label="Not Implemented" tone="neutral" />
      ),
  },
];

export function FoundationDashboardPage({
  telemetry,
}: {
  telemetry: SystemTelemetryState;
}) {
  const { activeWorkspace } = useAuth();
  const { health, systemInfo, isLoading, error, refresh } = telemetry;

  const latencyChartData = health
    ? [
        {
          service: "PostgreSQL",
          latencyMs: health.services.database.latency_ms ?? 0,
        },
        {
          service: "Redis",
          latencyMs: health.services.redis.latency_ms ?? 0,
        },
      ]
    : [];

  return (
    <div>
      <PageHeader
        title="AegisGraph Control Overview"
        description="Live infrastructure health, active workspace inventory status, and Phase 1–10 module readiness."
        breadcrumbs={[{ label: "AegisGraph" }, { label: "Overview" }]}
        badge={{ label: "Phase 5 · Knowledge Graph", tone: "info" }}
        actions={
          <Button variant="primary" size="sm" onClick={() => void refresh()} disabled={isLoading}>
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
            Verify Connectivity
          </Button>
        }
      />

      {error ? (
        <div className="mb-6">
          <ErrorState
            title="Backend Health Check Failed"
            message={error}
            onRetry={() => void refresh()}
          />
        </div>
      ) : null}

      {isLoading && !health ? (
        <LoadingState label="Probing backend API, PostgreSQL, pgvector, and Redis..." />
      ) : (
        <>
          <section
            aria-label="Live infrastructure status"
            className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
          >
            <MetricCard
              label="Backend API"
              value={health ? `v${health.version}` : "Offline"}
              statusLabel={health ? health.status : "unreachable"}
              statusTone={toBadgeTone(health?.status)}
              detail={
                systemInfo
                  ? `Python ${systemInfo.runtime.python_version} · FastAPI ${systemInfo.runtime.fastapi_version}`
                  : "Awaiting API response"
              }
              icon={<Server className="h-4 w-4" />}
            />
            <MetricCard
              label="PostgreSQL 16"
              value={
                health?.services.database.latency_ms !== null &&
                health?.services.database.latency_ms !== undefined
                  ? `${health.services.database.latency_ms} ms`
                  : "Unavailable"
              }
              statusLabel={health?.services.database.status ?? "unknown"}
              statusTone={toBadgeTone(health?.services.database.status)}
              detail={
                health?.services.database.error ??
                (health?.services.database.pgvector_enabled
                  ? `pgvector v${health.services.database.pgvector_version ?? "enabled"}`
                  : "pgvector check pending")
              }
              icon={<Database className="h-4 w-4" />}
            />
            <MetricCard
              label="Redis 7"
              value={
                health?.services.redis.latency_ms !== null &&
                health?.services.redis.latency_ms !== undefined
                  ? `${health.services.redis.latency_ms} ms`
                  : "Unavailable"
              }
              statusLabel={health?.services.redis.status ?? "unknown"}
              statusTone={toBadgeTone(health?.services.redis.status)}
              detail={health?.services.redis.error ?? "PING probe verified"}
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <MetricCard
              label="Active Workspace Assets"
              value={String(activeWorkspace?.asset_count ?? 0)}
              statusLabel={activeWorkspace?.my_role ?? "none"}
              statusTone="info"
              detail={
                activeWorkspace
                  ? `${activeWorkspace.name} · ${activeWorkspace.member_count} member(s)`
                  : "No active workspace selected"
              }
              icon={<Boxes className="h-4 w-4" />}
            />
          </section>

          <section className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-5">
            <SurfaceCard
              title="Live Probe Latency (ms)"
              subtitle="Real measured response times from /api/v1/health"
              className="lg:col-span-2"
            >
              {health ? (
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={latencyChartData}
                      margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                      <XAxis
                        dataKey="service"
                        tick={{ fill: "#475569", fontSize: 11 }}
                        axisLine={{ stroke: "#cbd5e1" }}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fill: "#64748b", fontSize: 11 }}
                        axisLine={{ stroke: "#cbd5e1" }}
                        tickLine={false}
                        unit=" ms"
                      />
                      <Tooltip
                        cursor={{ fill: "#f1f5f9" }}
                        contentStyle={{
                          backgroundColor: "#ffffff",
                          borderColor: "#cbd5e1",
                          borderRadius: "6px",
                          fontSize: "12px",
                          color: "#0f172a",
                        }}
                      />
                      <Bar dataKey="latencyMs" fill="#2563eb" radius={[4, 4, 0, 0]} maxBarSize={56} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyState
                  title="No Live Probe Telemetry"
                  description="Connect the FastAPI backend to measure PostgreSQL and Redis probe latency."
                />
              )}
            </SurfaceCard>

            <SurfaceCard
              title="Vulnerability Enrichment & Attack Intelligence"
              subtitle="Threat feeds, graph topology, and attack paths"
              className="lg:col-span-3"
            >
              <EmptyState
                title="Attack Path & ML Detection Scheduled for Phases 6–7"
                description="Authentication, multi-workspace RBAC, asset inventory, Semgrep/OSV/Trivy ingestion, NVD/KEV/EPSS/ATT&CK enrichment, and PostgreSQL + NetworkX + Cytoscape.js knowledge graphs are active. Attack-path scoring (Phase 6) activates next."
                action={
                  <div className="flex flex-wrap justify-center gap-2">
                    <Link
                      to="/graph"
                      className="inline-flex h-8 items-center rounded-md border border-accent-primary bg-accent-primary px-3 text-xs font-medium text-white hover:bg-blue-700"
                    >
                      Open Topology Graph
                    </Link>
                    <Link
                      to="/vulnerabilities"
                      className="inline-flex h-8 items-center rounded-md border border-border-strong bg-surface px-3 text-xs font-medium text-text-primary hover:bg-elevated"
                    >
                      Open Vulnerability Intel
                    </Link>
                    <Link
                      to="/scans"
                      className="inline-flex h-8 items-center rounded-md border border-border-strong bg-surface px-3 text-xs font-medium text-text-primary hover:bg-elevated"
                    >
                      Open Security Scans
                    </Link>
                  </div>
                }
              />
            </SurfaceCard>
          </section>

          <section className="mt-6">
            <SurfaceCard
              title="Platform Module Readiness"
              subtitle="Reported directly by GET /api/v1/system/info"
            >
              <DataTable
                columns={MODULE_COLUMNS}
                rows={systemInfo?.modules ?? []}
                rowKey={(row) => row.key}
                isLoading={isLoading && !systemInfo}
                error={error}
                onRetry={() => void refresh()}
                emptyTitle="Module Registry Unavailable"
                emptyDescription="Start the backend API to inspect module readiness."
              />
            </SurfaceCard>
          </section>
        </>
      )}
    </div>
  );
}
