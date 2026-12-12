import {
  Activity,
  Bot,
  Boxes,
  Database,
  GitBranch,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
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
        badge={{ label: "Phase 8 · Correlation & AI Analyst", tone: "info" }}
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
              accent="primary"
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
              accent="teal"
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
              accent="healthy"
              detail={health?.services.redis.error ?? "PING probe verified"}
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <MetricCard
              label="Active Workspace Assets"
              value={String(activeWorkspace?.asset_count ?? 0)}
              statusLabel={activeWorkspace?.my_role ?? "none"}
              statusTone="info"
              accent="amber"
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
              title="Security Intelligence & Operations Hub"
              subtitle="Jump into active Phase 2–9 analytical capabilities, what-if simulations, and evidence-backed reporting"
              className="lg:col-span-3"
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Link
                  to="/attack-paths"
                  className="group rounded-xl border border-accent-primary/25 bg-accent-primary/5 p-3.5 transition-all hover:border-accent-primary hover:bg-accent-primary/10"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <GitBranch className="h-4 w-4 text-accent-primary" />
                      Attack Path Explorer
                    </span>
                    <StatusBadge label="Phase 6" tone="info" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Multi-hop discovery, explainable path risk scoring, chokepoints & remediations.
                  </p>
                </Link>
                <Link
                  to="/graph"
                  className="group rounded-xl border border-[#14B8A6]/30 bg-[#14B8A6]/5 p-3.5 transition-all hover:border-[#14B8A6] hover:bg-[#14B8A6]/10"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <Network className="h-4 w-4 text-[#0F766E]" />
                      Topology Graph
                    </span>
                    <StatusBadge label="Phase 5" tone="healthy" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Cytoscape.js knowledge graph with centrality and blast-radius exploration.
                  </p>
                </Link>
                <Link
                  to="/vulnerabilities"
                  className="group rounded-xl border border-[#F59E0B]/30 bg-[#F59E0B]/5 p-3.5 transition-all hover:border-[#D97706] hover:bg-[#F59E0B]/10"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <ShieldAlert className="h-4 w-4 text-[#B45309]" />
                      Vulnerability Intel
                    </span>
                    <StatusBadge label="Phase 4" tone="medium" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    NVD, CISA KEV, FIRST EPSS, MITRE ATT&CK enrichment & triage workbench.
                  </p>
                </Link>
                <Link
                  to="/ml-analytics"
                  className="group rounded-xl border border-accent-primary/25 bg-elevated/60 p-3.5 transition-all hover:border-accent-primary hover:bg-accent-primary/5"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <Activity className="h-4 w-4 text-accent-primary" />
                      ML Threat Analytics
                    </span>
                    <StatusBadge label="Phase 7" tone="info" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Scikit-learn & PyTorch CPU anomaly detection and behavioral baselines.
                  </p>
                </Link>
                <Link
                  to="/analyst"
                  className="group rounded-xl border border-accent-primary/25 bg-accent-primary/5 p-3.5 transition-all hover:border-accent-primary hover:bg-accent-primary/10"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <Bot className="h-4 w-4 text-accent-primary" />
                      AI Security Analyst & Intel
                    </span>
                    <StatusBadge label="Phase 8" tone="info" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Grounded pgvector RAG investigation, citation audit & cross-signal correlation.
                  </p>
                </Link>
                <Link
                  to="/simulations"
                  className="group rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3.5 transition-all hover:border-emerald-600 hover:bg-emerald-500/10"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <ShieldCheck className="h-4 w-4 text-emerald-700" />
                      Simulations, Cases & Reports
                    </span>
                    <StatusBadge label="Phase 9" tone="healthy" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Non-destructive what-if remediation, SHA-256 evidence, investigations & PDF exports.
                  </p>
                </Link>
                <Link
                  to="/scans"
                  className="group rounded-xl border border-border-subtle bg-elevated/60 p-3.5 transition-all hover:border-border-strong hover:bg-elevated"
                >
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <Server className="h-4 w-4 text-text-secondary" />
                      Security Scans & Assets
                    </span>
                    <StatusBadge label="Active" tone="neutral" />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-text-secondary">
                    Semgrep, OSV-Scanner & Trivy code, SBOM & repository assessments.
                  </p>
                </Link>
              </div>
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
