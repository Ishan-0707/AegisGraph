import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Brain,
  Cpu,
  Database,
  Play,
  RefreshCw,
  Sparkles,
  Upload,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  CHART_THEME,
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  Tabs,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { ApiClientError } from "@/lib/api/client";
import {
  fetchBehavioralAnalytics,
  fetchMlModels,
  fetchThreatDetections,
  fetchTrainingRuns,
  ingestTelemetryJson,
  runThreatDetection,
  syncAuditTelemetry,
  triggerMlTraining,
  type BehavioralActorSummary,
  type BehavioralAnalyticsResponse,
  type BehavioralAssetSummary,
  type MLModelVersionItem,
  type MLTrainingRunItem,
  type ThreatDetectionItem,
} from "@/lib/api/mlDetection";

function severityTone(sev: string): BadgeTone {
  if (sev === "critical") return "critical";
  if (sev === "high") return "high";
  if (sev === "medium") return "medium";
  if (sev === "low") return "low";
  return "neutral";
}

function triageTone(status: string): BadgeTone {
  if (status === "resolved" || status === "false_positive") return "healthy";
  if (status === "investigating") return "info";
  if (status === "acknowledged") return "medium";
  return "high";
}

export function MlAnalyticsPage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canOperate = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [activeTab, setActiveTab] = useState<string>("detections");
  const [analytics, setAnalytics] = useState<BehavioralAnalyticsResponse | null>(null);
  const [models, setModels] = useState<MLModelVersionItem[]>([]);
  const [runs, setRuns] = useState<MLTrainingRunItem[]>([]);
  const [detections, setDetections] = useState<ThreatDetectionItem[]>([]);
  const [detectionsTotal, setDetectionsTotal] = useState(0);

  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [triageFilter, setTriageFilter] = useState<string>("");
  const [sourceFilter, setSourceFilter] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [page, setPage] = useState<number>(1);

  const [isLoading, setIsLoading] = useState(true);
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Quick custom telemetry ingest drawer state
  const [showIngestForm, setShowIngestForm] = useState(false);
  const [ingestJsonText, setIngestJsonText] = useState<string>(
    JSON.stringify(
      [
        {
          event_source: "auth",
          event_type: "auth.login.failed",
          actor_identifier: "analyst-test-actor",
          source_ip: "203.0.113.42",
          target_resource: "service/admin-portal",
          action: "auth.login",
          outcome: "failure",
          severity_hint: "high",
          is_synthetic: true,
        },
      ],
      null,
      2,
    ),
  );

  const loadAll = useCallback(async () => {
    if (!wsId) return;
    setIsLoading(true);
    setError(null);
    try {
      const [analyticsRes, modelsRes, runsRes, detsRes] = await Promise.all([
        fetchBehavioralAnalytics(wsId),
        fetchMlModels(wsId),
        fetchTrainingRuns(wsId),
        fetchThreatDetections(wsId, {
          severity: severityFilter || undefined,
          triage_status: triageFilter || undefined,
          detection_source: sourceFilter || undefined,
          search: searchQuery || undefined,
          page,
          page_size: 20,
        }),
      ]);
      setAnalytics(analyticsRes);
      setModels(modelsRes);
      setRuns(runsRes);
      setDetections(detsRes.items);
      setDetectionsTotal(detsRes.total);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load ML & Behavioral Analytics");
    } finally {
      setIsLoading(false);
    }
  }, [wsId, severityFilter, triageFilter, sourceFilter, searchQuery, page]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleSyncAudit() {
    if (!wsId) return;
    setIsBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await syncAuditTelemetry(wsId);
      setNotice(
        `Synced audit telemetry: +${res.ingested_count} new event(s), ${res.deduplicated_count} deduplicated.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to sync workspace audit logs");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleIngestJson() {
    if (!wsId) return;
    setIsBusy(true);
    setNotice(null);
    setError(null);
    try {
      const parsed = JSON.parse(ingestJsonText);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      const res = await ingestTelemetryJson(wsId, list);
      setNotice(
        `Ingested ${res.ingested_count} telemetry event(s) (${res.deduplicated_count} duplicate(s) skipped).`,
      );
      setShowIngestForm(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to ingest telemetry JSON");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleTrainModels(
    family: "all" | "isolation_forest" | "pytorch_autoencoder" | "hist_gradient_boosting" = "all",
  ) {
    if (!wsId) return;
    setIsBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await triggerMlTraining(wsId, {
        model_family: family,
        contamination: 0.18,
        epochs: 30,
        run_async: false,
      });
      if (res.status === "insufficient_data") {
        setNotice(res.error_message ?? "Insufficient telemetry to train requested model.");
      } else {
        setNotice(
          `Training ${res.status} (${res.train_count} train / ${res.val_count} val / ${res.test_count} test events).`,
        );
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to run model training");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleRunDetection() {
    if (!wsId) return;
    setIsBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await runThreatDetection(wsId, {
        max_events: 250,
        anomaly_threshold: 0.55,
        probability_threshold: 0.55,
        run_async: false,
      });
      if (res.insufficient_data) {
        setNotice(res.notice ?? "Insufficient data or missing active models for detection.");
      } else {
        setNotice(
          `Scored ${res.events_scored} events across ${res.models_used.length} model(s): +${res.detections_created} new, ${res.detections_updated} updated.`,
        );
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to run threat detection sweep");
    } finally {
      setIsBusy(false);
    }
  }

  const severityChartData = useMemo(() => {
    if (!analytics) return [];
    return [
      { severity: "Critical", count: analytics.detection_severity_counts.critical ?? 0 },
      { severity: "High", count: analytics.detection_severity_counts.high ?? 0 },
      { severity: "Medium", count: analytics.detection_severity_counts.medium ?? 0 },
      { severity: "Low", count: analytics.detection_severity_counts.low ?? 0 },
      { severity: "Info", count: analytics.detection_severity_counts.info ?? 0 },
    ];
  }, [analytics]);

  const detectionColumns: DataTableColumn<ThreatDetectionItem>[] = [
    {
      key: "title",
      header: "Threat Detection Signal",
      render: (row) => (
        <div className="max-w-md space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Link
              to={`/ml-analytics/${row.id}`}
              className="font-semibold text-text-primary hover:text-accent-primary"
            >
              {row.title}
            </Link>
            {row.is_synthetic_demo && <StatusBadge label="Synthetic Demo" tone="info" />}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-muted">
            <span className="font-mono">{row.detection_source}</span>
            <span>·</span>
            <span>
              {row.signal_kind === "calibrated_probability"
                ? "Calibrated Probability"
                : "Unsupervised Anomaly"}
            </span>
            {row.occurrence_count > 1 && <span>· {row.occurrence_count}x seen</span>}
          </div>
        </div>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      render: (row) => <StatusBadge label={row.severity} tone={severityTone(row.severity)} />,
    },
    {
      key: "risk",
      header: "Aegis Risk / Signal",
      render: (row) => (
        <div className="text-xs">
          <p className="font-mono font-semibold text-text-primary">
            {row.aegis_risk_score.toFixed(1)} / 100
          </p>
          <p className="font-mono text-[11px] text-text-muted">
            {row.calibrated_probability !== null
              ? `P=${(row.calibrated_probability * 100).toFixed(1)}%`
              : `Anom=${row.anomaly_score.toFixed(2)}`}
          </p>
        </div>
      ),
    },
    {
      key: "context",
      header: "Linked Context",
      render: (row) => (
        <div className="flex flex-wrap gap-1.5 text-[11px]">
          {row.asset_id && (
            <Link
              to={`/assets/${row.asset_id}`}
              className="rounded border border-border-subtle bg-elevated px-1.5 py-0.5 text-text-secondary hover:border-accent-primary"
            >
              Asset
            </Link>
          )}
          {row.vulnerability_id && (
            <Link
              to={`/vulnerabilities/${row.vulnerability_id}`}
              className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-amber-300 hover:border-amber-400"
            >
              {row.correlated_cves_json[0] ?? "Vuln"}
            </Link>
          )}
          {row.attack_path_id && (
            <Link
              to={`/attack-paths/${row.attack_path_id}`}
              className="rounded border border-accent-primary/30 bg-accent-primary/10 px-1.5 py-0.5 text-accent-primary"
            >
              Attack Path
            </Link>
          )}
          {!row.asset_id && !row.vulnerability_id && !row.attack_path_id && (
            <span className="text-text-muted">Workspace telemetry</span>
          )}
        </div>
      ),
    },
    {
      key: "triage",
      header: "Triage Status",
      render: (row) => (
        <StatusBadge
          label={row.triage_status.replace("_", " ")}
          tone={triageTone(row.triage_status)}
        />
      ),
    },
    {
      key: "actions",
      header: "",
      render: (row) => (
        <Link
          to={`/ml-analytics/${row.id}`}
          className="text-xs font-medium text-accent-primary hover:underline"
        >
          Inspect →
        </Link>
      ),
    },
  ];

  const actorColumns: DataTableColumn<BehavioralActorSummary>[] = [
    {
      key: "actor",
      header: "Actor Identifier",
      className: "font-mono text-xs font-medium text-text-primary",
      render: (row) => row.actor_identifier,
    },
    {
      key: "events",
      header: "Events",
      className: "font-mono text-xs",
      render: (row) => `${row.total_events}`,
    },
    {
      key: "failed",
      header: "Failed / Denied",
      className: "font-mono text-xs",
      render: (row) => `${row.failed_events} (${(row.failed_ratio * 100).toFixed(0)}%)`,
    },
    {
      key: "ips",
      header: "Distinct IPs",
      className: "font-mono text-xs",
      render: (row) => `${row.distinct_ips}`,
    },
    {
      key: "off_hours",
      header: "Off-Hours (UTC)",
      className: "font-mono text-xs",
      render: (row) => `${row.off_hours_events}`,
    },
  ];

  const assetColumns: DataTableColumn<BehavioralAssetSummary>[] = [
    {
      key: "asset",
      header: "Asset",
      render: (row) =>
        row.asset_id ? (
          <Link
            to={`/assets/${row.asset_id}`}
            className="font-medium text-text-primary hover:text-accent-primary"
          >
            {row.asset_name}
          </Link>
        ) : (
          <span className="text-text-muted">{row.asset_name}</span>
        ),
    },
    {
      key: "total",
      header: "Events",
      className: "font-mono text-xs",
      render: (row) => `${row.total_events}`,
    },
    {
      key: "failed",
      header: "Failed",
      className: "font-mono text-xs",
      render: (row) => `${row.failed_events}`,
    },
    {
      key: "sev",
      header: "High/Crit Hints",
      className: "font-mono text-xs",
      render: (row) => `${row.high_severity_events}`,
    },
  ];

  if (!wsId) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select or create a workspace to inspect ML/DL threat detections and behavioral analytics."
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="ML/DL Threat Detection & Behavioral Analytics"
        description="Scikit-learn anomaly & calibrated classifiers combined with CPU PyTorch behavioral autoencoders, grounded in workspace asset and vulnerability context."
        breadcrumbs={[{ label: "AegisGraph" }, { label: "ML Threat Analytics" }]}
        badge={{ label: "Behavioral Analytics", tone: "info" }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleSyncAudit()}
              disabled={isBusy || !canOperate}
            >
              <Database className="h-3.5 w-3.5" />
              Sync Audit Telemetry
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setShowIngestForm((prev) => !prev)}
              disabled={!canOperate}
            >
              <Upload className="h-3.5 w-3.5" />
              Ingest Events
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleTrainModels("all")}
              disabled={isBusy || !canOperate}
            >
              <Brain className="h-3.5 w-3.5" />
              Train Models
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleRunDetection()}
              disabled={isBusy || !canOperate}
            >
              <Play className="h-3.5 w-3.5" />
              Run Detection Sweep
            </Button>
          </div>
        }
      />

      {notice && (
        <div className="flex items-center justify-between rounded-lg border border-accent-primary/30 bg-accent-primary/5 px-4 py-2.5 text-xs text-text-primary">
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-text-muted hover:text-text-primary"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && <ErrorState title="ML Analytics Error" message={error} onRetry={() => void loadAll()} />}

      {showIngestForm && (
        <SurfaceCard
          title="Ingest Normalized Telemetry (JSON)"
          subtitle="Payload secrets are redacted automatically before persistence; duplicate fingerprints are ignored."
        >
          <textarea
            value={ingestJsonText}
            onChange={(e) => setIngestJsonText(e.target.value)}
            rows={7}
            className="w-full rounded-lg border border-border-subtle bg-elevated p-3 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          />
          <div className="mt-3 flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setShowIngestForm(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleIngestJson()}
              disabled={isBusy}
            >
              Submit Telemetry Batch
            </Button>
          </div>
        </SurfaceCard>
      )}

      {analytics && analytics.insufficient_data && (
        <div className="flex items-start gap-3 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-4 text-xs text-text-primary">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold">Insufficient Behavioral Baseline</p>
            <p className="mt-0.5 text-text-secondary">{analytics.data_status_notice}</p>
          </div>
        </div>
      )}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Open ML Detections"
          value={String(analytics?.open_detections_count ?? 0)}
          statusLabel={`${analytics?.total_detections_count ?? 0} total`}
          statusTone={(analytics?.open_detections_count ?? 0) > 0 ? "high" : "healthy"}
          accent="critical"
          detail="Deduplicated per (workspace, fingerprint)"
          icon={<Activity className="h-4 w-4" />}
        />
        <MetricCard
          label="Active ML/DL Models"
          value={String(analytics?.active_models_count ?? 0)}
          statusLabel={models.some((m) => m.is_synthetic_baseline) ? "Demo + Real" : "Active"}
          statusTone={(analytics?.active_models_count ?? 0) > 0 ? "healthy" : "neutral"}
          accent="primary"
          detail="Isolation Forest · PyTorch AE · HistGB"
          icon={<Cpu className="h-4 w-4" />}
        />
        <MetricCard
          label="Failed Auth Ratio"
          value={`${((analytics?.failed_auth_ratio ?? 0) * 100).toFixed(1)}%`}
          statusLabel={`${analytics?.failed_auth_count ?? 0} failures`}
          statusTone={(analytics?.failed_auth_ratio ?? 0) > 0.25 ? "high" : "healthy"}
          accent="amber"
          detail="Authentication outcomes across workspace telemetry"
          icon={<Activity className="h-4 w-4" />}
        />
        <MetricCard
          label="Telemetry Volume"
          value={String(analytics?.total_events ?? 0)}
          statusLabel={
            (analytics?.synthetic_events_count ?? 0) > 0
              ? `${analytics?.synthetic_events_count} synthetic`
              : "Observed"
          }
          statusTone="info"
          accent="healthy"
          detail={`Off-hours activity: ${((analytics?.off_hours_ratio ?? 0) * 100).toFixed(1)}%`}
          icon={<Sparkles className="h-4 w-4" />}
        />
      </section>

      <Tabs
        activeTab={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: "detections", label: "Threat Detections", count: detectionsTotal },
          { id: "analytics", label: "Behavioral Analytics" },
          { id: "models", label: "Model Registry & Evaluation", count: models.length },
        ]}
      />

      {isLoading ? (
        <LoadingState label="Loading workspace ML detections & behavioral metrics..." />
      ) : activeTab === "detections" ? (
        <div className="space-y-4">
          <SurfaceCard
            title="ML/DL Detection Explorer"
            subtitle="Scores distinguish statistical unsupervised anomaly outputs from calibrated probabilities and never assert verified compromise."
            action={
              <Button variant="ghost" size="sm" onClick={() => void loadAll()}>
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </Button>
            }
          >
            <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-4">
              <input
                type="search"
                placeholder="Search detection title..."
                value={searchQuery}
                onChange={(e) => {
                  setPage(1);
                  setSearchQuery(e.target.value);
                }}
                className="rounded-lg border border-border-subtle bg-elevated px-3 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
              <select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => {
                  setPage(1);
                  setSeverityFilter(e.target.value);
                }}
                className="rounded-lg border border-border-subtle bg-elevated px-3 py-1.5 text-xs text-text-primary"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select
                aria-label="Filter by triage status"
                value={triageFilter}
                onChange={(e) => {
                  setPage(1);
                  setTriageFilter(e.target.value);
                }}
                className="rounded-lg border border-border-subtle bg-elevated px-3 py-1.5 text-xs text-text-primary"
              >
                <option value="">All triage statuses</option>
                <option value="new">New</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="investigating">Investigating</option>
                <option value="resolved">Resolved</option>
                <option value="false_positive">False Positive</option>
              </select>
              <select
                aria-label="Filter by model family"
                value={sourceFilter}
                onChange={(e) => {
                  setPage(1);
                  setSourceFilter(e.target.value);
                }}
                className="rounded-lg border border-border-subtle bg-elevated px-3 py-1.5 text-xs text-text-primary"
              >
                <option value="">All detection models</option>
                <option value="hist_gradient_boosting">Calibrated Classifier (HistGB)</option>
                <option value="isolation_forest">Isolation Forest</option>
                <option value="pytorch_autoencoder">PyTorch Autoencoder</option>
              </select>
            </div>

            {detections.length === 0 ? (
              <EmptyState
                title="No Matching Threat Detections"
                description="Ingest security telemetry, train workspace models, and run a detection sweep to generate explainable detections."
              />
            ) : (
              <DataTable<ThreatDetectionItem>
                columns={detectionColumns}
                rows={detections}
                rowKey={(row) => row.id}
              />
            )}
          </SurfaceCard>
        </div>
      ) : activeTab === "analytics" ? (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SurfaceCard
              title="24-Hour Temporal Activity Profile (UTC)"
              subtitle="Highlights off-hours authentication failures (<06:00 or >=22:00 UTC)"
            >
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics?.hourly_distribution ?? []}
                    margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} vertical={false} />
                    <XAxis dataKey="hour_utc" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <YAxis tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      cursor={{ fill: "rgba(67, 200, 148, 0.08)" }}
                      contentStyle={CHART_THEME.tooltipContentStyle}
                      labelStyle={CHART_THEME.tooltipLabelStyle}
                      itemStyle={CHART_THEME.tooltipItemStyle}
                    />
                    <Bar dataKey="total_events" name="Total Events" fill="#43c894" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="failed_events" name="Failed/Denied" fill="#e16f67" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </SurfaceCard>

            <SurfaceCard
              title="Telemetry & Detection Timeline"
              subtitle="Daily ingested security telemetry compared with ML detection volume"
            >
              {analytics && analytics.timeline.length > 0 ? (
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={analytics.timeline}
                      margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} vertical={false} />
                      <XAxis dataKey="bucket" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                      <YAxis tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} allowDecimals={false} />
                      <Tooltip
                        contentStyle={CHART_THEME.tooltipContentStyle}
                        labelStyle={CHART_THEME.tooltipLabelStyle}
                        itemStyle={CHART_THEME.tooltipItemStyle}
                      />
                      <Area
                        type="monotone"
                        dataKey="total_events"
                        name="Events"
                        stroke="#43c894"
                        fill="#43c894"
                        fillOpacity={0.2}
                      />
                      <Area
                        type="monotone"
                        dataKey="failed_events"
                        name="Failures"
                        stroke="#f59e0b"
                        fill="#f59e0b"
                        fillOpacity={0.22}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyState
                  title="No Timeline Buckets Yet"
                  description="Ingest security events to build chronological activity trends."
                />
              )}
            </SurfaceCard>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SurfaceCard
              title="Anomalous & High-Failure Actors"
              subtitle="Actors ranked by failed attempt ratios, off-hours count, and distinct source IPs"
            >
              {analytics && analytics.top_anomalous_actors.length > 0 ? (
                <DataTable<BehavioralActorSummary>
                  columns={actorColumns}
                  rows={analytics.top_anomalous_actors}
                  rowKey={(r) => r.actor_identifier}
                />
              ) : (
                <EmptyState
                  title="No Actor Telemetry Recorded"
                  description="Events with actor identifiers will populate actor behavior rankings."
                />
              )}
            </SurfaceCard>

            <SurfaceCard
              title="Asset Activity & Detection Distribution"
              subtitle="Observed activity bursts per workspace asset"
            >
              {analytics && analytics.asset_activity.length > 0 ? (
                <DataTable<BehavioralAssetSummary>
                  columns={assetColumns}
                  rows={analytics.asset_activity}
                  rowKey={(r) => r.asset_id ?? r.asset_name}
                />
              ) : (
                <EmptyState
                  title="No Asset Telemetry Recorded"
                  description="Link ingested telemetry to workspace assets to surface asset bursts."
                />
              )}
            </SurfaceCard>
          </div>

          <SurfaceCard
            title="Detection Severity Breakdown"
            subtitle={analytics?.methodology_note ?? ""}
          >
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} vertical={false} />
                  <XAxis dataKey="severity" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                  <YAxis tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
                    contentStyle={CHART_THEME.tooltipContentStyle}
                    labelStyle={CHART_THEME.tooltipLabelStyle}
                    itemStyle={CHART_THEME.tooltipItemStyle}
                  />
                  <Bar dataKey="count" name="Detections" fill="#43c894" radius={[6, 6, 0, 0]} maxBarSize={56} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </SurfaceCard>
        </div>
      ) : (
        <div className="space-y-6">
          <SurfaceCard
            title="Persisted ML/DL Model Registry & Held-Out Metrics"
            subtitle="CPU-only reproducible scikit-learn & PyTorch models evaluated on strictly chronological held-out test splits. Internal artifact paths are never exposed."
          >
            {models.length === 0 ? (
              <EmptyState
                title="No Trained Models in Workspace"
                description="Ingest at least 10 telemetry events (or 24 dual-class labelled events for supervised classification) and click Train Models."
              />
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                {models.map((m) => (
                  <div
                    key={m.id}
                    className="rounded-xl border border-border-subtle bg-elevated/40 p-4 space-y-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="text-sm font-semibold text-text-primary">{m.model_name}</p>
                        <p className="font-mono text-[11px] text-text-muted">
                          {m.version_tag} · {m.framework} · {m.feature_schema_version}
                        </p>
                      </div>
                      <StatusBadge
                        label={m.is_active ? "Active" : "Archived"}
                        tone={m.is_active ? "healthy" : "neutral"}
                      />
                    </div>

                    <div className="flex flex-wrap gap-1.5">
                      <StatusBadge
                        label={
                          m.scoring_kind === "calibrated_probability"
                            ? "Calibrated Probability"
                            : "Unsupervised Anomaly"
                        }
                        tone={m.scoring_kind === "calibrated_probability" ? "info" : "medium"}
                      />
                      {m.is_synthetic_baseline && (
                        <StatusBadge label="Synthetic Baseline" tone="neutral" />
                      )}
                    </div>

                    <dl className="grid grid-cols-2 gap-2 rounded-lg border border-border-subtle bg-surface p-2.5 text-xs">
                      <div>
                        <dt className="text-[11px] text-text-muted">F1 / Precision / Recall</dt>
                        <dd className="font-mono font-medium text-text-primary">
                          {m.metrics_json.f1 !== null && m.metrics_json.f1 !== undefined
                            ? `${m.metrics_json.f1} / ${m.metrics_json.precision ?? "-"} / ${m.metrics_json.recall ?? "-"}`
                            : "Unlabelled test"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-text-muted">ROC-AUC / PR-AUC</dt>
                        <dd className="font-mono font-medium text-text-primary">
                          {m.metrics_json.roc_auc !== null && m.metrics_json.roc_auc !== undefined
                            ? `${m.metrics_json.roc_auc} / ${m.metrics_json.pr_auc ?? "-"}`
                            : "N/A"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-text-muted">Train Samples</dt>
                        <dd className="font-mono text-text-primary">{m.training_samples_count}</dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-text-muted">
                          {m.model_family === "pytorch_autoencoder" ? "Final MSE" : "FPR / Thr"}
                        </dt>
                        <dd className="font-mono text-text-primary">
                          {m.model_family === "pytorch_autoencoder"
                            ? (m.metrics_json.train_final_mse ?? "-")
                            : `${m.metrics_json.false_positive_rate ?? "-"} / ${m.metrics_json.threshold ?? "-"}`}
                        </dd>
                      </div>
                    </dl>

                    {m.metrics_json.evaluation_note && (
                      <p className="text-[11px] leading-relaxed text-text-secondary">
                        {m.metrics_json.evaluation_note}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </SurfaceCard>

          <SurfaceCard
            title="Training Run Execution History"
            subtitle="Strict chronological 60/20/20 split auditability across recent training runs"
          >
            {runs.length === 0 ? (
              <EmptyState
                title="No Training Runs Yet"
                description="Trigger model training to record chronological split sizes and status."
              />
            ) : (
              <DataTable<MLTrainingRunItem>
                columns={[
                  {
                    key: "family",
                    header: "Target Family",
                    className: "font-mono text-xs font-medium",
                    render: (r) => r.model_family,
                  },
                  {
                    key: "status",
                    header: "Status",
                    render: (r) => (
                      <StatusBadge
                        label={r.status}
                        tone={
                          r.status === "completed"
                            ? "healthy"
                            : r.status === "failed"
                              ? "critical"
                              : "medium"
                        }
                      />
                    ),
                  },
                  {
                    key: "splits",
                    header: "Chronological Split (Tr/Va/Te)",
                    className: "font-mono text-xs",
                    render: (r) => `${r.train_count} / ${r.val_count} / ${r.test_count} (${r.labelled_count} lbl)`,
                  },
                  {
                    key: "duration",
                    header: "Duration",
                    className: "font-mono text-xs",
                    render: (r) => (r.duration_ms !== null ? `${r.duration_ms} ms` : "-"),
                  },
                  {
                    key: "note",
                    header: "Details",
                    className: "text-xs text-text-secondary",
                    render: (r) => r.error_message ?? "Completed cleanly",
                  },
                ]}
                rows={runs}
                rowKey={(r) => r.id}
              />
            )}
          </SurfaceCard>
        </div>
      )}
    </div>
  );
}
